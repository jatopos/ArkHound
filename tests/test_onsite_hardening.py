"""Unit tests for onsite finals harness hardening, gateway compat, quotas, launcher, and TrustSLAM."""

from __future__ import annotations

import asyncio
import hashlib
import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

from arkhound.adapters.platform_client import CompetitionPlatformClient, SubmissionGuardError
from arkhound.config import AppConfig, BudgetConfig, ModelTierConfig, RepoTarget
from arkhound.controller.competition_mode import (
    CompetitionOrchestrator,
    CooldownDeferredError,
    _infer_repo_target,
)
from arkhound.controller.onsite_launcher import (
    DECRYPT_MARKER_NAME,
    extract_passphrase_from_notices,
    is_already_decrypted,
    verify_sha256_file,
)
from arkhound.controller.scheduler import diversify_frontier
from arkhound.controller.state_db import FindingRecord, StateDB, SurfaceNode
from arkhound.harness.model_router import VOIModelRouter
from arkhound.harness.tools import OPENAI_TOOL_SCHEMAS, RepoReadOnlyTools, clear_code_files_cache
from arkhound.infra.fs_walk import RepoFileIndex, walk_repo_files
from arkhound.infra.git_archaeology.git_hydrator import ensure_git_repo_ready
from arkhound.infra.git_archaeology.sem_bisect import SemBisectEngine
from arkhound.infra.trust_slam import TrustSlamCartographer
from arkhound.infra.trust_slam.ipc_stub_parser import analyze_stub_file
from arkhound.infra.trust_slam.native_sink_parser import analyze_multilang_sinks, analyze_native_sinks


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


class _FakeHTTPResponse:
    def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
        self.status_code = status_code
        self._payload = payload
        self.headers: dict[str, str] = {}

    def json(self) -> dict[str, Any]:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class TestOnsiteHarnessHardening(unittest.TestCase):
    def test_gateway_url_normalization_and_anthropic_compat_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = AppConfig(
                workspace_root=root / "ws",
                tier1=ModelTierConfig(
                    provider="openai_compat",
                    model="glm-5.3",
                    base_url="http://openharmonyctf.tsinghua.edu.cn/",
                    api_key_envs=["TEST_KEY_ENV"],
                    supports_tool_choice_none=False,
                ),
                tier2=ModelTierConfig(
                    provider="anthropic",
                    model="glm-5.3",
                    base_url="http://openharmonyctf.tsinghua.edu.cn",
                    api_key_envs=["TEST_KEY_ENV"],
                    thinking="disabled",
                    supports_prompt_cache=True,
                    supports_tool_choice_none=True,
                ),
                budget=BudgetConfig(max_total_usd=4800.0, budget_currency="CNY"),
            )
            db = StateDB(cfg.db_path)
            router = VOIModelRouter(cfg, db)
            calls: list[tuple[str, dict[str, Any]]] = []

            class _FakeClient:
                async def post(self, url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float):
                    calls.append((url, json))
                    if url.endswith("/v1/chat/completions"):
                        return _FakeHTTPResponse(
                            200,
                            {
                                "choices": [{"message": {"content": '{"ok": true}'}}],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                            },
                        )
                    # Simulate strict Anthropic gateway rejecting cache_control / thinking on first attempt
                    if "thinking" in json or any("cache_control" in b for b in json.get("system", [])):
                        return _FakeHTTPResponse(400, {"error": "unsupported field"})
                    return _FakeHTTPResponse(
                        200,
                        {
                            "content": [{"type": "text", "text": '{"ok": "fallback"}'}],
                            "usage": {"input_tokens": 80, "output_tokens": 15},
                        },
                    )

                async def aclose(self) -> None:
                    pass

            router._client = _FakeClient()
            router._key_cycles[1] = iter(["k1", "k1"]).__iter__()  # type: ignore[assignment]
            router._key_cycles[2] = iter(["k2", "k2"]).__iter__()  # type: ignore[assignment]

            try:
                r1 = asyncio.run(
                    router.complete(
                        tier=1,
                        system_prompt="sys",
                        cached_prefix="",
                        messages=[{"role": "user", "content": "ping"}],
                        worker_session="s1",
                        pattern="triage",
                        repo="demo",
                        tools=OPENAI_TOOL_SCHEMAS,
                        tool_choice="none",
                    )
                )
                self.assertEqual(calls[0][0], "http://openharmonyctf.tsinghua.edu.cn/v1/chat/completions")
                self.assertNotIn("tools", calls[0][1])
                self.assertEqual(r1.text, '{"ok": true}')

                r2 = asyncio.run(
                    router.complete(
                        tier=2,
                        system_prompt="sys",
                        cached_prefix="prefix",
                        messages=[{"role": "user", "content": "ping"}],
                        worker_session="s2",
                        pattern="deep",
                        repo="demo",
                        tools=OPENAI_TOOL_SCHEMAS,
                        tool_choice="none",
                    )
                )
                self.assertEqual(r2.text, '{"ok": "fallback"}')
                self.assertEqual(calls[-1][0], "http://openharmonyctf.tsinghua.edu.cn/v1/messages")
                self.assertNotIn("thinking", calls[-1][1])
                self.assertNotIn("tools", calls[-1][1])

                audit_log = cfg.logs_dir / "llm_audit.jsonl"
                self.assertTrue(audit_log.is_file())
                rows = [json.loads(ln) for ln in audit_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertEqual(len(rows), 2)
                self.assertEqual(rows[0]["currency"], "CNY")
            finally:
                db.close()

    def test_offline_baseline_ref_head_fallback_and_l2_local_ancestor_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "src" / "demo_repo"
            repo.mkdir(parents=True)
            _git(repo, "init")
            _git(repo, "config", "user.email", "test@example.com")
            _git(repo, "config", "user.name", "Tester")
            src = repo / "service.cpp"
            src.write_text("int Foo(int x) {\n    return x;\n}\n", encoding="utf-8")
            _git(repo, "add", "service.cpp")
            _git(repo, "commit", "-m", "init")
            head_sha = _git(repo, "rev-parse", "HEAD")

            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                release_tag="NonExistent-Release-Tag",
                offline_mode=True,
                repos=[RepoTarget("demo_repo", "demo_repo", "SA_IPC")],
            )
            # Untagged offline repo should resolve to HEAD commit instead of failing on release_tag
            resolved = cfg.resolve_baseline_ref("demo_repo")
            self.assertEqual(resolved, head_sha)

            # Offline mode must block remote hydration for missing repos immediately
            self.assertIsNone(ensure_git_repo_ready(cfg, "missing_repo"))

            # SemBisectEngine falls back cleanly to HEAD when given a missing tag
            eng = SemBisectEngine(repo)
            self.assertEqual(eng.resolve_valid_ref("NonExistent-Release-Tag"), "HEAD")

            # validate_level2 accepts real local ancestor commit and rejects fabricated 40-hex SHA
            self.assertEqual(
                CompetitionPlatformClient.validate_level2(head_sha, git_repo_root=repo, baseline_ref=resolved),
                head_sha.lower(),
            )
            with self.assertRaises(SubmissionGuardError):
                CompetitionPlatformClient.validate_level2(
                    "a" * 40,
                    git_repo_root=repo,
                    baseline_ref=resolved,
                )

    def test_submission_ledger_dedup_and_track_attempt_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = AppConfig(workspace_root=root / "ws")
            db = StateDB(cfg.db_path)
            try:
                self.assertFalse(
                    db.has_submitted_answer(game_id=1, challenge_id=10, level=1, answer="a/b.cpp:42")
                )
                db.record_submission(
                    game_id=1,
                    challenge_id=10,
                    finding_id="F1",
                    level=1,
                    answer="a/b.cpp:42",
                    track_id="trk-1",
                    status_label="Accepted",
                    accepted=True,
                )
                self.assertTrue(
                    db.has_submitted_answer(game_id=1, challenge_id=10, level=1, answer="/a/b.cpp:42")
                )
                self.assertEqual(
                    db.count_challenge_submissions(game_id=1, challenge_id=10, track_id="trk-1"),
                    1,
                )

                # Platform live state guard blocks when track attemptsUsed reaches cap
                ch_state = {
                    "tracks": [
                        {
                            "trackId": "trk-1",
                            "levels": [
                                {"level": 1, "status": "Solved", "attemptsUsed": 1},
                                {"level": 2, "status": "Available", "attemptsUsed": 7},
                            ],
                        }
                    ]
                }
                ok, reason = CompetitionPlatformClient.check_challenge_state_guards(
                    ch_state,
                    level=2,
                    track_id="trk-1",
                    max_attempts_per_vuln=10,
                    safe_attempt_cap=7,
                )
                self.assertFalse(ok)
                self.assertIn("attempt cap", reason)
            finally:
                db.close()

    def test_cooldown_requeue_does_not_block_ready_challenges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("repo_a", "repo_b"):
                d = root / "src" / name
                d.mkdir(parents=True)
                (d / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                repos=[
                    RepoTarget("repo_a", "repo_a", "SA_IPC"),
                    RepoTarget("repo_b", "repo_b", "SA_IPC"),
                ],
            )
            db = StateDB(cfg.db_path)
            router = VOIModelRouter(cfg, db)
            orch = CompetitionOrchestrator(cfg, db, router)

            try:
                orch.platform.get_game_details = AsyncMock(  # type: ignore[method-assign]
                    return_value={
                        "challenges": [
                            {"id": 1, "title": "repo_a", "repository": "repo_a", "score": 10},
                            {"id": 2, "title": "repo_b", "repository": "repo_b", "score": 10},
                        ]
                    }
                )
                orch.platform.get_challenge_status = AsyncMock(  # type: ignore[method-assign]
                    return_value={"tracks": [{"trackId": "t1", "levels": [{"level": 1, "status": "Available"}]}]}
                )

                order: list[int] = []
                seen_a = {"count": 0}

                async def _fake_solve(**kwargs: Any) -> dict[str, Any]:
                    cid = int(kwargs["challenge_id"])
                    order.append(cid)
                    if cid == 1 and seen_a["count"] == 0:
                        seen_a["count"] += 1
                        raise CooldownDeferredError("cooldown", ready_at=time.time() + 0.05)
                    return {"challenge_id": cid, "ok": True}

                orch.solve_challenge = _fake_solve  # type: ignore[method-assign]
                res = asyncio.run(
                    orch.solve_all_challenges(game_id=9, dry_run=False, allow_cooldown=True)
                )
                # Challenge #1 deferred -> Challenge #2 runs immediately -> Challenge #1 retries after short cooldown
                self.assertEqual(order, [1, 2, 1])
                self.assertEqual(res["challenges_processed"], 2)
            finally:
                db.close()

    def test_onsite_launcher_sha256_notice_parser_and_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            arc = root / "target.tar.zst.enc"
            arc.write_bytes(b"encrypted-payload-demo")
            digest = hashlib.sha256(b"encrypted-payload-demo").hexdigest()
            sha_file = root / "target.tar.zst.enc.sha256"
            sha_file.write_text(f"{digest}  target.tar.zst.enc\n", encoding="utf-8")

            ok, actual = verify_sha256_file(arc, sha_file)
            self.assertTrue(ok)
            self.assertEqual(actual, digest)

            sha_file.write_text("0" * 64 + "  target.tar.zst.enc\n", encoding="utf-8")
            ok_bad, _ = verify_sha256_file(arc, sha_file)
            self.assertFalse(ok_bad)

            notices = [
                {"id": 1, "time": 100, "content": "请使用 -pass pass:<开赛公告公布的密钥> 解密"},
                {"id": 2, "time": 200, "content": "正式开赛！代码仓解密密钥：OhosFinals#2026! 请自动启动"},
            ]
            self.assertEqual(extract_passphrase_from_notices(notices), "OhosFinals#2026!")

            cmd_notice = [{"id": 3, "time": 300, "message": "openssl enc -d -pass pass:demo123 -in demo.tar.zst.enc"}]
            self.assertEqual(extract_passphrase_from_notices(cmd_notice), "demo123")

            out_dir = root / "out"
            out_dir.mkdir()
            self.assertFalse(is_already_decrypted(out_dir))
            (out_dir / "repo1").mkdir()
            (out_dir / DECRYPT_MARKER_NAME).write_text("{}", encoding="utf-8")
            self.assertTrue(is_already_decrypted(out_dir))

    def test_tools_rg_navigation_and_git_log_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "sub").mkdir(parents=True)
            _git(repo, "init")
            _git(repo, "config", "user.email", "t@example.com")
            _git(repo, "config", "user.name", "T")
            (repo / "sub" / "foo.cpp").write_text(
                "int HelperFunc(int a) {\n    return a + 1;\n}\nint Caller() {\n    return HelperFunc(3);\n}\n",
                encoding="utf-8",
            )
            _git(repo, "add", "sub/foo.cpp")
            _git(repo, "commit", "-m", "add helper")

            tools = RepoReadOnlyTools(repo, release_tag="MissingTag")
            defn = tools.find_definition("HelperFunc", subdir="sub")
            self.assertIn("sub/foo.cpp:1", defn)
            callers = tools.find_callers("HelperFunc", subdir="sub")
            self.assertIn("sub/foo.cpp:5", callers)
            log_out = tools.git_log_file("sub/foo.cpp")
            self.assertIn("add helper", log_out)
            clear_code_files_cache()

    def test_trust_slam_header_unmarshalling_nlohmann_fd_and_weak_auth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "include").mkdir(parents=True)
            (repo / "services").mkdir(parents=True)

            # 1. Inline header Unmarshalling (OH_0day_10 pattern: both Parcel ReadUint32 and stringstream::read(&length) + if (length > 0))
            (repo / "include" / "string_raw_data.h").write_text(
                "class StringRawData {\n"
                "public:\n"
                "    bool Unmarshalling(std::string &out) const {\n"
                "        std::stringstream ss;\n"
                "        uint32_t length = 0;\n"
                "        ss.read(reinterpret_cast<char*>(&length), sizeof(length));\n"
                "        if (length > 0) {\n"
                "            out.resize(length);\n"
                "        }\n"
                "        return true;\n"
                "    }\n"
                "};\n",
                encoding="utf-8",
            )
            # 1b. Constructor initializer list must NOT be parsed as an unlocked function; *_proxy.cpp must be demoted
            (repo / "services" / "data_deal.cpp").write_text(
                "DataDeal::DataDeal(const std::string &dir)\n"
                "    : configDir_(dir)\n"
                "{\n"
                "    initOk_ = false;\n"
                "}\n"
                "void DataDeal::Update() {\n"
                "    std::lock_guard<std::mutex> lock(mtx_);\n"
                "    initOk_ = true;\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "services" / "adapter_proxy.cpp").write_text(
                "bool AdapterProxy::ReadReply(MessageParcel &reply) {\n"
                "    uint32_t cnt = reply.ReadUint32();\n"
                "    std::vector<int> v;\n"
                "    v.resize(cnt);\n"
                "    return true;\n"
                "}\n",
                encoding="utf-8",
            )
            # 2. nlohmann::json unchecked access + untrusted int used as fd
            (repo / "services" / "parser.cpp").write_text(
                "bool ParseAtomic(const nlohmann::json &jsonObject) {\n"
                "    if (jsonObject.contains(\"moduleName\")) {\n"
                "        auto name = jsonObject.at(\"moduleName\").get<std::string>();\n"
                "        return !name.empty();\n"
                "    }\n"
                "    return false;\n"
                "}\n"
                "int ReadFormImage(const nlohmann::json &jsonObject, char *buf) {\n"
                "    int fd = jsonObject.at(\"fd\").get<int>();\n"
                "    lseek(fd, 0, SEEK_SET);\n"
                "    return read(fd, buf, 16);\n"
                "}\n",
                encoding="utf-8",
            )
            # 3. Weak/compat auth gate in stub
            stub_file = repo / "services" / "bms_stub.cpp"
            stub_file.write_text(
                "int BmsStub::HandleGetInfo(MessageParcel &data, MessageParcel &reply) {\n"
                "    auto name = data.ReadString();\n"
                "    if (targetAPIVersion <= 8 || CheckSystemApp()) {\n"
                "        return 0;\n"
                "    }\n"
                "    return -1;\n"
                "}\n",
                encoding="utf-8",
            )

            sinks = analyze_native_sinks(repo)
            sigs_by_file = {e.file_path: set(e.risk_signals) for e in sinks}
            self.assertIn("include/string_raw_data.h", sigs_by_file)
            self.assertTrue(
                any(s.startswith("parcel_unchecked_size_or_index:") for s in sigs_by_file["include/string_raw_data.h"])
            )
            # Constructor initializer list `configDir_` must never appear as a sink symbol
            self.assertFalse(any(e.symbol == "configDir_" for e in sinks))
            # Proxy file must be heavily demoted compared to header/service deserializers
            proxy_scores = [e.score_bonus for e in sinks if e.file_path.endswith("_proxy.cpp")]
            hdr_scores = [e.score_bonus for e in sinks if e.file_path == "include/string_raw_data.h"]
            if proxy_scores:
                self.assertLess(max(proxy_scores), min(hdr_scores))
            all_parser_sigs = {sig for e in sinks if e.file_path == "services/parser.cpp" for sig in e.risk_signals}
            self.assertIn("nlohmann_json_unchecked_type_abort", all_parser_sigs)
            self.assertIn("untrusted_int_as_fd", all_parser_sigs)

            handlers = analyze_stub_file(stub_file, repo)
            self.assertEqual(len(handlers), 1)
            self.assertTrue(handlers[0].weak_auth_gate)

    def test_generic_repo_discovery_renamed_dirs_and_content_archetypes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            oh = root / "ohos_renamed_tree"

            # 1. Arbitrary renamed top-level directory (not in any hardcoded list!) with a pure C driver repo
            drv = oh / "contest_2026_targets" / "custom_kernel" / "usb_driver"
            (drv / "src").mkdir(parents=True)
            _git(drv, "init")
            _git(drv, "config", "user.email", "t@example.com")
            _git(drv, "config", "user.name", "T")
            (drv / "src" / "drv.c").write_text(
                "int UsbIoctl(void *user_ptr, int len) {\n"
                "    char buf[32];\n"
                "    copy_from_user(buf, user_ptr, len);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            _git(drv, "add", "src/drv.c")
            _git(drv, "commit", "-m", "init drv")

            # 2. Subdir match even when the parent repo folder has a totally different name
            eng = oh / "renamed_bundle" / "totally_different_name"
            (eng / "ecmascript" / "regexp").mkdir(parents=True)
            (eng / "ecmascript" / "regexp" / "re.cpp").write_text("int ParseRe() { return 0; }\n", encoding="utf-8")

            # 3. Manifest XML mapping for an opaque directory path
            manifest_repo = oh / "opaque_dir_99"
            (manifest_repo / "sa_profile").mkdir(parents=True)
            (manifest_repo / "sa_profile" / "100.json").write_text('{"process":"demo","systemability":[{"name":"100"}]}', encoding="utf-8")
            (oh / "manifest.xml").write_text(
                '<manifest><project name="special_manifest_repo" path="opaque_dir_99" /></manifest>',
                encoding="utf-8",
            )

            cfg = AppConfig(workspace_root=root / "ws", ohos_source_root=oh, repos=[])

            t_drv = _infer_repo_target(cfg, {"title": "custom_kernel_usb_driver", "repository": "custom_kernel_usb_driver"})
            self.assertIsNotNone(t_drv)
            assert t_drv is not None
            self.assertEqual(t_drv.rel_path, "contest_2026_targets/custom_kernel/usb_driver")
            self.assertEqual(t_drv.archetype, "NATIVE_LIB")
            self.assertIsNotNone(t_drv.baseline_ref)

            t_eng = _infer_repo_target(cfg, {"title": "ecmascript/regexp", "repository": "arkcompiler_ets_runtime"})
            self.assertIsNotNone(t_eng)
            assert t_eng is not None
            self.assertEqual(t_eng.rel_path, "renamed_bundle/totally_different_name")
            self.assertEqual(t_eng.subdir, "ecmascript/regexp")
            self.assertEqual(t_eng.archetype, "ENGINE_SUBDIR")

            t_man = _infer_repo_target(cfg, {"title": "special_manifest_repo", "repository": "special_manifest_repo"})
            self.assertIsNotNone(t_man)
            assert t_man is not None
            self.assertEqual(t_man.rel_path, "opaque_dir_99")
            self.assertEqual(t_man.archetype, "SA_IPC")

    def test_pruned_walker_outline_git_show_and_multilang_cartographer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "src" / "polyglot_repo"
            (repo / "src").mkdir(parents=True)
            (repo / "unittest").mkdir(parents=True)
            _git(repo, "init")
            _git(repo, "config", "user.email", "t@example.com")
            _git(repo, "config", "user.name", "T")

            (repo / "src" / "net.rs").write_text(
                "pub unsafe fn decode_slice(ptr: *const u8, len: usize) -> &'static [u8] {\n"
                "    let s = std::slice::from_raw_parts(ptr, len);\n"
                "    return s;\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "src" / "bridge.ets").write_text(
                "export function runUserScript(code: string) {\n"
                "    const res = eval(code);\n"
                "    return res;\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "src" / "drv.c").write_text(
                "int HdfDispatch(void *data, int n) {\n"
                "    char out[64];\n"
                "    copy_from_user(out, data, n);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "unittest" / "ignored_test.cpp").write_text("int TestOnly() { return 0; }\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "v1 baseline")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # Add a post-baseline commit to verify git_show_commit strictly blocks future commits!
            (repo / "src" / "drv.c").write_text(
                "int HdfDispatch(void *data, int n) {\n"
                "    if (n < 0 || n > 64) return -1;\n"
                "    char out[64];\n"
                "    copy_from_user(out, data, n);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            _git(repo, "add", "src/drv.c")
            _git(repo, "commit", "-m", "future fix")
            future_sha = _git(repo, "rev-parse", "HEAD")

            # Pruned walker skips .git and unittest completely
            walked = [p.relative_to(repo).as_posix() for p in walk_repo_files(repo)]
            self.assertIn("src/net.rs", walked)
            self.assertNotIn("unittest/ignored_test.cpp", walked)
            self.assertFalse(any(".git/" in w for w in walked))

            # Tools: get_file_outline, find_files, and ancestor-restricted git_show_commit
            tools = RepoReadOnlyTools(repo, release_tag=base_sha)
            self.assertIn("decode_slice", tools.get_file_outline("src/net.rs"))
            self.assertIn("runUserScript", tools.get_file_outline("src/bridge.ets"))
            self.assertIn("HdfDispatch", tools.get_file_outline("src/drv.c"))
            ff = tools.find_files("*.rs")
            self.assertIn("src/net.rs", ff)
            self.assertNotIn(".git/", ff)
            self.assertIn("v1 baseline", tools.git_show_commit(base_sha, file_path="src/drv.c"))
            self.assertIn("not an ancestor", tools.git_show_commit(future_sha, file_path="src/drv.c"))

            # Multi-language + NATIVE_LIB Cartographer maps C driver + Rust unsafe + ArkTS sinks in one pass
            idx = RepoFileIndex.build(repo)
            ml = analyze_multilang_sinks(repo, rust_files=idx.rust_files, js_ts_files=idx.js_ts_files)
            self.assertEqual({e.file_path for e in ml}, {"src/net.rs", "src/bridge.ets"})

            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                repos=[RepoTarget("polyglot_repo", "polyglot_repo", "NATIVE_LIB", baseline_ref=base_sha)],
            )
            db = StateDB(cfg.db_path)
            try:
                carto = TrustSlamCartographer(cfg, db)
                nodes = carto.map_repository(cfg.repos[0])
                mapped_files = {n.file_path for n in nodes}
                self.assertTrue({"src/drv.c", "src/net.rs", "src/bridge.ets"}.issubset(mapped_files))
            finally:
                db.close()

    def test_diversify_frontier_prevents_single_file_monopoly(self) -> None:
        # 10 high-priority stubs in one file vs 2 medium-priority parser nodes in distinct files
        nodes = [
            SurfaceNode(
                node_id=f"r::host::{i}",
                repo="r",
                module_group="m1",
                archetype="SA_IPC",
                file_path="services/installd_host.cpp",
                start_line=i * 10 + 1,
                end_line=i * 10 + 8,
                symbol=f"Handle{i}",
                priority_score=150.0 - i,
            )
            for i in range(10)
        ] + [
            SurfaceNode(
                node_id="r::parser::1",
                repo="r",
                module_group="m2",
                archetype="NATIVE_SINK",
                file_path="services/module_profile.cpp",
                start_line=10,
                end_line=40,
                symbol="ParserAtomicModuleConfig",
                priority_score=78.8,
            ),
            SurfaceNode(
                node_id="r::hdr::1",
                repo="r",
                module_group="m3",
                archetype="NATIVE_SINK",
                file_path="include/string_raw_data.h",
                start_line=41,
                end_line=52,
                symbol="Unmarshalling",
                priority_score=73.9,
            ),
        ]
        selected = diversify_frontier(nodes, max_nodes=6, per_file_decay=15.0, max_per_file=4)
        files = [n.file_path for n in selected]
        self.assertEqual(files.count("services/installd_host.cpp"), 4)
        self.assertIn("services/module_profile.cpp", files)
        self.assertIn("include/string_raw_data.h", files)

    def test_runtime_hardening_iso_notices_async_poll_and_sdk_proxy_demotion(self) -> None:
        from arkhound.controller.competition_mode import _extract_status_label, _extract_track_id
        from arkhound.infra.trust_slam.net_media_parser import analyze_dsoftbus_repo

        # 1. ISO-8601 notice timestamps must not raise ValueError and must sort newest-first
        iso_notices = [
            {"id": 1, "time": "2026-12-20T08:00:00Z", "content": "占位：密钥为 <开赛公告公布的密钥>"},
            {"id": 2, "time": "2026-12-20T09:00:00+08:00", "content": "正式密钥：RealISOKey#2026"},
        ]
        self.assertEqual(extract_passphrase_from_notices(iso_notices), "RealISOKey#2026")

        # 2. Wrapped notices response (`{"data": [...]}`) and async Pending->Accepted polling
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "src" / "demo_repo"
            (repo / "core" / "auth").mkdir(parents=True)
            (repo / "sdk" / "bus_center" / "ipc" / "standard" / "src").mkdir(parents=True)
            (repo / "core" / "auth" / "auth_parser.c").write_text(
                "int32_t ProcessAuthData(const uint8_t *buf, uint32_t len) {\n"
                "    uint32_t total = len * 2;\n"
                "    uint8_t *dst = (uint8_t *)SoftBusMalloc(total);\n"
                "    if (dst == NULL) { return -1; }\n"
                "    memcpy_s(dst, total, buf, total);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "sdk" / "bus_center" / "ipc" / "standard" / "src" / "bus_center_server_proxy_standard.cpp").write_text(
                "int32_t BusCenterServerProxy::ReadReply(MessageParcel &reply, uint8_t *out) {\n"
                "    uint32_t len = reply.ReadUint32();\n"
                "    memcpy_s(out, len, reply.ReadRawData(len), len);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )

            # Verify core/ network parser ranks above sdk/ proxy_standard
            net_entries = analyze_dsoftbus_repo(repo)
            sink_entries = analyze_native_sinks(repo)
            core_score = max(e.score_bonus for e in net_entries if "core/auth" in e.file_path)
            sdk_proxy_scores = [e.score_bonus for e in sink_entries if "proxy_standard" in e.file_path]
            self.assertTrue(sdk_proxy_scores)
            self.assertGreater(core_score, sdk_proxy_scores[0])

            # Verify wrapped notices + async Pending->Accepted poll loop + trackId extraction from polledStatus
            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                repos=[RepoTarget("demo_repo", "demo_repo", "DSOFTBUS_NET")],
            )
            db = StateDB(cfg.db_path)
            client = CompetitionPlatformClient(cfg, db)
            try:
                client._request_json = AsyncMock(  # type: ignore[method-assign]
                    return_value={"data": iso_notices}
                )
                fetched = asyncio.run(client.get_notices(7))
                self.assertEqual(len(fetched), 2)
                self.assertEqual(extract_passphrase_from_notices(fetched), "RealISOKey#2026")

                db.upsert_finding(
                    FindingRecord(
                        finding_id="FND-poll-1",
                        node_id="n1",
                        repo="demo_repo",
                        file_path="core/auth/auth_parser.c",
                        trigger_line=5,
                        title="t",
                        root_cause="rc",
                        falsify_verdict="SURVIVED",
                    )
                )
                client.get_challenge_status = AsyncMock(  # type: ignore[method-assign]
                    return_value={"tracks": [{"trackId": "tr-9", "levels": [{"level": 1, "status": "Unsolved", "attemptsUsed": 0}]}]}
                )
                client.get_config = AsyncMock(return_value={"apiPublicKey": None})  # type: ignore[method-assign]
                client._request_json = AsyncMock(return_value={"id": 501, "status": "Pending"})  # type: ignore[method-assign]
                client.poll_submission_status = AsyncMock(  # type: ignore[method-assign]
                    side_effect=[{"status": "Pending"}, {"status": "Accepted", "trackId": "tr-9"}]
                )
                res = asyncio.run(
                    client.submit_level(
                        game_id=7,
                        challenge_id=1,
                        finding_id="FND-poll-1",
                        level=1,
                        answer="core/auth/auth_parser.c:5",
                        dry_run=False,
                    )
                )
                self.assertEqual(_extract_status_label(res), "Accepted")
                self.assertEqual(_extract_track_id(res), "tr-9")
                self.assertEqual(_extract_status_label({"status": "Accepted"}), "Accepted")
            finally:
                db.close()

    def test_verification_tools_markdown_passphrase_and_hard_escalation(self) -> None:
        from arkhound.controller.observer import Observer
        from arkhound.controller.scheduler import CyberneticScheduler
        from arkhound.harness.patterns import build_deep_audit_task, build_falsifier_task
        from arkhound.harness.runner import WorkerResult

        # 1. Markdown bold & trailing period passphrase extraction
        self.assertEqual(
            extract_passphrase_from_notices([{"id": 1, "time": "2026-12-20T09:00:00Z", "content": "解密密钥：**Ohos2026!**"}]),
            "Ohos2026!",
        )
        self.assertEqual(
            extract_passphrase_from_notices([{"id": 2, "time": "2026-12-20T09:00:00Z", "content": "Decryption key: `MyKey_99`."}]),
            "MyKey_99",
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "src" / "hard_repo"
            (repo / "include").mkdir(parents=True)
            (repo / "src").mkdir(parents=True)
            (repo / "include" / "limits.h").write_text(
                "#define MAX_FRAME_LEN 256\n"
                "struct FrameDesc {\n"
                "    uint32_t width;\n"
                "    int32_t offset;\n"
                "};\n",
                encoding="utf-8",
            )
            (repo / "src" / "engine.cpp").write_text(
                "#include \"limits.h\"\n"
                "void LowSink(uint8_t *dst, const uint8_t *src, int32_t off, uint32_t len) {\n"
                "    memcpy(dst + off, src, len);\n"
                "}\n"
                "void MidHelper(uint8_t *dst, const uint8_t *src, int32_t off, uint32_t len) {\n"
                "    if (len > MAX_FRAME_LEN) return;\n"
                "    LowSink(dst, src, off, len);\n"
                "}\n"
                "int PublicApi(uint8_t *dst, const uint8_t *src, int32_t off, uint32_t len) {\n"
                "    MidHelper(dst, src, off, len);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )

            tools = RepoReadOnlyTools(repo)
            # 2. resolve_constant_or_type
            c_out = tools.resolve_constant_or_type("MAX_FRAME_LEN")
            self.assertIn("include/limits.h:1", c_out)
            self.assertIn("256", c_out)
            s_out = tools.resolve_constant_or_type("FrameDesc")
            self.assertIn("struct FrameDesc", s_out)
            self.assertIn("int32_t offset", s_out)

            # 3. trace_call_chain (2 hops: PublicApi -> MidHelper -> LowSink)
            chain = tools.trace_call_chain("LowSink", max_depth=2)
            self.assertIn("MidHelper", chain)
            self.assertIn("PublicApi", chain)
            self.assertIn("MAX_FRAME_LEN", chain)

            # 4. verify_bounds_math (exact C bit-width arithmetic & safety)
            math_ok = tools.verify_bounds_math(
                variables={"count": 0x08000001, "width": 100, "yOffset": -50},
                expressions={
                    "allocBytes": "u32(count * 32)",
                    "newWidth": "i32(width + yOffset)",
                    "newY": "i32(0 + yOffset)",
                },
                checks=["allocBytes == 32", "newWidth >= 1", "newY < 0"],
            )
            self.assertIn("ALL_CHECKS_SAT", math_ok)
            math_err = tools.verify_bounds_math(
                variables={"a": 1},
                expressions={"bad": "__import__('os').system('echo hi')"},
            )
            self.assertIn("[ERROR]", math_err)

            # 5. Observer programmatic evidence reference verification
            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                repos=[RepoTarget("hard_repo", "hard_repo", "NATIVE_LIB")],
            )
            db = StateDB(cfg.db_path)
            try:
                obs = Observer(db, repo)
                v_cnt, broken = obs.verify_evidence_refs(
                    ["src/engine.cpp:3: real memcpy", "limits.h:1: real macro basename", "src/ghost.cpp:999: hallucinated"],
                    default_file="src/engine.cpp",
                )
                self.assertEqual(v_cnt, 2)
                self.assertEqual(broken, ["src/ghost.cpp:999"])

                # 6. Concise onsite prompts omit unused remediation field
                node = SurfaceNode(
                    node_id="hard_repo::PublicApi",
                    repo="hard_repo",
                    module_group="src",
                    archetype="NATIVE_SINK",
                    file_path="src/engine.cpp",
                    start_line=9,
                    end_line=12,
                    symbol="PublicApi",
                    priority_score=80.0,
                )
                db.upsert_surface_nodes([node])
                p_onsite = build_deep_audit_task(node, "code", [], concise=True)
                self.assertNotIn('"remediation"', p_onsite)
                f_dummy = FindingRecord(
                    finding_id="FND-c1",
                    node_id=node.node_id,
                    repo="hard_repo",
                    file_path="src/engine.cpp",
                    trigger_line=3,
                    title="t",
                    root_cause="rc",
                )
                fp_onsite = build_falsifier_task(f_dummy, node, "code", concise=True)
                self.assertNotIn('"remediation"', fp_onsite)

                # 7. Hard-challenge Tier-2 -> Tier-3 escalation recovers multi-hop finding
                router = VOIModelRouter(cfg, db)
                sched = CyberneticScheduler(cfg, db, router)
                calls: list[tuple[str, int]] = []

                async def _fake_run(**kwargs: Any) -> WorkerResult:
                    pat = str(kwargs["pattern"])
                    tier = int(kwargs["tier"])
                    calls.append((pat, tier))
                    if pat == "deep_audit":
                        txt = json.dumps(
                            {
                                "verdict": "CLEAN",
                                "confidence": 0.4,
                                "needs_escalation": True,
                                "uncertainties": ["Need to trace PublicApi -> MidHelper -> LowSink negative offset"],
                                "findings": [],
                            }
                        )
                    elif pat == "deep_escalate":
                        txt = json.dumps(
                            {
                                "verdict": "CANDIDATE",
                                "confidence": 0.9,
                                "findings": [
                                    {
                                        "file_path": "src/engine.cpp",
                                        "trigger_line": 3,
                                        "title": "Negative offset underflow in LowSink",
                                        "root_cause": "off can be negative across PublicApi -> MidHelper -> LowSink",
                                        "root_predicate": "off < 0 reaches memcpy(dst + off)",
                                        "cwe_id": "CWE-787",
                                        "severity_est": "HIGH",
                                        "confidence": 0.9,
                                    }
                                ],
                            }
                        )
                    else:
                        txt = json.dumps(
                            {
                                "verdict": "SURVIVED",
                                "confidence": 0.92,
                                "verified_trigger_line": 3,
                                "verified_cwe_id": "CWE-787",
                                "verified_severity": "HIGH",
                                "disproof_or_proof_evidence": ["src/engine.cpp:3: memcpy(dst + off, src, len)"],
                                "reason": "Verified",
                                "refined_root_predicate": "off < 0 reaches memcpy(dst + off)",
                            }
                        )
                    return WorkerResult(
                        session_id=f"{pat}-sess",
                        pattern=pat,
                        tier=tier,
                        final_text=f"```json\n{txt}\n```",
                        turns_used=3,
                        total_cost_usd=0.0,
                        jsonl_log_path=root / "ws" / "x.jsonl",
                    )

                sched.runner.run = _fake_run  # type: ignore[method-assign]
                survived = asyncio.run(sched.audit_single_node(node, module_prefix="", mode="onsite", skip_triage=True))
                self.assertEqual(len(survived), 1)
                self.assertEqual(calls, [("deep_audit", 2), ("deep_escalate", 3), ("falsify", 3)])

                # 8. Compositional static signals: reentrant callback in container loop + widening pointer cast unit mismatch
                (repo / "src" / "comp_signals.cpp").write_text(
                    "void Dispatcher::Dispatch(const Event &ev) {\n"
                    "    for (const auto &listener : registry_.GetListeners()) {\n"
                    "        listener->OnEvent(ev);\n"
                    "    }\n"
                    "}\n"
                    "void AudioPipe::Ingest(uint8_t *slot, const float *in, uint32_t totalSamples) {\n"
                    "    if (slot == nullptr || in == nullptr) {\n"
                    "        return;\n"
                    "    }\n"
                    "    PackFloat(reinterpret_cast<float *>(slot), in, totalSamples);\n"
                    "}\n",
                    encoding="utf-8",
                )
                comp_entries = analyze_native_sinks(repo)
                sigs_by_sym = {e.symbol.split("::")[-1]: e.risk_signals for e in comp_entries}
                self.assertIn("reentrant_callback_in_container_loop", sigs_by_sym.get("Dispatch", []))
                self.assertIn("widening_ptr_cast_unit_mismatch_risk", sigs_by_sym.get("Ingest", []))

                # 9. SemBisect ignores unrelated banner/constant commit & promotes earlier blame anchor
                _git(repo, "init")
                _git(repo, "config", "user.email", "t@example.com")
                _git(repo, "config", "user.name", "T")
                (repo / "src" / "pipe.cpp").write_text(
                    "int SafeBase() { return 0; }\n", encoding="utf-8"
                )
                _git(repo, "add", "src/pipe.cpp")
                _git(repo, "commit", "-m", "init")
                (repo / "src" / "pipe.cpp").write_text(
                    "int SafeBase() { return 0; }\n"
                    "void BuggyIngest(uint8_t *dst, const uint8_t *src, uint32_t n) {\n"
                    "    memcpy(dst, src, n * 4);\n"
                    "}\n",
                    encoding="utf-8",
                )
                _git(repo, "add", "src/pipe.cpp")
                _git(repo, "commit", "-m", "feat: add BuggyIngest")
                true_intro = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
                # Add a top-of-file constant banner commit that does NOT touch BuggyIngest
                orig_pipe = (repo / "src" / "pipe.cpp").read_text(encoding="utf-8")
                (repo / "src" / "pipe.cpp").write_text(
                    "/* banner */\nstatic constexpr int VER = 1;\n" + orig_pipe, encoding="utf-8"
                )
                _git(repo, "add", "src/pipe.cpp")
                _git(repo, "commit", "-m", "chore: add version constant banner")

                from arkhound.infra.git_archaeology.sem_bisect import SemBisectEngine

                eng = SemBisectEngine(repo)
                # Even if an imperfect oracle returns False once on mid=0, anchor rescue promotes `true_intro`!
                call_idx = {"n": 0}

                async def _noisy_eval(snap: str, diff: str, pred: str) -> tuple[bool, str]:
                    call_idx["n"] += 1
                    if call_idx["n"] == 1:
                        return False, "noisy first eval"
                    return ("n * 4" in snap), "flaw present"

                bres = asyncio.run(
                    eng.semantic_bisect(
                        ref="HEAD",
                        file_path="src/pipe.cpp",
                        trigger_line=5,
                        predicate="n * 4 overflows dst",
                        evaluator=_noisy_eval,
                        func_start=1,
                        func_end=20,
                        symbol_hint="BuggyIngest",
                    )
                )
                self.assertEqual(bres.introducing_commit, true_intro)

                # 9b. File-creation commit (`A`) + later unrelated banner commit must NOT invert history order!
                (repo / "src" / "fresh_bug.cpp").write_text(
                    "void FreshBug(uint8_t *dst, const uint8_t *src, uint32_t n) {\n"
                    "    memcpy(dst, src, n * 4);\n"
                    "}\n",
                    encoding="utf-8",
                )
                _git(repo, "add", "src/fresh_bug.cpp")
                _git(repo, "commit", "-m", "feat: create fresh_bug.cpp")
                fresh_intro = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
                (repo / "src" / "fresh_bug.cpp").write_text(
                    "/* banner */\nstatic constexpr int FRESH_VER = 1;\n\n"
                    "void FreshBug(uint8_t *dst, const uint8_t *src, uint32_t n) {\n"
                    "    memcpy(dst, src, n * 4);\n"
                    "}\n",
                    encoding="utf-8",
                )
                _git(repo, "add", "src/fresh_bug.cpp")
                _git(repo, "commit", "-m", "chore: add fresh version banner")
                fresh_hist = eng.extract_semantic_history("HEAD", "src/fresh_bug.cpp", 4, 6, symbol_hint="FreshBug")
                self.assertEqual([r.sha for r in fresh_hist], [fresh_intro])
            finally:
                db.close()

    def test_zero_copy_virtual_sharding_and_two_level_frontier_diversity(self) -> None:
        from arkhound.controller.scheduler import diversify_frontier
        from arkhound.harness.patterns import build_module_prefix
        from arkhound.infra.trust_slam import (
            TrustSlamCartographer,
            assign_file_to_shard,
            build_shard_context_summary,
            partition_repo_into_shards,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Small repo stays as a single `.` shard
            small_repo = root / "src" / "small_repo"
            (small_repo / "src").mkdir(parents=True)
            for i in range(5):
                (small_repo / "src" / f"mod_{i}.cpp").write_text(f"int f{i}() {{ return {i}; }}\n", encoding="utf-8")
            small_shards = partition_repo_into_shards(small_repo)
            self.assertEqual(list(small_shards.keys()), ["."])
            self.assertEqual(small_shards["."].src_count, 5)

            # 2. Large multi-subsystem repo splits cleanly by BUILD.gn & subdivides oversized modules
            big_repo = root / "src" / "big_repo"
            # Subsystem A: auth (BUILD.gn + src/ + include/ should share ONE shard `core/auth`)
            (big_repo / "core" / "auth" / "src").mkdir(parents=True)
            (big_repo / "core" / "auth" / "include").mkdir(parents=True)
            (big_repo / "core" / "auth" / "BUILD.gn").write_text("# auth build\n", encoding="utf-8")
            (big_repo / "core" / "auth" / "include" / "auth.h").write_text("int AuthParse(const uint8_t *p, int n);\n", encoding="utf-8")
            for i in range(6):
                (big_repo / "core" / "auth" / "src" / f"auth_{i}.cpp").write_text(
                    f"void AuthSink{i}(uint8_t *dst, const uint8_t *src, uint32_t n) {{\n"
                    f"    uint8_t *buf = static_cast<uint8_t *>(malloc(n * 4));\n"
                    f"    memcpy(buf, src, n * 4);\n"
                    f"    memcpy(dst, buf, n);\n"
                    f"}}\n",
                    encoding="utf-8",
                )
            # Subsystem B: oversized `core/bus` (32 src files across sub1 & sub2 -> auto-splits into 2 shards)
            (big_repo / "core" / "bus").mkdir(parents=True)
            (big_repo / "core" / "bus" / "BUILD.gn").write_text("# bus build\n", encoding="utf-8")
            for sub_name in ("sub1", "sub2"):
                (big_repo / "core" / "bus" / "src" / sub_name).mkdir(parents=True)
                for i in range(16):
                    (big_repo / "core" / "bus" / "src" / sub_name / f"bus_{i}.cpp").write_text(
                        f"void Bus{sub_name}{i}(uint8_t *dst, const uint8_t *src, uint32_t n) {{\n"
                        f"    uint8_t *buf = static_cast<uint8_t *>(malloc(n * 4));\n"
                        f"    memcpy(buf, src, n * 4);\n"
                        f"    memcpy(dst, buf, n);\n"
                        f"}}\n",
                        encoding="utf-8",
                    )
            # Subsystem C: codec plugin (BUILD.gn + 4 src files)
            (big_repo / "plugins" / "avif" / "src").mkdir(parents=True)
            (big_repo / "plugins" / "avif" / "BUILD.gn").write_text("# avif build\n", encoding="utf-8")
            for i in range(4):
                (big_repo / "plugins" / "avif" / "src" / f"avif_{i}.cpp").write_text(
                    f"void AvifDec{i}(uint8_t *dst, const uint8_t *src, uint32_t n) {{\n"
                    f"    uint8_t *buf = static_cast<uint8_t *>(malloc(n * 4));\n"
                    f"    memcpy(buf, src, n * 4);\n"
                    f"    memcpy(dst, buf, n);\n"
                    f"}}\n",
                    encoding="utf-8",
                )

            shards = partition_repo_into_shards(big_repo, small_repo_threshold=35, max_src_files=28)
            self.assertIn("core/auth", shards)
            self.assertIn("plugins/avif", shards)
            # Oversized core/bus (32 files > 28) subdivided into sub1 & sub2
            self.assertTrue(any("sub1" in k for k in shards), f"Expected sub1 split in {list(shards.keys())}")
            self.assertTrue(any("sub2" in k for k in shards), f"Expected sub2 split in {list(shards.keys())}")
            # Header + source in core/auth belong to the SAME shard
            self.assertEqual(assign_file_to_shard("core/auth/include/auth.h", shards), "core/auth")
            self.assertEqual(assign_file_to_shard("core/auth/src/auth_0.cpp", shards), "core/auth")

            # 3. Cartographer tags shard_id & aligns module_group on NATIVE_LIB
            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                repos=[RepoTarget("big_repo", "big_repo", "NATIVE_LIB")],
            )
            db = StateDB(cfg.db_path)
            try:
                carto = TrustSlamCartographer(cfg, db)
                nodes = carto.map_repository(cfg.repos[0])
                self.assertTrue(nodes)
                node_shards = {str(n.auth_summary.get("shard_id")) for n in nodes}
                self.assertIn("core/auth", node_shards)
                self.assertIn("plugins/avif", node_shards)
                auth_node = next(n for n in nodes if n.auth_summary.get("shard_id") == "core/auth")
                self.assertEqual(auth_node.module_group, "core/auth")

                # 4. Two-level diversify_frontier prevents 1 noisy shard from starving siblings
                fake_nodes: list[SurfaceNode] = []
                for i in range(10):
                    fake_nodes.append(
                        SurfaceNode(
                            node_id=f"bus-{i}",
                            repo="big_repo",
                            module_group="core/bus/src/sub1",
                            archetype="NATIVE_SINK",
                            file_path=f"core/bus/src/sub1/bus_{i}.cpp",
                            start_line=1,
                            end_line=10,
                            symbol=f"Bus{i}",
                            auth_summary={"shard_id": "core/bus/src/sub1"},
                            priority_score=95.0 - i * 0.5,
                        )
                    )
                for sid, base_p in (("core/auth", 86.0), ("plugins/avif", 84.0), ("core/bus/src/sub2", 82.0)):
                    for j in range(3):
                        fake_nodes.append(
                            SurfaceNode(
                                node_id=f"{sid}-{j}",
                                repo="big_repo",
                                module_group=sid,
                                archetype="NATIVE_SINK",
                                file_path=f"{sid}/f_{j}.cpp",
                                start_line=1,
                                end_line=10,
                                symbol=f"Sym{j}",
                                auth_summary={"shard_id": sid},
                                priority_score=base_p - j,
                            )
                        )
                picked = diversify_frontier(
                    fake_nodes,
                    max_nodes=8,
                    per_file_decay=15.0,
                    max_per_file=4,
                    per_shard_decay=10.0,
                    max_per_shard=2,
                )
                self.assertEqual(len(picked), 8)
                picked_shards = {str(n.auth_summary.get("shard_id")) for n in picked}
                self.assertEqual(picked_shards, {"core/bus/src/sub1", "core/auth", "plugins/avif", "core/bus/src/sub2"})

                # 5. build_module_prefix includes Virtual Mini-Repo Scope + subdir/contract guidance
                ctx = build_shard_context_summary(shards["core/auth"])
                prefix = build_module_prefix("big_repo", "core/auth", "NATIVE_SINK", [auth_node], shard_context=ctx)
                self.assertIn("Virtual Mini-Repo Scope", prefix)
                self.assertIn('subdir="core/auth"', prefix)
                self.assertIn("requires`/`ensures", prefix)
                self.assertIn("core/auth/include/auth.h", prefix)
            finally:
                db.close()

    def test_information_theoretic_auditing_primitives(self) -> None:
        from arkhound.controller.scheduler import CyberneticScheduler
        from arkhound.harness.patterns import build_module_prefix
        from arkhound.harness.runner import WorkerResult
        from arkhound.infra.info_theory import (
            OnlineShardEntropyTracker,
            code_structural_entropy,
            compute_disagreement_jsd,
            delta_2d_structural_entropy,
            ib_compress_source_slice,
        )
        from arkhound.infra.trust_slam import build_shard_context_summary, partition_repo_into_shards

        # 1. Exact Li & Pan 2D structural entropy sign checks
        dh_tight = delta_2d_structural_entropy(vol_a=12, cut_a=10, vol_b=12, cut_b=10, w_ab=10, total_vol=200)
        dh_loose = delta_2d_structural_entropy(vol_a=25, cut_a=5, vol_b=25, cut_b=5, w_ab=1, total_vol=50)
        self.assertLess(dh_tight, 0.0)
        self.assertGreater(dh_loose, 0.0)

        # 2. Information-Bottleneck source slice compression preserves exact line numbers & backward deps
        lines: list[str] = ["1: int HandleFrame(uint8_t *dst, const uint8_t *src, uint32_t rawLen) {"]
        lines.append("2:     uint32_t allocLen = rawLen * 4;")
        for ln in range(3, 125):
            if ln % 2 == 0:
                lines.append(f'{ln}:     HILOG_INFO("trace step {ln}");')
            else:
                lines.append(f"{ln}:     // noisy debug comment {ln}")
        lines.append("125:     uint8_t *buf = static_cast<uint8_t *>(malloc(allocLen));")
        lines.append("126:     if (buf == nullptr) { return -1; }")
        for ln in range(127, 155):
            lines.append(f'{ln}:     ZLOGI("more telemetry {ln}");')
        lines.append("155:     memcpy(buf, src, rawLen * 4);")
        lines.append("156:     return 0;")
        lines.append("157: }")
        compressed, meta = ib_compress_source_slice("\n".join(lines), compress_threshold=100)
        self.assertTrue(meta["compressed"])
        self.assertLess(meta["kept_lines"], meta["orig_lines"])
        self.assertIn("2:     uint32_t allocLen = rawLen * 4;", compressed)
        self.assertIn("125:     uint8_t *buf = static_cast<uint8_t *>(malloc(allocLen));", compressed)
        self.assertIn("155:     memcpy(buf, src, rawLen * 4);", compressed)
        self.assertIn("IB-compressed", compressed)

        # 3. Online Expected Information Gain shard tracker adapts live to CLEAN vs SURVIVED
        tracker = OnlineShardEntropyTracker()
        unvisited_delta = tracker.priority_delta("shard_unvisited")
        tracker.mark_dispatched("shard_clean")
        tracker.record_outcome("shard_clean", is_clean=True)
        tracker.mark_dispatched("shard_clean")
        tracker.record_outcome("shard_clean", is_clean=True)
        tracker.mark_dispatched("shard_buggy")
        tracker.record_outcome("shard_buggy", survived_count=1, is_clean=False)
        self.assertLess(tracker.priority_delta("shard_clean"), unvisited_delta)
        self.assertGreater(tracker.priority_delta("shard_buggy"), unvisited_delta)

        # 4. Disagreement Entropy (JSD) triggers automatic T2->T3 escalation & NEEDS_CONTEXT 1-shot tie-breaker
        h_code = code_structural_entropy(
            "if (ptr == nullptr) return -1; std::lock_guard<std::mutex> lk(mu_); memcpy(dst, src + off, len * 4);"
        )
        self.assertGreater(h_code, 1.5)
        jsd, p_stat, p_llm = compute_disagreement_jsd(
            priority_score=92.0,
            risk_signals=["reentrant_callback_in_container_loop", "unchecked_alloc_deref"],
            code_entropy_bits=h_code,
            pre_auth_reads=2,
            privilege_delta=True,
            llm_has_findings=False,
            llm_confidence=0.85,
            turns_used=1,
        )
        self.assertGreaterEqual(jsd, 0.26)
        self.assertGreater(p_stat, 0.70)
        self.assertLess(p_llm, 0.45)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "src" / "it_repo"
            # Build 8 shards (40 src files > 35) where `mod_a` and `mod_b` strongly cross-include each other (ΔH^2D < 0)
            for mod in ("mod_a", "mod_b", "mod_c", "mod_d", "mod_e", "mod_f", "mod_g", "mod_h"):
                (repo / mod / "src").mkdir(parents=True)
                (repo / mod / "include").mkdir(parents=True)
                (repo / mod / "BUILD.gn").write_text("# build\n", encoding="utf-8")
                (repo / mod / "include" / f"{mod}.h").write_text(f"void {mod}_api(void);\n", encoding="utf-8")
                for i in range(5):
                    inc_extra = ""
                    if mod == "mod_a":
                        inc_extra = '#include "mod_b.h"\n'
                    elif mod == "mod_b":
                        inc_extra = '#include "mod_a.h"\n'
                    (repo / mod / "src" / f"{mod}_{i}.cpp").write_text(
                        f'#include "{mod}.h"\n{inc_extra}'
                        f"void {mod}_fn_{i}(uint8_t *dst, const uint8_t *src, uint32_t n) {{\n"
                        f"    if (dst == nullptr) return;\n"
                        f"    memcpy(dst, src, n * 4);\n"
                        f"}}\n",
                        encoding="utf-8",
                    )

            shards = partition_repo_into_shards(repo, small_repo_threshold=35, max_src_files=28)
            self.assertIn("mod_b", shards["mod_a"].coupled_shards)
            self.assertIn("mod_a", shards["mod_b"].coupled_shards)
            ctx_a = build_shard_context_summary(shards["mod_a"])
            pfx_a = build_module_prefix("it_repo", "mod_a", "NATIVE_SINK", [], shard_context=ctx_a)
            self.assertIn("2D Structural Entropy", pfx_a)
            self.assertIn("mod_b", pfx_a)

            # Test JSD escalation (no explicit needs_escalation!) + NEEDS_CONTEXT falsify_resolve tie-breaker
            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                repos=[RepoTarget("it_repo", "it_repo", "NATIVE_LIB")],
            )
            db = StateDB(cfg.db_path)
            try:
                node = SurfaceNode(
                    node_id="it_repo::mod_a_fn_0",
                    repo="it_repo",
                    module_group="mod_a",
                    archetype="NATIVE_SINK",
                    file_path="mod_a/src/mod_a_0.cpp",
                    start_line=3,
                    end_line=6,
                    symbol="mod_a_fn_0",
                    auth_summary={
                        "shard_id": "mod_a",
                        "risk_signals": ["widening_ptr_cast_unit_mismatch_risk", "reentrant_callback_in_container_loop"],
                    },
                    pre_auth_reads=1,
                    privilege_delta=True,
                    priority_score=92.0,
                )
                db.upsert_surface_nodes([node])
                router = VOIModelRouter(cfg, db)
                sched = CyberneticScheduler(cfg, db, router)
                calls: list[str] = []

                async def _fake_run(**kwargs: Any) -> WorkerResult:
                    pat = str(kwargs["pattern"])
                    calls.append(pat)
                    if pat == "deep_audit":
                        # Tier-2 hastily says CLEAN in 1 turn WITHOUT setting needs_escalation!
                        txt = json.dumps({"verdict": "CLEAN", "confidence": 0.72, "needs_escalation": False, "findings": []})
                        turns = 1
                    elif pat == "deep_escalate":
                        txt = json.dumps(
                            {
                                "verdict": "CANDIDATE",
                                "confidence": 0.88,
                                "findings": [
                                    {
                                        "file_path": "mod_a/src/mod_a_0.cpp",
                                        "trigger_line": 5,
                                        "title": "Integer overflow in memcpy size",
                                        "root_cause": "n * 4 wraps uint32_t before memcpy",
                                        "root_predicate": "n * 4 overflows",
                                        "cwe_id": "CWE-190",
                                        "severity_est": "HIGH",
                                        "confidence": 0.88,
                                    }
                                ],
                            }
                        )
                        turns = 3
                    elif pat == "falsify":
                        txt = json.dumps(
                            {
                                "verdict": "NEEDS_CONTEXT",
                                "confidence": 0.55,
                                "reason": "Need caller range of n in mod_b.h",
                            }
                        )
                        turns = 2
                    else:  # falsify_resolve
                        txt = json.dumps(
                            {
                                "verdict": "SURVIVED",
                                "confidence": 0.90,
                                "verified_trigger_line": 5,
                                "verified_cwe_id": "CWE-190",
                                "verified_severity": "HIGH",
                                "disproof_or_proof_evidence": ["mod_a/src/mod_a_0.cpp:5: memcpy(dst, src, n * 4)"],
                                "reason": "Confirmed unguarded n * 4 wrap",
                                "refined_root_predicate": "n * 4 overflows",
                            }
                        )
                        turns = 2
                    return WorkerResult(
                        session_id=f"{pat}-s",
                        pattern=pat,
                        tier=int(kwargs["tier"]),
                        final_text=f"```json\n{txt}\n```",
                        turns_used=turns,
                        total_cost_usd=0.0,
                        jsonl_log_path=root / "ws" / "x.jsonl",
                    )

                sched.runner.run = _fake_run  # type: ignore[method-assign]
                jsd_budget = [2]
                surv = asyncio.run(
                    sched.audit_single_node(
                        node,
                        module_prefix=pfx_a,
                        mode="onsite",
                        skip_triage=True,
                        jsd_budget=jsd_budget,
                    )
                )
                self.assertEqual(len(surv), 1)
                self.assertEqual(jsd_budget[0], 1)
                self.assertEqual(calls, ["deep_audit", "deep_escalate", "falsify", "falsify_resolve"])

                # 5. Pillar 5 & 6: Repo-Adaptive Shannon Surprisal + Deviant-Belief Guard Inconsistency
                from arkhound.infra.info_theory import (
                    compute_guard_inconsistency_surprisal,
                    compute_node_surprisal_bonuses,
                )

                sig_map = {f"common_{i}": ["generic_copy"] for i in range(10)}
                sig_map["rare_toctou"] = ["posix_fs_toctou_check_then_use", "file_size_alloc_partial_read_risk"]
                sb = compute_node_surprisal_bonuses(sig_map)
                self.assertIn("rare_toctou", sb)
                self.assertNotIn("common_0", sb)
                self.assertGreater(sb["rare_toctou"][0], 6.0)

                gb, gbits = compute_guard_inconsistency_surprisal(guarded_siblings=8, total_siblings=9)
                self.assertGreater(gb, 8.0)
                self.assertGreater(gbits, 2.0)

                # 6. Universal OS boundary primitives (TOCTOU, /proc scan, file-size partial read, g_* lock delta)
                (repo / "mod_a" / "src" / "os_sinks.c").write_text(
                    "int32_t LoadBlob(const char *dir, const char *name, uint8_t **out) {\n"
                    "    uint32_t sz = MyFileSize(dir, name);\n"
                    "    uint8_t *buf = (uint8_t *)MyMalloc(sz);\n"
                    "    if (buf == NULL) return -1;\n"
                    "    uint32_t rd = MyFileRead(dir, name, 0, buf, sz);\n"
                    "    if (rd == 0) return -1;\n"
                    "    *out = buf;\n"
                    "    return 0;\n"
                    "}\n"
                    "int32_t MakeDirToctou(const char *path) {\n"
                    "    if (access(path, 0) != -1) return 0;\n"
                    "    if (mkdir(path, 0700) == 0) return 0;\n"
                    "    return -1;\n"
                    "}\n"
                    "int32_t ScanProc(void) {\n"
                    "    DIR *d = opendir(\"/proc\");\n"
                    "    if (!d) return -1;\n"
                    "    while (readdir(d) != NULL) {}\n"
                    "    return 0;\n"
                    "}\n",
                    encoding="utf-8",
                )
                os_entries = analyze_native_sinks(repo / "mod_a" / "src", src_files=[repo / "mod_a" / "src" / "os_sinks.c"])
                os_sigs = {e.symbol: e.risk_signals for e in os_entries}
                self.assertIn("file_size_alloc_partial_read_risk", os_sigs.get("LoadBlob", []))
                self.assertIn("posix_fs_toctou_check_then_use", os_sigs.get("MakeDirToctou", []))
                self.assertIn("procfs_pid_race_scan", os_sigs.get("ScanProc", []))

                # 7. SemBisect Copy-status (`C`) & commit_modifies_symbol_body neighbor-function regression test
                from arkhound.infra.git_archaeology.sem_bisect import SemBisectEngine

                grepo = root / "git_copy_test"
                grepo.mkdir()
                _git(grepo, "init")
                _git(grepo, "config", "user.email", "t@example.com")
                _git(grepo, "config", "user.name", "T")
                header = "".join(f"// Shared Apache-2.0 boilerplate line {i}\n" for i in range(40))
                (grepo / "orig.c").write_text(header + "int OrigFn(void) { return 1; }\n", encoding="utf-8")
                _git(grepo, "add", "orig.c")
                _git(grepo, "commit", "-m", "init orig")
                # Add a new file with the same header (triggers git `C` copy detection under `-M20%`)
                (grepo / "storage.c").write_text(
                    header
                    + "int StorageGet(int sz) {\n"
                    + "    int rd = ReadIt(sz);\n"
                    + "    return sz;\n"
                    + "}\n"
                    + "int NeighborFn(int x) {\n"
                    + "    return x + 1;\n"
                    + "}\n",
                    encoding="utf-8",
                )
                _git(grepo, "add", "storage.c")
                _git(grepo, "commit", "-m", "add storage")
                intro_sha = subprocess.check_output(["git", "-C", str(grepo), "rev-parse", "HEAD"], text=True).strip()
                # Edit ONLY NeighborFn (must NOT fool commit_modifies_symbol_body for StorageGet)
                (grepo / "storage.c").write_text(
                    header
                    + "int StorageGet(int sz) {\n"
                    + "    int rd = ReadIt(sz);\n"
                    + "    return sz;\n"
                    + "}\n"
                    + "int NeighborFn(const int x) {\n"
                    + "    return x + 2;\n"
                    + "}\n",
                    encoding="utf-8",
                )
                _git(grepo, "add", "storage.c")
                _git(grepo, "commit", "-m", "edit neighbor only")
                neighbor_sha = subprocess.check_output(["git", "-C", str(grepo), "rev-parse", "HEAD"], text=True).strip()

                eng = SemBisectEngine(grepo)
                rmap = eng._extract_rename_aware_file_history("HEAD", "storage.c")
                self.assertEqual(rmap[intro_sha].file_path, "storage.c")
                self.assertFalse(eng.commit_modifies_symbol_body(neighbor_sha, "storage.c", "StorageGet"))
                self.assertTrue(eng.commit_modifies_symbol_body(intro_sha, "storage.c", "StorageGet"))

                # 8. Control-theory closed-loop primitives (SignalReliability, CyberneticPID, VERA grounding)
                from arkhound.infra.control_theory import (
                    CyberneticPIDController,
                    SignalReliabilityController,
                    audit_reasoning_grounding,
                )

                sig_ctrl = SignalReliabilityController()
                sig_ctrl.record_node_feedback(["noisy_sig"], survived_count=0, killed_fp_count=3)
                sig_ctrl.record_node_feedback(["good_sig"], survived_count=2, killed_fp_count=0)
                self.assertLess(sig_ctrl.node_gain(["noisy_sig"]), 0.0)
                self.assertGreater(sig_ctrl.node_gain(["good_sig"]), 0.0)

                pid = CyberneticPIDController(target_precision=0.65, base_conf_gate=0.50)
                for _ in range(4):
                    pid.record_step(survived=0, killed_fp=2, duration_s=18.0)
                act_fp = pid.compute_action(remaining_nodes=12, concurrency=4, deadline_monotonic=100.0, now_monotonic=80.0)
                self.assertGreater(act_fp.candidate_conf_gate, 0.50)
                self.assertEqual(act_fp.falsify_turn_delta, 1)
                self.assertEqual(act_fp.deep_turn_delta, -1)

                vera_ok = audit_reasoning_grounding(
                    grepo,
                    file_path="storage.c",
                    trigger_line=43,
                    root_predicate="StorageGet returns sz even when ReadIt returns short read",
                )
                self.assertTrue(vera_ok["grounded"])
                vera_bad = audit_reasoning_grounding(
                    grepo,
                    file_path="storage.c",
                    trigger_line=43,
                    root_predicate="HallucinatedManager::FakeBufferWrite corrupts phantom_array_len_",
                )
                self.assertFalse(vera_bad["grounded"])

                # 9. LLM-callable `inspect_module_shard` tool returns zero-copy shards + 2D Structural Entropy couplings
                it_tools = RepoReadOnlyTools(repo)
                top_sh = it_tools.dispatch("inspect_module_shard", {"path": ""})
                self.assertIn("Zero-Copy Virtual Mini-Repos", top_sh)
                self.assertIn("mod_a", top_sh)
                mod_a_sh = it_tools.dispatch("inspect_module_shard", {"path": "mod_a/src/mod_a_0.cpp"})
                self.assertIn("Virtual Mini-Repo Shard: `mod_a`", mod_a_sh)
                self.assertIn("2D Structural Entropy Coupled Shards", mod_a_sh)
                self.assertIn("mod_b", mod_a_sh)

                # 10. Regression: IB log state machine NEVER swallows real code after unclosed log macro
                unclosed_log = ["1: void Foo(uint8_t *dst, const uint8_t *src, size_t n) {"]
                unclosed_log.extend(f'{ln}:     HILOG_INFO("pad {ln}");' for ln in range(2, 115))
                unclosed_log.append('115:     HILOG_INFO("unclosed macro without semicolon"')
                unclosed_log.append("116:     memcpy(dst, src, n);")
                unclosed_log.append("117: }")
                ib_safe, _ = ib_compress_source_slice("\n".join(unclosed_log), compress_threshold=80)
                self.assertIn("116:     memcpy(dst, src, n);", ib_safe)

                # 11. Regression: TrustSlamCartographer._apply_git_heat genuinely applies pre_baseline_git_heat
                from arkhound.infra.trust_slam import TrustSlamCartographer

                heat_repo = root / "src" / "heat_repo"
                heat_repo.mkdir(parents=True)
                _git(heat_repo, "init")
                _git(heat_repo, "config", "user.email", "t@example.com")
                _git(heat_repo, "config", "user.name", "T")
                for ci in range(3):
                    (heat_repo / "hot.cpp").write_text(
                        f"// rev {ci}\nvoid Hot(uint8_t *d, const uint8_t *s, uint32_t n) {{\n    memcpy(d, s, n);\n}}\n",
                        encoding="utf-8",
                    )
                    _git(heat_repo, "add", "hot.cpp")
                    _git(heat_repo, "commit", "-m", f"fix: bug {ci}")
                h_cfg = AppConfig(
                    workspace_root=root / "ws_heat",
                    ohos_source_root=root / "src",
                    release_tag="HEAD",
                    offline_mode=True,
                    repos=[RepoTarget("heat_repo", "heat_repo", "NATIVE_LIB")],
                )
                h_db = StateDB(h_cfg.db_path)
                try:
                    h_carto = TrustSlamCartographer(h_cfg, h_db)
                    h_node = SurfaceNode(
                        node_id="heat_repo::Hot",
                        repo="heat_repo",
                        module_group="hot.cpp",
                        archetype="NATIVE_SINK",
                        file_path="hot.cpp",
                        start_line=2,
                        end_line=4,
                        symbol="Hot",
                        auth_summary={},
                        priority_score=50.0,
                    )
                    hm = h_carto._apply_git_heat(h_cfg.repos[0], [h_node])
                    self.assertTrue(hm)
                    self.assertGreater(h_node.priority_score, 50.0)
                    self.assertGreater(float(h_node.auth_summary.get("pre_baseline_git_heat", 0.0)), 0.0)
                finally:
                    h_db.close()
            finally:
                db.close()

    def test_rate_limit_and_stream_disconnect_self_healing(self) -> None:
        import os

        from arkhound.controller.scheduler import CyberneticScheduler
        from arkhound.controller.state_db import FindingRecord, SurfaceNode
        from arkhound.harness.model_router import (
            TransientLLMError,
            classify_transient_error,
            is_transient_llm_exception,
        )

        # 1. Classification of Zhipu 1302/1305, HTTP 429, and stream disconnect errors
        is_t, is_rl, is_disc, code, _ = classify_transient_error(
            ValueError('Gateway error payload: {"code": "1302", "message": "并发数过高"}')
        )
        self.assertTrue(is_t and is_rl and not is_disc)
        self.assertEqual(code, 429)

        class _FakeResp:
            def __init__(self, status_code: int, headers: dict[str, str] | None = None) -> None:
                self.status_code = status_code
                self.headers = headers or {}

        class _FakeHTTPStatusError(Exception):
            def __init__(self, status_code: int, headers: dict[str, str] | None = None) -> None:
                super().__init__(f"HTTP {status_code}")
                self.response = _FakeResp(status_code, headers)

        class RemoteProtocolError(Exception):
            pass

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src" / "heal_repo"
            src.mkdir(parents=True)
            (src / "a.cpp").write_text("void Alpha() {}\n", encoding="utf-8")
            (src / "b.cpp").write_text("void Beta() {}\n", encoding="utf-8")
            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                repos=[RepoTarget("heal_repo", "heal_repo", "NATIVE_LIB")],
                tier1=ModelTierConfig(
                    provider="openai_compat",
                    base_url="http://gateway.local",
                    model="model-t1",
                    api_key_envs=["FAKE_KEY"],
                ),
                tier2=ModelTierConfig(
                    provider="openai_compat",
                    base_url="http://gateway.local",
                    model="model-t2",
                    api_key_envs=["FAKE_KEY"],
                ),
                tier3=ModelTierConfig(
                    provider="openai_compat",
                    base_url="http://gateway.local",
                    model="model-t3",
                    api_key_envs=["FAKE_KEY"],
                ),
            )
            cfg.budget.dispatch_interval_s = 0.0
            db = StateDB(cfg.db_path)
            orig_key = os.environ.get("FAKE_KEY")
            os.environ["FAKE_KEY"] = "test-key"
            try:
                router = VOIModelRouter(cfg, db)
                router._backoff_scale = 0.001

                class _DummyClient:
                    def __init__(self) -> None:
                        self.closed = False

                    async def aclose(self) -> None:
                        self.closed = True

                # 2. HTTP 429 Retry-After + stream disconnect pool reset recover seamlessly
                calls: list[str] = []
                dummy_client = _DummyClient()
                router._client = dummy_client

                async def _flaky_oai(tier_cfg, *_args, **_kwargs):
                    calls.append(tier_cfg.model)
                    if len(calls) == 1:
                        raise _FakeHTTPStatusError(429, {"Retry-After": "2"})
                    if len(calls) == 2:
                        raise RemoteProtocolError("Server disconnected without sending a response.")
                    return ('{"verdict": "CLEAN", "confidence": 0.9}', 100, 0, 20, [])

                router._call_openai_compat = _flaky_oai  # type: ignore[method-assign]
                resp = asyncio.run(
                    router.complete(
                        tier=2,
                        system_prompt="sys",
                        cached_prefix="",
                        messages=[{"role": "user", "content": "hi"}],
                        worker_session="s1",
                        pattern="deep_audit",
                        repo="heal_repo",
                    )
                )
                self.assertEqual(resp.model_tier, 2)
                self.assertTrue(dummy_client.closed)
                snap = router.get_health_snapshot()
                self.assertEqual(snap["rate_limit_events"], 1)
                self.assertEqual(snap["disconnect_events"], 1)
                self.assertEqual(snap["client_resets"], 1)
                self.assertGreater(snap["dynamic_interval_s"], 0.0)

                # 3. Cross-tier automatic fallback when Tier 3 exhausts 429 retries -> Tier 2 succeeds
                async def _tier3_429_tier2_ok(tier_cfg, *_args, **_kwargs):
                    if tier_cfg.model == "model-t3":
                        raise _FakeHTTPStatusError(429, {"Retry-After": "1"})
                    return ('{"verdict": "SURVIVED", "confidence": 0.9}', 80, 0, 15, [])

                router._call_openai_compat = _tier3_429_tier2_ok  # type: ignore[method-assign]
                fb_resp = asyncio.run(
                    router.complete(
                        tier=3,
                        system_prompt="sys",
                        cached_prefix="",
                        messages=[{"role": "user", "content": "falsify"}],
                        worker_session="s2",
                        pattern="falsify",
                        repo="heal_repo",
                    )
                )
                self.assertEqual(fb_resp.model_tier, 2)
                self.assertEqual(fb_resp.model_name, "model-t2")
                self.assertEqual(router.get_health_snapshot()["tier_fallbacks"], 1)

                # 4. Scheduler startup ERROR recovery + in-flight transient auto-requeue + PENDING cleanup
                n_err = SurfaceNode(
                    node_id="heal_repo::Alpha",
                    repo="heal_repo",
                    module_group="a.cpp",
                    archetype="NATIVE_SINK",
                    file_path="a.cpp",
                    start_line=1,
                    end_line=1,
                    symbol="Alpha",
                    priority_score=90.0,
                    status="ERROR",
                )
                n_new = SurfaceNode(
                    node_id="heal_repo::Beta",
                    repo="heal_repo",
                    module_group="b.cpp",
                    archetype="NATIVE_SINK",
                    file_path="b.cpp",
                    start_line=1,
                    end_line=1,
                    symbol="Beta",
                    priority_score=85.0,
                    status="UNVISITED",
                )
                db.upsert_surface_nodes([n_err, n_new])
                # Plant an orphaned PENDING draft on the previously ERROR node
                db.upsert_finding(
                    FindingRecord(
                        node_id=n_err.node_id,
                        repo="heal_repo",
                        file_path="a.cpp",
                        trigger_line=1,
                        title="orphaned draft",
                        root_cause="draft before disconnect",
                        falsify_verdict="PENDING",
                    )
                )

                sched = CyberneticScheduler(cfg, db, router)
                sched._transient_requeue_base_s = 0.005
                sched._max_node_transient_retries = 2
                attempts_by_node: dict[str, int] = {}

                async def _flaky_audit(node: SurfaceNode, **_kwargs):
                    attempts_by_node[node.node_id] = attempts_by_node.get(node.node_id, 0) + 1
                    if node.node_id == n_new.node_id and attempts_by_node[node.node_id] == 1:
                        # Simulate partial write of PENDING finding right before stream break
                        db.upsert_finding(
                            FindingRecord(
                                node_id=node.node_id,
                                repo="heal_repo",
                                file_path="b.cpp",
                                trigger_line=1,
                                title="mid-stream draft",
                                root_cause="interrupted",
                                falsify_verdict="PENDING",
                            )
                        )
                        raise TransientLLMError("429 burst", tier=2, status_code=429, is_rate_limit=True)
                    db.update_node_status(node.node_id, "AUDITED_CLEAN", assigned_tier=2)
                    return []

                sched.audit_single_node = _flaky_audit  # type: ignore[method-assign]
                res = asyncio.run(sched.run_audit_loop(repo_filter="heal_repo", max_nodes=2, mode="0day"))
                self.assertEqual(res["recovered_error_nodes"], 1)
                self.assertEqual(res["transient_recoveries"], 1)
                self.assertEqual(res["processed_nodes"], 2)
                self.assertEqual(attempts_by_node[n_err.node_id], 1)
                self.assertEqual(attempts_by_node[n_new.node_id], 2)
                self.assertEqual(db.list_findings(repo="heal_repo", falsify_verdict="PENDING"), [])
                self.assertEqual(db.fetch_frontier_queue(status="ERROR", repo="heal_repo"), [])
                self.assertTrue(is_transient_llm_exception(TransientLLMError("x", is_disconnect=True)))
            finally:
                if orig_key is None:
                    os.environ.pop("FAKE_KEY", None)
                else:
                    os.environ["FAKE_KEY"] = orig_key
                db.close()

    def test_oblivul_counterfactual_gate_and_beacon_optimal_stopping(self) -> None:
        from arkhound.controller.scheduler import _evaluate_oblivul_and_severity_gate
        from arkhound.controller.state_db import FindingRecord, SurfaceNode
        from arkhound.harness.patterns.audit_patterns import build_falsifier_task
        from arkhound.infra.info_theory import compute_beacon_optimal_stopping

        # 1. BEACON Bayesian optimal stopping triggers on high-prior high-surprisal CLEAN, stops on ordinary CLEAN
        recheck_hi, post_hi, p0_hi, evi_hi = compute_beacon_optimal_stopping(
            priority_score=93.1,
            risk_signals=["file_size_alloc_partial_read_risk"],
            surprisal_bits=5.35,
            git_heat=9.36,
            llm_confidence=0.90,
            turns_used=3,
        )
        self.assertTrue(recheck_hi)
        self.assertGreaterEqual(post_hi, 0.26)
        self.assertGreater(p0_hi, 0.70)
        self.assertGreater(evi_hi, 0.0)

        recheck_lo, post_lo, _, _ = compute_beacon_optimal_stopping(
            priority_score=68.0,
            risk_signals=[],
            surprisal_bits=0.0,
            git_heat=0.0,
            llm_confidence=0.90,
            turns_used=2,
        )
        self.assertFalse(recheck_lo)
        self.assertLess(post_lo, 0.10)

        # 2. ObliVul + VulTrial hard FP gate kills LOW/defensive nits and non-constructible witnesses
        f_low = FindingRecord(
            node_id="r::fn",
            repo="r",
            file_path="cm_sa.cpp",
            trigger_line=207,
            title="LOW: 分发层在权限校验前分配（风险但已有上限）",
            root_cause="already bounded",
            severity_est="LOW",
        )
        keep, note, _ = _evaluate_oblivul_and_severity_gate(f_low, {"verified_severity": "LOW"})
        self.assertFalse(keep)
        self.assertIn("ANTI-LOW-GATE", note)

        f_imp = FindingRecord(
            node_id="r::fn2",
            repo="r",
            file_path="cert_manager_check.c",
            trigger_line=180,
            title="strcmp 越界读",
            root_cause="strcmp empty string",
            severity_est="MEDIUM",
        )
        keep2, note2, _ = _evaluate_oblivul_and_severity_gate(
            f_imp,
            {"verified_severity": "MEDIUM", "concrete_witness": "无法构造触发输入"},
        )
        self.assertFalse(keep2)
        self.assertIn("OBLIVUL-DISPROVED", note2)

        f_real = FindingRecord(
            node_id="r::fn3",
            repo="r",
            file_path="cj_cert_manager_ffi.c",
            trigger_line=115,
            title="FfiCertManagerGetUserCertList 循环缺失 [i] 索引",
            root_cause="uninit pointer array returned",
            root_predicate="loop overwrites (*retObj)[0] leaving [1..N-1] uninitialized",
            severity_est="HIGH",
        )
        keep3, _, pen3 = _evaluate_oblivul_and_severity_gate(
            f_real,
            {"verified_severity": "HIGH", "concrete_witness": "certsCount=2 -> (*retObj)[1].uri is uninitialized"},
        )
        self.assertTrue(keep3)
        self.assertEqual(pen3, 0.0)

        # 3. Anti-conformity prompt passes objective predicate and requires ObliVul witness + CLEAR chain
        prompt = build_falsifier_task(
            f_real,
            SurfaceNode("r::fn3", "r", "cj", "NATIVE_SINK", "cj_cert_manager_ffi.c", 91, 123, "Ffi"),
            source_context="115: (*retObj)->uri = strdup(...);",
            concise=True,
        )
        self.assertIn("ObliVul Bidirectional Counterfactual", prompt)
        self.assertIn("concrete_witness", prompt)
        self.assertIn("causal_chain", prompt)
        self.assertIn("loop overwrites (*retObj)[0]", prompt)

    def test_adaptive_coverage_and_wrong_answer_recovery(self) -> None:
        from arkhound.controller.competition_mode import CompetitionOrchestrator
        from arkhound.controller.state_db import FindingRecord, SurfaceNode

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src" / "adapt_repo"
            src.mkdir(parents=True)
            (src / "a.cpp").write_text("void A() {}\n", encoding="utf-8")
            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                repos=[RepoTarget("adapt_repo", "adapt_repo", "NATIVE_LIB")],
            )
            db = StateDB(cfg.db_path)
            try:
                # Seed 60 mapped nodes: 10 covered, 50 unvisited (16.7% coverage -> should trigger expand_coverage!)
                nodes = [
                    SurfaceNode(
                        node_id=f"adapt_repo::fn_{i}",
                        repo="adapt_repo",
                        module_group="a.cpp",
                        archetype="NATIVE_SINK",
                        file_path="a.cpp",
                        start_line=1,
                        end_line=1,
                        symbol=f"fn_{i}",
                        priority_score=80.0 - i * 0.1,
                        status="AUDITED_CLEAN" if i < 10 else "UNVISITED",
                    )
                    for i in range(60)
                ]
                db.upsert_surface_nodes(nodes)
                # Initial 2 Wave-1 SURVIVED candidates (both will return WrongAnswer on L1)
                db.upsert_finding(
                    FindingRecord(
                        finding_id="FND-w1-a",
                        node_id="adapt_repo::fn_0",
                        repo="adapt_repo",
                        file_path="a.cpp",
                        trigger_line=10,
                        title="wave1 candidate a",
                        root_cause="a",
                        cwe_id="CWE-787",
                        severity_est="HIGH",
                        confidence=0.85,
                        falsify_verdict="SURVIVED",
                    )
                )
                db.upsert_finding(
                    FindingRecord(
                        finding_id="FND-w1-b",
                        node_id="adapt_repo::fn_1",
                        repo="adapt_repo",
                        file_path="b.cpp",
                        trigger_line=20,
                        title="wave1 candidate b",
                        root_cause="b",
                        cwe_id="CWE-787",
                        severity_est="HIGH",
                        confidence=0.82,
                        falsify_verdict="SURVIVED",
                    )
                )

                router = VOIModelRouter(cfg, db)
                orch = CompetitionOrchestrator(cfg, db, router)
                orch.cartographer.map_repository = lambda _t: []  # type: ignore[method-assign]

                audit_calls: list[dict] = []

                async def _fake_audit_loop(**kwargs):
                    audit_calls.append(kwargs)
                    if len(audit_calls) == 2:
                        # Adaptive expansion discovers the real bug in c.cpp:30!
                        db.upsert_finding(
                            FindingRecord(
                                finding_id="FND-w2-real",
                                node_id="adapt_repo::fn_15",
                                repo="adapt_repo",
                                file_path="c.cpp",
                                trigger_line=30,
                                title="real bug found after expansion",
                                root_cause="real",
                                cwe_id="CWE-787",
                                severity_est="HIGH",
                                confidence=0.92,
                                falsify_verdict="SURVIVED",
                            )
                        )
                        return {"processed_nodes": kwargs["max_nodes"], "confirmed_findings": 1}
                    return {"processed_nodes": 5, "confirmed_findings": 0}

                orch.scheduler.run_audit_loop = _fake_audit_loop  # type: ignore[method-assign]

                submitted_answers: list[str] = []

                async def _fake_status(_gid, _cid):
                    return {
                        "id": 999,
                        "cooldown": {"wrongCount": 0, "wrongAnswerLimit": 5, "cooldownUntil": None},
                        "tracks": [
                            {
                                "trackId": "trk-real",
                                "levels": [
                                    {"level": 1, "status": "Solved" if "c.cpp:30" in submitted_answers else "Unsolved", "attemptsUsed": 0},
                                    {"level": 2, "status": "Solved", "attemptsUsed": 0},
                                    {"level": 3, "status": "Solved", "attemptsUsed": 0},
                                ],
                            }
                        ],
                    }

                async def _fake_submit(**kwargs):
                    ans = str(kwargs["answer"])
                    submitted_answers.append(ans)
                    if ans == "c.cpp:30":
                        return {"polledStatus": "Accepted", "trackId": "trk-real"}
                    return {"polledStatus": "WrongAnswer", "trackId": None}

                orch.platform.get_challenge_status = _fake_status  # type: ignore[method-assign]
                orch.platform.check_challenge_state_guards = lambda _st, level=1: (True, "ok")  # type: ignore[method-assign]
                orch._submit_with_cooldown_retry = _fake_submit  # type: ignore[method-assign]

                res = asyncio.run(
                    orch.solve_challenge(
                        game_id=7,
                        challenge_id=999,
                        target=cfg.repos[0],
                        max_nodes=20,
                        min_priority=25.0,
                        dry_run=False,
                    )
                )
                # Must have paused after 2 consecutive wrongs, triggered expand_coverage, then hit trk-real!
                self.assertEqual(len(audit_calls), 2)
                self.assertTrue(audit_calls[1]["variant_hunt"])
                self.assertLess(audit_calls[1]["min_priority"], 25.0)
                self.assertEqual(len(res["adaptive_actions"]), 1)
                self.assertEqual(res["adaptive_actions"][0]["action"], "expand_coverage")
                self.assertEqual(res["hit_tracks"], ["trk-real"])
                self.assertEqual(submitted_answers, ["a.cpp:10", "b.cpp:20", "c.cpp:30"])
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
