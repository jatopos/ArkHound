"""Unit tests for onsite finals harness hardening, gateway compat, quotas, launcher, and TrustSLAM."""

from __future__ import annotations

import asyncio
import hashlib
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

from arkhound.adapters.platform_client import CompetitionPlatformClient, SubmissionGuardError
from arkhound.cli import build_parser
from arkhound.config import (
    AppConfig,
    BudgetConfig,
    ModelTierConfig,
    PlatformConfig,
    RepoTarget,
    load_config,
    validate_offline_gateway_allowlist,
)
from arkhound.controller.competition_mode import (
    CompetitionOrchestrator,
    CooldownDeferredError,
    _infer_repo_target,
    rank_onsite_candidates,
)
from arkhound.controller.onsite_launcher import (
    DECRYPT_MARKER_NAME,
    decrypt_and_extract_archive,
    extract_passphrase_from_notices,
    is_already_decrypted,
    run_onsite_selftest,
    verify_sha256_file,
)
from arkhound.controller.scheduler import CyberneticScheduler
from arkhound.controller.state_db import FindingRecord, StateDB, SurfaceNode
from arkhound.harness.model_router import VOIModelRouter
from arkhound.harness.runner import WorkerResult
from arkhound.harness.tools import OPENAI_TOOL_SCHEMAS, RepoReadOnlyTools, clear_code_files_cache
from arkhound.infra.fs_walk import RepoFileIndex, walk_repo_files
from arkhound.infra.git_archaeology.advisory_mirror import AdvisoryMirror, calibrate_finding_with_advisories
from arkhound.infra.git_archaeology.git_hydrator import ensure_git_repo_ready
from arkhound.infra.git_archaeology.sem_bisect import SemBisectEngine
from arkhound.infra.trust_slam import TrustSlamCartographer
from arkhound.infra.trust_slam.engine_parser import analyze_engine_subdir
from arkhound.infra.trust_slam.ipc_stub_parser import _find_matching_brace, analyze_stub_file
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

            # 1. Inline header Unmarshalling (OH_0day_10 pattern)
            (repo / "include" / "string_raw_data.h").write_text(
                "class StringRawData {\n"
                "public:\n"
                "    bool Unmarshalling(MessageParcel &in) {\n"
                "        uint32_t len = in.ReadUint32();\n"
                "        buf_.resize(len);\n"
                "        return true;\n"
                "    }\n"
                "};\n",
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

    def test_notice_parser_iso8601_timestamps_and_mixed_ids(self) -> None:
        notices = [
            {
                "id": "uuid-older",
                "time": "2026-12-17T08:00:00Z",
                "content": "预发布测试口令：OldPass123",
            },
            {
                "id": "uuid-newer",
                "time": "2026-12-17T08:05:00+00:00",
                "content": "正式开赛解密密钥：RealIsoKey#2026",
            },
            {
                "id": 99,
                "createdAt": 1700000000000,
                "content": "历史公告密码：AncientKey999",
            },
        ]
        self.assertEqual(extract_passphrase_from_notices(notices), "RealIsoKey#2026")

    def test_streaming_decrypt_large_stderr_no_deadlock_and_failure_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "target.tar.zst.enc"
            archive.write_bytes(b"fake-encrypted-bytes")
            out_dir = root / "extracted"
            real_popen = subprocess.Popen

            def _fake_popen_ok(cmd: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
                prog = cmd[0]
                if prog == "openssl":
                    # Emit 200 KiB to stderr (>3x OS pipe buffer) while streaming payload on stdout
                    code = (
                        "import sys; "
                        "sys.stderr.write('W' * 200_000 + '\\n'); sys.stderr.flush(); "
                        "sys.stdout.buffer.write(b'DECRYPTED_STREAM')"
                    )
                    return real_popen([sys.executable, "-c", code], **kwargs)
                if prog == "zstd":
                    code = (
                        "import sys; data = sys.stdin.buffer.read(); "
                        "sys.stderr.write('Z' * 200_000 + '\\n'); sys.stderr.flush(); "
                        "sys.stdout.buffer.write(data + b'_UNZSTD')"
                    )
                    return real_popen([sys.executable, "-c", code], **kwargs)
                if prog == "tar":
                    dest = cmd[-1]
                    code = (
                        "import pathlib, sys; data = sys.stdin.buffer.read(); "
                        f"pathlib.Path({dest!r}, 'demo.txt').write_bytes(data)"
                    )
                    return real_popen([sys.executable, "-c", code], **kwargs)
                return real_popen(cmd, **kwargs)

            with patch("arkhound.controller.onsite_launcher.subprocess.Popen", side_effect=_fake_popen_ok):
                res_dir = decrypt_and_extract_archive(archive, out_dir, "secret-pass")

            self.assertEqual(res_dir, out_dir.resolve())
            self.assertTrue(is_already_decrypted(out_dir))
            self.assertEqual((out_dir / "demo.txt").read_bytes(), b"DECRYPTED_STREAM_UNZSTD")

            # Failure path must surface tail stderr without hanging and must NOT write marker
            fail_dir = root / "failed_out"

            def _fake_popen_fail(cmd: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
                prog = cmd[0]
                if prog == "openssl":
                    code = "import sys; sys.stderr.write('bad decrypt passphrase\\n'); sys.exit(1)"
                    return real_popen([sys.executable, "-c", code], **kwargs)
                if prog == "zstd":
                    code = "import sys; sys.stdin.buffer.read(); sys.exit(1)"
                    return real_popen([sys.executable, "-c", code], **kwargs)
                if prog == "tar":
                    code = "import sys; sys.stdin.buffer.read(); sys.exit(1)"
                    return real_popen([sys.executable, "-c", code], **kwargs)
                return real_popen(cmd, **kwargs)

            with patch("arkhound.controller.onsite_launcher.subprocess.Popen", side_effect=_fake_popen_fail):
                with self.assertRaises(RuntimeError) as ctx:
                    decrypt_and_extract_archive(archive, fail_dir, "wrong-pass")
            self.assertIn("bad decrypt passphrase", str(ctx.exception))
            self.assertFalse((fail_dir / DECRYPT_MARKER_NAME).exists())

    def test_brace_matcher_rust_lifetimes_cpp_digit_sep_and_js_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "src").mkdir(parents=True)

            # 1. Rust lifetimes ('a, 'static, '_), raw string with '}', nested block comments, and 3-line unsafe FFI
            rs_file = repo / "src" / "lifetimes.rs"
            rs_file.write_text(
                "pub unsafe fn parse_a<'a>(buf: &'a [u8]) -> &'static str {\n"
                "    /* outer /* nested } comment */ */\n"
                "    let raw = r#\"not a brace }\"#;\n"
                "    let _c = '}';\n"
                "    let _s = std::slice::from_raw_parts(buf.as_ptr(), buf.len());\n"
                "    raw\n"
                "}\n"
                "pub unsafe fn parse_b(ptr: *const u8, len: usize) -> &'static [u8] {\n"
                "    std::slice::from_raw_parts(ptr, len)\n"
                "}\n",
                encoding="utf-8",
            )
            # 2. JS/TS template literal containing unmatched '}' and ${...} interpolation
            ts_file = repo / "src" / "tpl.ts"
            ts_file.write_text(
                "export function buildMsg(x: string) {\n"
                "    const s = `prefix } ${JSON.stringify({ k: x })} suffix`;\n"
                "    return eval(s);\n"
                "}\n"
                "export function secondDanger(code: string) {\n"
                "    return eval(code);\n"
                "}\n",
                encoding="utf-8",
            )
            ml = analyze_multilang_sinks(repo, rust_files=[rs_file], js_ts_files=[ts_file])
            rs_syms = {e.symbol for e in ml if e.file_path == "src/lifetimes.rs"}
            ts_syms = {e.symbol for e in ml if e.file_path == "src/tpl.ts"}
            self.assertEqual(rs_syms, {"parse_a", "parse_b"})
            self.assertEqual(ts_syms, {"buildMsg", "secondDanger"})

            # 3. C++14 digit separator (`1'000'000`) must not confuse char-literal brace skipping
            cpp_src = (
                "void FnOne() {\n"
                "    uint32_t limit = 1'000'000;\n"
                "    char ch = '}';\n"
                "}\n"
                "void FnTwo() {\n"
                "    return;\n"
                "}\n"
            )
            open_idx = cpp_src.index("{")
            close_idx = _find_matching_brace(cpp_src, open_idx, language="cpp")
            self.assertNotEqual(close_idx, -1)
            self.assertLess(close_idx, cpp_src.index("void FnTwo"))

    def test_rg_exclusions_preserve_attest_and_fallback_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "services").mkdir(parents=True)
            (repo / "tests").mkdir(parents=True)
            (repo / "services" / "attest_service.cpp").write_text(
                "int VerifyAttestToken(int x) { return x; }\n",
                encoding="utf-8",
            )
            (repo / "services" / "latest_handler.cpp").write_text(
                "int GetLatestRecord() { return VerifyAttestToken(1); }\n",
                encoding="utf-8",
            )
            (repo / "tests" / "attest_unit_test.cpp").write_text(
                "int VerifyAttestTokenTest() { return VerifyAttestToken(0); }\n",
                encoding="utf-8",
            )

            tools = RepoReadOnlyTools(repo, release_tag="HEAD")
            tools._has_rg = True
            captured_cmds: list[list[str]] = []

            def _mock_rg_fail(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                captured_cmds.append(list(cmd))
                raise OSError("rg crashed")

            # 1. search_code must NOT pass substring globs `!*test*`/`!*mock*` and falls back to Python scan on OSError
            with patch("arkhound.harness.tools.subprocess.run", side_effect=_mock_rg_fail):
                out = tools.search_code("VerifyAttestToken")
            self.assertTrue(captured_cmds)
            self.assertNotIn("!*test*", captured_cmds[0])
            self.assertNotIn("!*mock*", captured_cmds[0])
            self.assertIn("!**/tests/**", captured_cmds[0])
            self.assertIn("services/attest_service.cpp:1", out)
            self.assertIn("services/latest_handler.cpp:1", out)
            self.assertNotIn("tests/attest_unit_test.cpp", out)

            # 2. _rg_candidate_files must also avoid `!*test*`
            captured_cmds.clear()
            with patch("arkhound.harness.tools.subprocess.run", side_effect=_mock_rg_fail):
                cands = tools._rg_candidate_files("VerifyAttestToken", repo)
            self.assertIsNone(cands)
            self.assertTrue(captured_cmds)
            self.assertNotIn("!*test*", captured_cmds[0])

            # 3. find_files with rg returning rc=1 (no matches) must return [NO FILES] without rescanning via walker
            def _mock_rg_no_files(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

            with (
                patch("arkhound.harness.tools.subprocess.run", side_effect=_mock_rg_no_files),
                patch("arkhound.harness.tools.walk_repo_files", side_effect=AssertionError("should not fallback walk")),
            ):
                self.assertIn("[NO FILES]", tools.find_files("*.nonexistent"))
            clear_code_files_cache()

    def test_model_router_global_semaphore_url_dedup_and_reasoning_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = AppConfig(
                workspace_root=root / "ws",
                tier1=ModelTierConfig(
                    provider="openai_compat",
                    model="glm-5.3",
                    base_url="http://gateway.local/v1/chat/completions",
                    api_key_envs=["TEST_KEY_ENV"],
                ),
                budget=BudgetConfig(max_total_usd=100.0, max_concurrency=2, dispatch_interval_s=0.0),
            )
            db = StateDB(cfg.db_path)
            router = VOIModelRouter(cfg, db)
            active = {"cur": 0, "peak": 0}
            seen_urls: list[str] = []

            class _ConcurrencyClient:
                async def post(self, url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float):
                    seen_urls.append(url)
                    active["cur"] += 1
                    active["peak"] = max(active["peak"], active["cur"])
                    try:
                        await asyncio.sleep(0.03)
                        mode = json["messages"][-1]["content"]
                        if mode == "with_tool_call":
                            msg: dict[str, Any] = {
                                "content": "",
                                "reasoning_content": "SECRET_INTERNAL_COT_SHOULD_NOT_LEAK",
                                "tool_calls": [
                                    {
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {"name": "search_code", "arguments": '{"pattern": "foo"}'},
                                    }
                                ],
                            }
                        elif mode == "no_tool_call_reasoning":
                            msg = {"content": "", "reasoning_content": '{"status": "CLEAN"}'}
                        else:
                            msg = {"content": "ok"}
                        return _FakeHTTPResponse(
                            200,
                            {
                                "choices": [{"message": msg}],
                                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                            },
                        )
                    finally:
                        active["cur"] -= 1

                async def aclose(self) -> None:
                    pass

            router._client = _ConcurrencyClient()
            router._key_cycles[1] = iter(["k"] * 20).__iter__()  # type: ignore[assignment]
            try:
                async def _run_batch() -> tuple[Any, Any]:
                    tasks = [
                        router.complete(
                            tier=1,
                            system_prompt="sys",
                            cached_prefix="",
                            messages=[{"role": "user", "content": f"req_{i}"}],
                            worker_session=f"s{i}",
                            pattern="triage",
                            repo="demo",
                        )
                        for i in range(6)
                    ]
                    await asyncio.gather(*tasks)
                    r_tc = await router.complete(
                        tier=1,
                        system_prompt="sys",
                        cached_prefix="",
                        messages=[{"role": "user", "content": "with_tool_call"}],
                        worker_session="s_tc",
                        pattern="deep",
                        repo="demo",
                    )
                    r_no_tc = await router.complete(
                        tier=1,
                        system_prompt="sys",
                        cached_prefix="",
                        messages=[{"role": "user", "content": "no_tool_call_reasoning"}],
                        worker_session="s_notc",
                        pattern="triage",
                        repo="demo",
                    )
                    return r_tc, r_no_tc

                r_tc, r_no_tc = asyncio.run(_run_batch())
                self.assertLessEqual(active["peak"], 2)
                # URL must not duplicate `/chat/completions`
                self.assertTrue(all(u == "http://gateway.local/v1/chat/completions" for u in seen_urls))
                # Tool-call turns must not inject reasoning_content into response text; non-tool turns still fall back
                self.assertEqual(r_tc.text, "")
                self.assertEqual(len(r_tc.tool_calls), 1)
                self.assertEqual(r_no_tc.text, '{"status": "CLEAN"}')
            finally:
                db.close()

    def test_parallel_falsifier_resilience_and_invalid_confidence_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "src" / "demo"
            repo.mkdir(parents=True)
            (repo / "svc.cpp").write_text(
                "void Handle(int a, int b) {\n"
                "    char buf[8];\n"
                "    buf[a] = 1;\n"
                "    buf[b] = 2;\n"
                "}\n",
                encoding="utf-8",
            )
            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                repos=[RepoTarget("demo", "demo", "NATIVE_LIB")],
                tier1=ModelTierConfig(model="same-model"),
                tier2=ModelTierConfig(model="same-model"),
                tier3=ModelTierConfig(model="same-model"),
                budget=BudgetConfig(max_concurrency=2),
            )
            db = StateDB(cfg.db_path)
            router = VOIModelRouter(cfg, db)
            sched = CyberneticScheduler(cfg, db, router)
            node = SurfaceNode(
                node_id="demo::Handle",
                repo="demo",
                module_group="svc.cpp",
                archetype="NATIVE_SINK",
                file_path="svc.cpp",
                start_line=1,
                end_line=5,
                symbol="Handle",
                priority_score=80.0,
            )
            db.upsert_surface_nodes([node])
            falsify_calls = {"n": 0}

            async def _fake_runner_run(**kwargs: Any) -> WorkerResult:
                pattern = kwargs["pattern"]
                if pattern == "deep_audit":
                    payload = {
                        "status": "CANDIDATE",
                        "findings": [
                            {
                                "file_path": "svc.cpp",
                                "trigger_line": 3,
                                "title": "OOB write via a",
                                "root_cause": "Unchecked index a",
                                "root_predicate": "index a unchecked",
                                "cwe_id": "CWE-787",
                                "severity_est": "HIGH",
                                "confidence": 0.9,
                            },
                            {
                                "file_path": "svc.cpp",
                                "trigger_line": 4,
                                "title": "OOB write via b",
                                "root_cause": "Unchecked index b",
                                "root_predicate": "index b unchecked",
                                "cwe_id": "CWE-787",
                                "severity_est": "HIGH",
                                "confidence": 0.85,
                            },
                        ],
                    }
                    return WorkerResult(
                        session_id="deep-1",
                        pattern="deep_audit",
                        tier=2,
                        final_text=json.dumps(payload),
                        turns_used=1,
                        total_cost_usd=0.0,
                        jsonl_log_path=root / "ws" / "deep.jsonl",
                    )
                falsify_calls["n"] += 1
                if falsify_calls["n"] == 1:
                    # First candidate survives with a non-numeric confidence string that must not crash float()
                    return WorkerResult(
                        session_id="fal-1",
                        pattern="falsify",
                        tier=3,
                        final_text=json.dumps({"verdict": "SURVIVED", "confidence": "very_high", "reason": "confirmed"}),
                        turns_used=1,
                        total_cost_usd=0.0,
                        jsonl_log_path=root / "ws" / "fal.jsonl",
                    )
                # Second candidate raises an unexpected transient exception
                raise RuntimeError("transient falsifier failure")

            sched.runner.run = _fake_runner_run  # type: ignore[method-assign]
            try:
                survived = asyncio.run(sched.audit_single_node(node, module_prefix="", mode="onsite"))
                self.assertEqual(len(survived), 1)
                self.assertEqual(survived[0].trigger_line, 3)
                self.assertEqual(survived[0].confidence, 0.9)
                row = db._conn.execute("SELECT status FROM surface_nodes WHERE node_id = ?", (node.node_id,)).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row["status"], "CONFIRMED")
            finally:
                db.close()

    def test_transient_reject_not_counted_l3_uses_hard_cap_and_wave2_reuse_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "src" / "demo_repo"
            repo.mkdir(parents=True)
            (repo / "svc.cpp").write_text("\n".join(f"int line_{i} = {i};" for i in range(1, 200)) + "\n", encoding="utf-8")
            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                repos=[RepoTarget("demo_repo", "demo_repo", "NATIVE_LIB")],
                platform=PlatformConfig(game_id=7, max_attempts_per_vuln=10, safe_attempt_cap=7, auto_submit=True),
            )
            db = StateDB(cfg.db_path)
            try:
                # 1. Transient cooldown/rate-limit rejection must set counted=0 and must NOT block retry or increment submit_attempts
                f1 = FindingRecord(
                    finding_id="FND-TRANSIENT",
                    node_id="N1",
                    repo="demo_repo",
                    file_path="svc.cpp",
                    trigger_line=5,
                    title="Bug 1",
                    root_cause="Cause",
                    root_predicate="Pred",
                    cwe_id="CWE-787",
                    falsify_verdict="SURVIVED",
                    confidence=0.95,
                )
                db.upsert_finding(f1)
                client = CompetitionPlatformClient(cfg, db)
                client.get_config = AsyncMock(return_value={})  # type: ignore[method-assign]
                client.get_challenge_status = AsyncMock(  # type: ignore[method-assign]
                    return_value={"tracks": [{"trackId": "trk-1", "levels": [{"level": 1, "status": "Available", "attemptsUsed": 0}]}]}
                )
                client._request_json = AsyncMock(  # type: ignore[method-assign]
                    return_value={"status": "Cooldown", "message": "Submission cooldown active, retry later"}
                )
                asyncio.run(
                    client.submit_level(
                        game_id=7,
                        challenge_id=101,
                        finding_id="FND-TRANSIENT",
                        level=1,
                        answer="svc.cpp:5",
                        dry_run=False,
                        poll=False,
                    )
                )
                self.assertFalse(db.has_submitted_answer(game_id=7, challenge_id=101, level=1, answer="svc.cpp:5"))
                self.assertEqual(db.count_challenge_submissions(game_id=7, challenge_id=101), 0)
                f1_after = [f for f in db.list_findings() if f["finding_id"] == "FND-TRANSIENT"][0]
                self.assertEqual(int(f1_after["submit_attempts"]), 0)

                # 2. When safe_attempt_cap (7) is reached on a track, L2 is blocked while L3 is still allowed up to max_attempts_per_vuln (10)
                f_l3 = FindingRecord(
                    finding_id="FND-L3-CAP",
                    node_id="N2",
                    repo="demo_repo",
                    file_path="svc.cpp",
                    trigger_line=10,
                    title="Bug L3",
                    root_cause="Cause",
                    root_predicate="Pred",
                    cwe_id="CWE-787",
                    falsify_verdict="SURVIVED",
                    confidence=0.92,
                    platform_track="trk-cap",
                    submit_attempts=7,
                )
                db.upsert_finding(f_l3)
                for idx in range(7):
                    db.record_submission(
                        game_id=7,
                        challenge_id=101,
                        finding_id="FND-L3-CAP",
                        level=2,
                        answer=f"{idx:040x}",
                        track_id="trk-cap",
                        status_label="WrongAnswer",
                        accepted=False,
                    )
                client.get_challenge_status = AsyncMock(  # type: ignore[method-assign]
                    return_value={
                        "tracks": [
                            {
                                "trackId": "trk-cap",
                                "levels": [
                                    {"level": 1, "status": "Solved", "attemptsUsed": 1},
                                    {"level": 2, "status": "Solved", "attemptsUsed": 6},
                                    {"level": 3, "status": "Available", "attemptsUsed": 0},
                                ],
                            }
                        ]
                    }
                )
                client._request_json = AsyncMock(return_value={"status": "Accepted"})  # type: ignore[method-assign]
                with self.assertRaises(SubmissionGuardError):
                    asyncio.run(
                        client.submit_level(
                            game_id=7,
                            challenge_id=101,
                            finding_id="FND-L3-CAP",
                            level=2,
                            answer="a" * 40,
                            track_id_override="trk-cap",
                            dry_run=False,
                            poll=False,
                        )
                    )
                res_l3 = asyncio.run(
                    client.submit_level(
                        game_id=7,
                        challenge_id=101,
                        finding_id="FND-L3-CAP",
                        level=3,
                        answer="CWE-787",
                        track_id_override="trk-cap",
                        dry_run=False,
                        poll=False,
                    )
                )
                self.assertEqual(res_l3.get("status"), "Accepted")

                # 3. Single-track eff_max_l1 >= 12 (does not cut at 4), ledger dedup filters prior L1, and reuse_unsubmitted_first skips re-audit
                router = VOIModelRouter(cfg, db)
                orch = CompetitionOrchestrator(cfg, db, router)
                # Insert 7 distinct SURVIVED findings (>8 lines apart); record #1 in submission_ledger as already submitted
                for idx in range(1, 8):
                    db.upsert_finding(
                        FindingRecord(
                            finding_id=f"FND-SINGLE-{idx}",
                            node_id=f"NS-{idx}",
                            repo="demo_repo",
                            file_path="svc.cpp",
                            trigger_line=idx * 20,
                            title=f"Bug #{idx}",
                            root_cause="Cause",
                            root_predicate="Pred",
                            cwe_id=f"CWE-{120 + idx}",
                            falsify_verdict="SURVIVED",
                            confidence=0.95 - idx * 0.01,
                        )
                    )
                db.record_submission(
                    game_id=7,
                    challenge_id=202,
                    finding_id="FND-SINGLE-1",
                    level=1,
                    answer="svc.cpp:20",
                    track_id=None,
                    status_label="WrongAnswer",
                    accepted=False,
                )
                orch.platform.get_challenge_status = AsyncMock(  # type: ignore[method-assign]
                    return_value={
                        "tracks": [{"trackId": "single-trk", "levels": [{"level": 1, "status": "Available"}]}],
                        "cooldown": {"wrongCount": 0, "wrongAnswerLimit": 20},
                    }
                )
                submitted_l1: list[str] = []

                async def _fake_submit_l1(**kwargs: Any) -> dict[str, Any]:
                    submitted_l1.append(str(kwargs["answer"]))
                    return {"status": "WrongAnswer"}

                orch._submit_with_cooldown_retry = _fake_submit_l1  # type: ignore[method-assign]
                orch.cartographer.map_repository = lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should reuse without re-mapping"))  # type: ignore[method-assign]
                orch.scheduler.run_audit_loop = AsyncMock(side_effect=AssertionError("should reuse without re-auditing"))  # type: ignore[method-assign]

                summary = asyncio.run(
                    orch.solve_challenge(
                        game_id=7,
                        challenge_id=202,
                        target=cfg.repos[0],
                        max_nodes=10,
                        dry_run=False,
                        allow_cooldown=True,
                        reuse_unsubmitted_first=True,
                    )
                )
                self.assertEqual(summary["mapped_nodes"], 0)
                self.assertNotIn("svc.cpp:20", submitted_l1)
                # At least 6 candidates submitted on single-track challenge (not capped at 4)
                self.assertGreaterEqual(len(submitted_l1), 6)
            finally:
                db.close()

    def test_cli_onsite_boolean_optional_flags_and_config_defaults(self) -> None:
        parser = build_parser()
        args_default = parser.parse_args(["onsite-run", "--game-id", "2"])
        self.assertTrue(args_default.variant_hunt)
        self.assertTrue(args_default.allow_cooldown)
        self.assertEqual(args_default.zstd_threads, 0)
        self.assertEqual(args_default.concurrency, 8)
        self.assertEqual(args_default.max_nodes, 65)
        self.assertEqual(args_default.parallel_challenges, 2)

        args_disabled = parser.parse_args(
            ["onsite-run", "--game-id", "2", "--no-variant-hunt", "--no-allow-cooldown"]
        )
        self.assertFalse(args_disabled.variant_hunt)
        self.assertFalse(args_disabled.allow_cooldown)

        args_selftest = parser.parse_args(["onsite-selftest", "--game-id", "2", "--skip-llm"])
        self.assertEqual(args_selftest.command, "onsite-selftest")
        self.assertEqual(args_selftest.game_id, 2)
        self.assertTrue(args_selftest.skip_llm)
        self.assertFalse(args_selftest.allow_external_llm)

        args_ext = parser.parse_args(["onsite-run", "--game-id", "2", "--allow-external-llm"])
        self.assertTrue(args_ext.allow_external_llm)

        example_cfg_path = Path(__file__).resolve().parent.parent / "config.onsite.example.yaml"
        cfg = load_config(example_cfg_path)
        self.assertTrue(cfg.offline_mode)
        self.assertEqual(cfg.budget.budget_currency, "CNY")
        self.assertEqual(cfg.budget.max_concurrency, 8)
        self.assertEqual(cfg.tier1.model, "deepseek-v4.1-flash-1214")
        self.assertEqual(cfg.tier2.model, "glm-5.3")
        self.assertEqual(cfg.tier3.model, "deepseek-v4.1-flash-1214")
        self.assertAlmostEqual(cfg.platform.min_submit_confidence, 0.65)
        # Tilde paths in example YAML must be expanded to real home paths
        self.assertFalse(str(cfg.ohos_source_root).startswith("~"))
        self.assertFalse(str(cfg.sepolicy_root).startswith("~"))
        validate_offline_gateway_allowlist(cfg, strict_onsite=True)

        # Verify legacy/old-platform `config.final-test.example.yaml` loads cleanly for online testing
        test_cfg_path = Path(__file__).resolve().parent.parent / "config.final-test.example.yaml"
        test_cfg = load_config(test_cfg_path)
        self.assertFalse(test_cfg.offline_mode)
        self.assertEqual(test_cfg.platform.game_id, 2)
        self.assertEqual(test_cfg.release_tag, "OpenHarmony-v6.0-Release")
        self.assertEqual(len(test_cfg.repos), 14)
        self.assertFalse(str(test_cfg.ohos_source_root).startswith("~"))

    def test_config_tilde_expansion_and_offline_gateway_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "onsite.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "workspace_root": "~/arkhound_ws_test",
                        "ohos_source_root": "~/openharmony_target",
                        "sepolicy_root": "~/openharmony_target/base/security/selinux_adapter",
                        "offline_mode": True,
                        "repos": [{"name": "demo", "rel_path": "demo", "git_repo_path": "~/git_demo"}],
                        "models": {
                            "tier1": {"base_url": "http://openharmonyctf.tsinghua.edu.cn/v1", "model": "glm-5.3"},
                            "tier2": {"base_url": "http://openharmonyctf.tsinghua.edu.cn/v1", "model": "glm-5.3"},
                            "tier3": {"base_url": "http://openharmonyctf.tsinghua.edu.cn/v1", "model": "deepseek-v4-pro"},
                        },
                        "platform": {"min_submit_confidence": 0.72},
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(cfg_file)
            home_str = str(Path.home())
            self.assertTrue(str(cfg.workspace_root).startswith(home_str))
            self.assertTrue(str(cfg.ohos_source_root).startswith(home_str))
            self.assertTrue(str(cfg.sepolicy_root).startswith(home_str))
            self.assertTrue((cfg.repos[0].git_repo_path or "").startswith(home_str))
            self.assertAlmostEqual(cfg.platform.min_submit_confidence, 0.72)
            validate_offline_gateway_allowlist(cfg, strict_onsite=True)

            # External public LLM APIs must be rejected in offline/onsite mode
            cfg.tier3.base_url = "https://api.deepseek.com/v1"
            with self.assertRaises(RuntimeError):
                validate_offline_gateway_allowlist(cfg, strict_onsite=False)

            # Arbitrary unapproved host must be rejected in strict onsite mode
            cfg.tier3.base_url = "https://unapproved.example.com/v1"
            with self.assertRaises(RuntimeError):
                validate_offline_gateway_allowlist(cfg, strict_onsite=True)

    def test_audit_logs_capture_reasoning_and_submission_answers_and_l1_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "src" / "demo_repo"
            repo.mkdir(parents=True)
            (repo / "svc.cpp").write_text("\n".join(f"int v_{i} = {i};" for i in range(1, 200)) + "\n", encoding="utf-8")
            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root / "src",
                repos=[RepoTarget("demo_repo", "demo_repo", "NATIVE_LIB")],
                tier1=ModelTierConfig(
                    provider="openai_compat",
                    model="glm-5.3",
                    base_url="http://openharmonyctf.tsinghua.edu.cn/v1",
                    api_key_envs=["TEST_KEY_ENV"],
                ),
                platform=PlatformConfig(
                    game_id=5,
                    max_attempts_per_vuln=10,
                    safe_attempt_cap=8,
                    min_submit_confidence=0.65,
                    auto_submit=True,
                ),
            )
            db = StateDB(cfg.db_path)
            router = VOIModelRouter(cfg, db)

            class _ReasonClient:
                async def post(self, url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float):
                    return _FakeHTTPResponse(
                        200,
                        {
                            "choices": [
                                {
                                    "message": {
                                        "content": "",
                                        "reasoning_content": "Checked bounds on line 10; calling search_code next.",
                                        "tool_calls": [
                                            {
                                                "id": "call_r1",
                                                "type": "function",
                                                "function": {"name": "search_code", "arguments": '{"pattern": "v_10"}'},
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 50, "completion_tokens": 25},
                        },
                    )

                async def aclose(self) -> None:
                    pass

            router._client = _ReasonClient()
            router._key_cycles[1] = iter(["k1", "k1"]).__iter__()  # type: ignore[assignment]
            try:
                resp = asyncio.run(
                    router.complete(
                        tier=1,
                        system_prompt="Audit system instructions",
                        cached_prefix="",
                        messages=[{"role": "user", "content": "Inspect svc.cpp"}],
                        worker_session="sess-audit",
                        pattern="deep_audit",
                        repo="demo_repo",
                    )
                )
                # Tool-call turn keeps resp.text clean while persisting reasoning_text for post-contest audit
                self.assertEqual(resp.text, "")
                self.assertIn("Checked bounds on line 10", resp.reasoning_text)
                llm_rows = [
                    json.loads(ln)
                    for ln in (cfg.logs_dir / "llm_audit.jsonl").read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                self.assertEqual(len(llm_rows), 1)
                self.assertIn("Audit system instructions", llm_rows[0]["system_prompt_preview"])
                self.assertIn("Checked bounds on line 10", llm_rows[0]["reasoning_text"])
                self.assertEqual(llm_rows[0]["request_messages_tail"][-1]["content"], "Inspect svc.cpp")

                # Confidence gate blocks low-confidence L1 submission
                f_low = FindingRecord(
                    finding_id="FND-LOW-CONF",
                    node_id="NL",
                    repo="demo_repo",
                    file_path="svc.cpp",
                    trigger_line=5,
                    title="Weak guess",
                    root_cause="Weak",
                    root_predicate="Weak",
                    cwe_id="CWE-787",
                    falsify_verdict="SURVIVED",
                    confidence=0.55,
                )
                f_hi = FindingRecord(
                    finding_id="FND-HI-CONF",
                    node_id="NH",
                    repo="demo_repo",
                    file_path="svc.cpp",
                    trigger_line=10,
                    title="Strong bug",
                    root_cause="Strong",
                    root_predicate="Strong",
                    cwe_id="CWE-787",
                    falsify_verdict="SURVIVED",
                    confidence=0.90,
                )
                db.upsert_finding(f_low)
                db.upsert_finding(f_hi)

                client = CompetitionPlatformClient(cfg, db)
                client.get_config = AsyncMock(return_value={})  # type: ignore[method-assign]
                client.get_challenge_status = AsyncMock(  # type: ignore[method-assign]
                    return_value={"tracks": [{"trackId": "t1", "levels": [{"level": 1, "status": "Available"}]}]}
                )
                client._request_json = AsyncMock(return_value={"status": "WrongAnswer"})  # type: ignore[method-assign]

                with self.assertRaises(SubmissionGuardError) as ctx_conf:
                    asyncio.run(
                        client.submit_level(
                            game_id=5,
                            challenge_id=88,
                            finding_id="FND-LOW-CONF",
                            level=1,
                            answer="svc.cpp:5",
                            dry_run=False,
                            poll=False,
                        )
                    )
                self.assertIn("min_submit_confidence", str(ctx_conf.exception))

                # Valid high-conf L1 submission writes exact `answer` + `counted` to platform_submissions.jsonl
                asyncio.run(
                    client.submit_level(
                        game_id=5,
                        challenge_id=88,
                        finding_id="FND-HI-CONF",
                        level=1,
                        answer="svc.cpp:10",
                        dry_run=False,
                        poll=False,
                    )
                )
                sub_rows = [
                    json.loads(ln)
                    for ln in (cfg.logs_dir / "platform_submissions.jsonl").read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                self.assertEqual(sub_rows[-1]["answer"], "svc.cpp:10")
                self.assertTrue(sub_rows[-1]["counted"])

                # Cross-wave near-duplicate L1 within ±5 lines of rejected svc.cpp:10 must be blocked
                f_near = FindingRecord(
                    finding_id="FND-NEAR-DUP",
                    node_id="NN",
                    repo="demo_repo",
                    file_path="svc.cpp",
                    trigger_line=13,
                    title="Near duplicate",
                    root_cause="Cause",
                    root_predicate="Pred",
                    cwe_id="CWE-787",
                    falsify_verdict="SURVIVED",
                    confidence=0.92,
                )
                db.upsert_finding(f_near)
                with self.assertRaises(SubmissionGuardError) as ctx_near:
                    asyncio.run(
                        client.submit_level(
                            game_id=5,
                            challenge_id=88,
                            finding_id="FND-NEAR-DUP",
                            level=1,
                            answer="svc.cpp:13",
                            dry_run=False,
                            poll=False,
                        )
                    )
                self.assertIn("near-duplicate", str(ctx_near.exception))

                # Record 4 more spaced counted L1 submissions on challenge #88 (total = 5)
                for idx in range(2, 6):
                    db.record_submission(
                        game_id=5,
                        challenge_id=88,
                        finding_id=f"FND-EXTRA-{idx}",
                        level=1,
                        answer=f"svc.cpp:{idx * 20}",
                        track_id=None,
                        status_label="WrongAnswer",
                        accepted=False,
                        counted=True,
                    )
                f_6th = FindingRecord(
                    finding_id="FND-6TH",
                    node_id="N6",
                    repo="demo_repo",
                    file_path="svc.cpp",
                    trigger_line=140,
                    title="6th candidate",
                    root_cause="Cause",
                    root_predicate="Pred",
                    cwe_id="CWE-787",
                    falsify_verdict="SURVIVED",
                    confidence=0.92,
                )
                db.upsert_finding(f_6th)
                # Wave-1 pacing cap (5) blocks the 6th L1 submission
                with self.assertRaises(SubmissionGuardError) as ctx_w1:
                    asyncio.run(
                        client.submit_level(
                            game_id=5,
                            challenge_id=88,
                            finding_id="FND-6TH",
                            level=1,
                            answer="svc.cpp:140",
                            dry_run=False,
                            poll=False,
                            max_l1_cap_override=5,
                        )
                    )
                self.assertIn("L1 cap reached (5/5)", str(ctx_w1.exception))

                # Final wave opens up to hard cap (10): 6th..10th allowed, 11th blocked
                for idx in range(6, 11):
                    db.record_submission(
                        game_id=5,
                        challenge_id=88,
                        finding_id=f"FND-EXTRA-{idx}",
                        level=1,
                        answer=f"svc.cpp:{110 + (idx - 5) * 10}",
                        track_id=None,
                        status_label="WrongAnswer",
                        accepted=False,
                        counted=True,
                    )
                f_11th = FindingRecord(
                    finding_id="FND-11TH",
                    node_id="N11",
                    repo="demo_repo",
                    file_path="svc.cpp",
                    trigger_line=190,
                    title="11th candidate",
                    root_cause="Cause",
                    root_predicate="Pred",
                    cwe_id="CWE-787",
                    falsify_verdict="SURVIVED",
                    confidence=0.92,
                )
                db.upsert_finding(f_11th)
                with self.assertRaises(SubmissionGuardError) as ctx_cap:
                    asyncio.run(
                        client.submit_level(
                            game_id=5,
                            challenge_id=88,
                            finding_id="FND-11TH",
                            level=1,
                            answer="svc.cpp:190",
                            dry_run=False,
                            poll=False,
                        )
                    )
                self.assertIn("L1 cap reached (10/10)", str(ctx_cap.exception))
            finally:
                db.close()

    def test_zstd_t0_passthrough_deep_repo_discovery_and_onsite_selftest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Verify zstd_threads=0 passes `-T0` (not `-T1`)
            arc = root / "demo.tar.zst.enc"
            arc.write_bytes(b"payload")
            out_dir = root / "out"
            seen_zstd_cmds: list[list[str]] = []
            real_popen = subprocess.Popen

            def _mock_t0_popen(cmd: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
                if cmd[0] == "zstd":
                    seen_zstd_cmds.append(list(cmd))
                    return real_popen([sys.executable, "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"], **kwargs)
                if cmd[0] == "openssl":
                    return real_popen([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'OK')"], **kwargs)
                if cmd[0] == "tar":
                    dest = cmd[-1]
                    return real_popen(
                        [sys.executable, "-c", f"import pathlib, sys; sys.stdin.buffer.read(); pathlib.Path({dest!r}, 'a.txt').write_text('ok')"],
                        **kwargs,
                    )
                return real_popen(cmd, **kwargs)

            with patch("arkhound.controller.onsite_launcher.subprocess.Popen", side_effect=_mock_t0_popen):
                decrypt_and_extract_archive(arc, out_dir, "demo123", zstd_threads=0)
            self.assertEqual(seen_zstd_cmds, [["zstd", "-d", "-T0"]])

            # 2. Deep 5-level nested repo under an extra wrapper folder is discovered by _infer_repo_target (max_depth=6)
            oh_root = root / "openharmony_target"
            deep_repo = oh_root / "bundle_wrap" / "base" / "security" / "subsys" / "custom_sa"
            (deep_repo / "src").mkdir(parents=True)
            _git(deep_repo, "init")
            _git(deep_repo, "config", "user.email", "t@example.com")
            _git(deep_repo, "config", "user.name", "T")
            (deep_repo / "src" / "main.cpp").write_text("int HandleIpc() { return 0; }\n", encoding="utf-8")
            _git(deep_repo, "add", ".")
            _git(deep_repo, "commit", "-m", "initial commit")

            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=oh_root,
                offline_mode=True,
                repos=[],
            )
            tgt = _infer_repo_target(cfg, {"title": "subsys_custom_sa", "repository": "subsys_custom_sa"})
            self.assertIsNotNone(tgt)
            assert tgt is not None
            self.assertEqual(tgt.rel_path, "bundle_wrap/base/security/subsys/custom_sa")

            # 3. run_onsite_selftest offline_test_repo check passes on local offline git repo
            db = StateDB(cfg.db_path)
            try:
                report = asyncio.run(
                    run_onsite_selftest(
                        cfg,
                        db,
                        test_repo_dir=oh_root,
                        skip_llm=True,
                        skip_demo=True,
                        skip_platform=True,
                    )
                )
                self.assertTrue(report["overall_ok"])
                self.assertEqual(report["checks"]["offline_test_repo"]["status"], "PASS")
                self.assertEqual(report["checks"]["offline_test_repo"]["git_repos_found"], 1)
            finally:
                db.close()

    def test_advisory_mirror_table_calibration_and_engine_recursion_signal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            adv_dir = root / "advisories" / "security" / "zh" / "security-disclosure" / "2026"
            adv_dir.mkdir(parents=True)
            (adv_dir / "2026-08.md").write_text(
                "| CVE | 漏洞描述 | 漏洞影响 | 严重程度 | CVSS3.1基础得分 | 受影响的版本 | 受影响的仓库 | 修复链接 |\n"
                "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
                "| CVE-2026-25110 | Sensors_medical_sensor空指针解引用漏洞 | 本地攻击者可造成DOS | 低危 | 3.3 | OpenHarmony-v6.0-Release<br/>OpenHarmony-v5.0.3-Release | Sensors_medical_sensor | [6.0.x](https://gitcode.com/openharmony/sensors_medical_sensor/pull/57) |\n"
                "| CVE-2026-50049 | arkcompiler_ets_runtime 越界写漏洞 | 本地攻击者可造成敏感信息泄露 | 中危 | 5.5 | OpenHarmony-v6.0-Release | arkcompiler_ets_runtime | [6.0.x](https://gitcode.com/openharmony/arkcompiler_ets_runtime/pull/13343/) |\n"
                "| CVE-2026-99999 | sensors_medical_sensor 权限绕过漏洞 | 本地攻击者可造成越权 | 高危 | 7.5 | OpenHarmony-v6.1-Release | sensors_medical_sensor | [6.1.x](https://gitcode.com/openharmony/sensors_medical_sensor/merge_requests/99) |\n",
                encoding="utf-8",
            )

            mirror = AdvisoryMirror(root / "advisories" / "security")
            self.assertEqual(mirror.load(), 3)

            # 6.0 baseline matches CVE-2026-25110 (case-insensitive repo) and excludes 6.1-only CVE-2026-99999
            med_60 = mirror.for_repo_and_baseline("sensors_medical_sensor", release_tag="OpenHarmony-v6.0-Release")
            self.assertEqual([r.cve_id for r in med_60], ["CVE-2026-25110"])
            self.assertEqual(med_60[0].primary_cwe, "CWE-476")

            # Unversioned `HEAD` or an unmatched newer baseline (e.g. 6.2) MUST return [] so stale CVEs never bias!
            self.assertEqual(mirror.for_repo_and_baseline("sensors_medical_sensor", release_tag="HEAD"), [])
            self.assertEqual(
                [r.cve_id for r in mirror.for_repo_and_baseline("sensors_medical_sensor", release_tag="OpenHarmony-v6.1-Release")],
                ["CVE-2026-99999"],
            )
            self.assertEqual(
                mirror.for_repo_and_baseline("sensors_medical_sensor", release_tag="OpenHarmony-v6.2-Release"),
                [],
            )

            # Impact column ("敏感信息泄露") must NOT pollute primary_cwe for an OOB write bulletin
            ets_60 = mirror.for_repo_and_baseline("arkcompiler_ets_runtime", release_tag="OpenHarmony-v6.0-Release")
            self.assertEqual([r.cve_id for r in ets_60], ["CVE-2026-50049"])
            self.assertEqual(ets_60[0].primary_cwe, "CWE-787")
            self.assertNotIn("CWE-200", ets_60[0].cwe_ids)

            # Calibration boosts matching CWE-476 to #1 even when 3 other findings exist in the same file
            findings = [
                {"file_path": "a.cpp", "trigger_line": 10, "cwe_id": "CWE-416", "confidence": 0.95, "severity_est": "HIGH"},
                {"file_path": "a.cpp", "trigger_line": 30, "cwe_id": "CWE-362", "confidence": 0.93, "severity_est": "HIGH"},
                {"file_path": "a.cpp", "trigger_line": 50, "cwe_id": "CWE-415", "confidence": 0.90, "severity_est": "HIGH"},
                {"file_path": "a.cpp", "trigger_line": 73, "cwe_id": "CWE-476", "confidence": 0.90, "severity_est": "HIGH"},
            ]
            ranked_med = rank_onsite_candidates(findings, repo_advisories=med_60)
            self.assertEqual(ranked_med[0]["trigger_line"], 73)
            self.assertEqual(ranked_med[0]["_advisory_cve"], "CVE-2026-25110")

            # Sibling CWE-121 is calibrated to bulletin primary CWE-787 while preserving _orig_cwe_id
            ranked_ets = rank_onsite_candidates(
                [{"file_path": "r.cpp", "trigger_line": 955, "cwe_id": "CWE-121", "confidence": 0.95, "severity_est": "HIGH"}],
                repo_advisories=ets_60,
            )
            self.assertEqual(ranked_ets[0]["cwe_id"], "CWE-787")
            self.assertEqual(ranked_ets[0]["_orig_cwe_id"], "CWE-121")

            # Incidental keywords in root_cause prose of an unrelated CWE-415 must NOT trigger CWE-476 overwrite
            unrelated = {
                "file_path": "a.cpp",
                "trigger_line": 114,
                "cwe_id": "CWE-415",
                "title": "释放后未置空指针导致二次释放",
                "root_cause": "释放后未置空指针",
                "confidence": 0.90,
                "severity_est": "HIGH",
            }
            self.assertEqual(calibrate_finding_with_advisories(unrelated, med_60), (0.0, None, None))

            # Empty advisory list -> zero boost / zero side effect
            self.assertEqual(calibrate_finding_with_advisories(findings[0], []), (0.0, None, None))

            # Engine parser flags unguarded recursion as vm_unbounded_recursion_cwe674
            eng_repo = root / "eng_repo"
            (eng_repo / "ecmascript" / "stubs").mkdir(parents=True)
            (eng_repo / "ecmascript" / "stubs" / "rec.cpp").write_text(
                "int ResolveChain(int node) {\n"
                "    if (node <= 0) {\n"
                "        return 0;\n"
                "    }\n"
                "    int acc = 0;\n"
                "    for (int i = 0; i < 4; ++i) {\n"
                "        acc += ResolveChain(node - 1);\n"
                "    }\n"
                "    return acc;\n"
                "}\n"
                "// padding lines so file passes minimum length check\n"
                + "// pad\n" * 15,
                encoding="utf-8",
            )
            # Non-VM subdir with SA stub must classify as SA_IPC (not ENGINE_SUBDIR) for OpenHarmony 6.1 generality
            from arkhound.controller.competition_mode import _detect_archetype_from_content

            sa_sub_repo = root / "oh61_ability"
            (sa_sub_repo / "services" / "abilitymgr").mkdir(parents=True)
            (sa_sub_repo / "services" / "abilitymgr" / "ability_stub.cpp").write_text(
                "int AbilityStub::OnRemoteRequest() { return 0; }\n", encoding="utf-8"
            )
            self.assertEqual(
                _detect_archetype_from_content(sa_sub_repo, "oh61_ability", "services/abilitymgr"),
                "SA_IPC",
            )
            self.assertEqual(
                _detect_archetype_from_content(eng_repo, "eng_repo", "ecmascript/stubs"),
                "ENGINE_SUBDIR",
            )

            entries = analyze_engine_subdir(eng_repo, subdir="ecmascript/stubs")
            self.assertTrue(entries)
            self.assertIn("vm_unbounded_recursion_cwe674", entries[0].risk_signals)

    def test_cartographer_blindspots_cwe908_frontier_cap_and_parallel_challenges(self) -> None:
        from arkhound.controller.scheduler import diversify_frontier
        from arkhound.controller.state_db import SurfaceNode
        from arkhound.infra.trust_slam.native_sink_parser import analyze_native_sinks

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "sample_repo"
            (repo / "interfaces" / "napi").mkdir(parents=True)
            (repo / "services").mkdir(parents=True)
            (repo / "deps" / "liteos" / "mini").mkdir(parents=True)

            # 1. NAPI bridge entry + POSIX/goto-cleanup C helper + unlocked member deref race
            (repo / "interfaces" / "napi" / "bridge_napi.cpp").write_text(
                "napi_value ProcessBuf(napi_env env, napi_callback_info info) {\n"
                "    size_t argc = 1;\n"
                "    napi_value args[1];\n"
                "    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);\n"
                "    void *raw = nullptr;\n"
                "    size_t len = 0;\n"
                "    napi_get_arraybuffer_info(env, args[0], &raw, &len);\n"
                "    return args[0];\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "deps" / "liteos" / "mini" / "file_ops.c").write_text(
                "int LoadCertFile(const char *path) {\n"
                "    char *buf;\n"
                "    int fd;\n"
                "    FILE *fp = fopen(path, \"rb\");\n"
                "    if (fp == NULL) {\n"
                "        goto exit_clean;\n"
                "    }\n"
                "    buf = (char *)malloc(256);\n"
                "    fread(buf, 1, 256, fp);\n"
                "exit_clean:\n"
                "    free(buf);\n"
                "    fclose(fp);\n"
                "    return fd;\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "services" / "stream_mgr.cpp").write_text(
                "int StreamMgr::ResetSession() {\n"
                "    std::lock_guard<std::mutex> lock(sessionMutex_);\n"
                "    session_ = nullptr;\n"
                "    return 0;\n"
                "}\n"
                "int StreamMgr::DispatchCapture() {\n"
                "    int rc = session_->Capture();\n"
                "    return rc;\n"
                "}\n",
                encoding="utf-8",
            )

            sinks = analyze_native_sinks(repo)
            by_sym = {s.symbol: s for s in sinks}
            self.assertIn("ProcessBuf", by_sym)
            self.assertIn("napi_bridge_boundary", by_sym["ProcessBuf"].risk_signals)
            self.assertIn("LoadCertFile", by_sym)
            self.assertIn("c_uninit_goto_cleanup", by_sym["LoadCertFile"].risk_signals)
            # Mild liteos penalty keeps it above min_priority=25
            self.assertGreaterEqual(by_sym["LoadCertFile"].score_bonus, 30.0)
            self.assertIn("StreamMgr::DispatchCapture", by_sym)
            self.assertTrue(
                any(sig.startswith("asymmetric_lock_deref:") for sig in by_sym["StreamMgr::DispatchCapture"].risk_signals)
            )

            # 2. CWE-908 boosted and CWE-457 not penalized in onsite ranking
            ranked = rank_onsite_candidates(
                [
                    {"file_path": "a.c", "trigger_line": 10, "cwe_id": "CWE-401", "confidence": 0.90, "severity_est": "HIGH"},
                    {"file_path": "b.c", "trigger_line": 20, "cwe_id": "CWE-457", "confidence": 0.90, "severity_est": "HIGH"},
                    {"file_path": "c.c", "trigger_line": 30, "cwe_id": "CWE-908", "confidence": 0.90, "severity_est": "HIGH"},
                ]
            )
            self.assertEqual([r["cwe_id"] for r in ranked], ["CWE-908", "CWE-457", "CWE-401"])

            # 3. diversify_frontier respects max_per_file cap on large frontiers without starving overflow
            nodes = [
                SurfaceNode(
                    node_id=f"n{i}",
                    repo="big",
                    module_group="m",
                    archetype="NATIVE_SINK",
                    file_path="hot.cpp" if i < 10 else f"other_{i}.cpp",
                    start_line=i + 1,
                    end_line=i + 20,
                    symbol=f"fn{i}",
                    priority_score=100.0 - i * 0.5,
                )
                for i in range(15)
            ]
            picked = diversify_frontier(nodes, max_nodes=8, per_file_decay=1.0, max_per_file=3)
            self.assertEqual(len(picked), 8)
            self.assertEqual(sum(1 for n in picked if n.file_path == "hot.cpp"), 3)

            # 4. StateDB.fetch_frontier_queue isolates sibling subdirs of the same repo
            db = StateDB(root / "state.db")
            try:
                db.upsert_surface_nodes(
                    [
                        SurfaceNode(
                            node_id="r::a",
                            repo="ets",
                            module_group="g",
                            archetype="ENGINE_SUBDIR",
                            file_path="ecmascript/regexp/a.cpp",
                            start_line=1,
                            end_line=20,
                            symbol="a",
                            priority_score=90.0,
                        ),
                        SurfaceNode(
                            node_id="r::b",
                            repo="ets",
                            module_group="g",
                            archetype="ENGINE_SUBDIR",
                            file_path="ecmascript/builtins/b.cpp",
                            start_line=1,
                            end_line=20,
                            symbol="b",
                            priority_score=95.0,
                        ),
                    ]
                )
                reg_nodes = db.fetch_frontier_queue(repo="ets", subdir="ecmascript/regexp")
                self.assertEqual([n.node_id for n in reg_nodes], ["r::a"])
            finally:
                db.close()

            # 5. parallel_challenges=2 runs distinct repos concurrently while serializing same-repo subdirs
            cfg = AppConfig(workspace_root=root / "ws", ohos_source_root=root / "src")
            (root / "src" / "repo_a").mkdir(parents=True)
            (root / "src" / "repo_a" / "a.cpp").write_text("int a() { return 0; }\n", encoding="utf-8")
            (root / "src" / "repo_b").mkdir(parents=True)
            (root / "src" / "repo_b" / "b.cpp").write_text("int b() { return 0; }\n", encoding="utf-8")
            db2 = StateDB(root / "par.db")
            try:
                orch = CompetitionOrchestrator(cfg, db2, VOIModelRouter(cfg, db2))

                async def _fake_details(game_id: int) -> dict[str, Any]:
                    return {
                        "challenges": [
                            {"id": 1, "title": "repo_a", "score": 10},
                            {"id": 2, "title": "repo_b", "score": 10},
                            {"id": 3, "title": "repo_a", "score": 10},
                        ]
                    }

                async def _fake_status(game_id: int, cid: int) -> dict[str, Any]:
                    return {"tracks": [{"id": f"t-{cid}", "levels": [{"level": 1, "status": "Pending"}]}]}

                active_repos: set[str] = set()
                max_concurrent = 0
                cur_concurrent = 0
                same_repo_overlap = False

                async def _fake_solve(**kwargs: Any) -> dict[str, Any]:
                    nonlocal max_concurrent, cur_concurrent, same_repo_overlap
                    rname = kwargs["target"].name
                    if rname in active_repos:
                        same_repo_overlap = True
                    active_repos.add(rname)
                    cur_concurrent += 1
                    max_concurrent = max(max_concurrent, cur_concurrent)
                    await asyncio.sleep(0.05)
                    cur_concurrent -= 1
                    active_repos.discard(rname)
                    return {"challenge_id": kwargs["challenge_id"], "repo": rname}

                orch.platform.get_game_details = _fake_details  # type: ignore[method-assign]
                orch.platform.get_challenge_status = _fake_status  # type: ignore[method-assign]
                orch.solve_challenge = _fake_solve  # type: ignore[method-assign]
                out = asyncio.run(orch.solve_all_challenges(game_id=2, dry_run=True, parallel_challenges=2))
                self.assertEqual(out["challenges_processed"], 3)
                self.assertEqual(out["parallel_challenges"], 2)
                self.assertEqual(max_concurrent, 2)
                self.assertFalse(same_repo_overlap)
            finally:
                db2.close()

    def test_tier1_pr1_sem_bisect_anchor_rescue_and_copy_status(self) -> None:
        """SemBisect promotes earlier git-blame anchor over non-modifying commits and preserves chronological order."""
        def _git(repo: Path, *args: str) -> str:
            res = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)
            return res.stdout

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "demo_git"
            repo.mkdir()
            _git(repo, "init")
            _git(repo, "config", "user.email", "test@example.com")
            _git(repo, "config", "user.name", "Test")

            src = repo / "core.c"
            src.write_text(
                "int HelperA(int x) {\n    return x + 1;\n}\n\n"
                "int TargetFunc(int *p) {\n    return *p;\n}\n",
                encoding="utf-8",
            )
            _git(repo, "add", "core.c")
            _git(repo, "commit", "-m", "init target func")
            c_intro = _git(repo, "rev-parse", "HEAD").strip()

            # Neighbor-only commit (does NOT modify TargetFunc body!)
            src.write_text(
                "int HelperA(int x) {\n    return x + 2;\n}\n\n"
                "int TargetFunc(int *p) {\n    return *p;\n}\n",
                encoding="utf-8",
            )
            _git(repo, "add", "core.c")
            _git(repo, "commit", "-m", "modify HelperA typo only")
            c_typo = _git(repo, "rev-parse", "HEAD").strip()

            eng = SemBisectEngine(repo)
            self.assertTrue(eng.commit_modifies_symbol_body(c_intro, "core.c", "TargetFunc"))
            self.assertFalse(eng.commit_modifies_symbol_body(c_typo, "core.c", "TargetFunc"))

            async def _always_flawed_on_typo(snap: str, diff: str, pred: str) -> tuple[bool, str]:
                # Simulate noisy LLM saying flaw exists on c_typo and c_intro alike
                return True, "flaw present"

            bres = asyncio.run(
                eng.semantic_bisect(
                    ref="HEAD",
                    file_path="core.c",
                    trigger_line=6,
                    predicate="unchecked null deref in TargetFunc",
                    evaluator=_always_flawed_on_typo,
                    symbol_hint="TargetFunc",
                )
            )
            self.assertEqual(bres.introducing_commit, c_intro)

    def test_tier1_pr1_state_db_monotonic_attempts_and_observer_evidence_refs(self) -> None:
        """StateDB preserves monotonic submit_attempts on upsert; Observer verifies basename evidence refs."""
        with tempfile.TemporaryDirectory() as td:
            from arkhound.adapters.platform_client import compact_challenge

            root = Path(td)
            repo = root / "repo"
            (repo / "services" / "sub").mkdir(parents=True)
            (repo / "services" / "sub" / "foo.cpp").write_text("int a = 1;\nint b = 2;\nint c = 3;\n", encoding="utf-8")

            db = StateDB(root / "state.db")
            try:
                f = FindingRecord(
                    finding_id="FND-MONO-1",
                    node_id="N1",
                    repo="repo",
                    file_path="services/sub/foo.cpp",
                    trigger_line=2,
                    title="t",
                    root_cause="rc",
                    root_predicate="rp",
                    submit_attempts=4,
                )
                db.upsert_finding(f)
                # Re-upserting with stale submit_attempts=0 must NOT reset attempts!
                f2 = FindingRecord(
                    finding_id="FND-MONO-1",
                    node_id="N1",
                    repo="repo",
                    file_path="services/sub/foo.cpp",
                    trigger_line=2,
                    title="t",
                    root_cause="rc",
                    root_predicate="rp",
                    submit_attempts=0,
                )
                db.upsert_finding(f2)
                saved = db.list_findings(repo="repo")[0]
                self.assertEqual(int(saved["submit_attempts"]), 4)

                from arkhound.controller.observer import Observer

                obs = Observer(db, repo)
                verified, broken = obs.verify_evidence_refs(
                    ["See foo.cpp:2 and missing.cpp:99"], default_file="services/sub/foo.cpp"
                )
                self.assertEqual(verified, 1)
                self.assertEqual(broken, ["missing.cpp:99"])
            finally:
                db.close()

    def test_tier1_pr1_native_sink_ctor_filter_and_cross_module_signals(self) -> None:
        """Native sink parser ignores C++ ctor initializer lists and detects reentrant loop callbacks & widening casts."""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "services").mkdir()
            (repo / "services" / "svc.cpp").write_text(
                "class Demo {\n"
                "public:\n"
                "    Demo(int x)\n"
                "        : member_(x)\n"
                "    {\n"
                "        memcpy(buf_, &x, sizeof(x));\n"
                "    }\n"
                "};\n\n"
                "void NotifyAll(std::vector<Listener*> &listeners) {\n"
                "    for (auto *cb : listeners) {\n"
                "        cb->OnChanged();\n"
                "    }\n"
                "}\n\n"
                "void CopySamples(uint8_t *raw, size_t count) {\n"
                "    auto *dst = reinterpret_cast<uint32_t*>(raw);\n"
                "    for (size_t i = 0; i < count; ++i) {\n"
                "        dst[i] = 0;\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            entries = analyze_native_sinks(repo, archetype="SA_IPC")
            by_sym = {e.symbol: e.risk_signals for e in entries}
            self.assertNotIn("member_", by_sym)
            self.assertIn("reentrant_callback_in_container_loop", by_sym.get("NotifyAll", []))
            self.assertIn("widening_ptr_cast_unit_mismatch_risk", by_sym.get("CopySamples", []))

    def test_finals_2026_submission_control_ohctf_session_and_config_spec(self) -> None:
        """Verify 2026-12-20 finals spec: submissionControl quotas, isEnabled, ohctf_session.json fallback, and configs."""
        with tempfile.TemporaryDirectory() as td:
            from arkhound.adapters.platform_client import compact_challenge

            root = Path(td)
            # 1. compact_challenge preserves submissionControl & isEnabled; guard blocks exceeded quotas
            raw_ch = {
                "id": 1,
                "title": "demo",
                "tracks": [
                    {"trackId": "tr-1", "isEnabled": True, "levels": [{"level": 1, "status": "Unsolved", "attemptsUsed": 0}]},
                    {"trackId": "tr-dis", "isEnabled": False, "levels": [{"level": 1, "status": "Unsolved", "attemptsUsed": 0}]},
                ],
                "submissionControl": {
                    "gameDailyTeam": {"limit": 500, "used": 10, "remaining": 490, "unlimited": False, "exceeded": False},
                    "challengeDailyTeam": {"limit": 10, "used": 2, "remaining": 8, "unlimited": False, "exceeded": False},
                    "challengeTotalTeam": {"limit": 10, "used": 10, "remaining": 0, "unlimited": False, "exceeded": True},
                },
            }
            comp = compact_challenge(raw_ch)
            self.assertIn("submissionControl", comp)
            self.assertFalse(comp["tracks"][1]["isEnabled"])
            ok, reason = CompetitionPlatformClient.check_challenge_state_guards(comp, level=1)
            self.assertFalse(ok)
            self.assertIn("ChallengeTotalTeam", reason)

            # Reset total quota -> disabled track must still be rejected
            comp["submissionControl"]["challengeTotalTeam"] = {
                "limit": 10, "used": 1, "remaining": 9, "unlimited": False, "exceeded": False
            }
            ok2, reason2 = CompetitionPlatformClient.check_challenge_state_guards(comp, level=1, track_id="tr-dis")
            self.assertFalse(ok2)
            self.assertIn("disabled", reason2.lower())
            ok3, _ = CompetitionPlatformClient.check_challenge_state_guards(comp, level=1, track_id="tr-1")
            self.assertTrue(ok3)

            # 2. JSON session fallback (`~/.ohctf_session.json`) loads HarmonyCTF_Token seamlessly
            sess_file = root / "ohctf_session.json"
            sess_file.write_text(
                json.dumps({
                    "base_url": "https://thuctf.tsinghua.edu.cn/harmonyctf",
                    "cookies": {"HarmonyCTF_Token": "dummy-session-tok"},
                }),
                encoding="utf-8",
            )
            cfg = AppConfig()
            cfg.platform.cookie_jar = sess_file
            db = StateDB(root / "state.db")
            try:
                cli = CompetitionPlatformClient(cfg, db)
                c = cli._get_client()
                self.assertEqual(c.cookies.get("HarmonyCTF_Token"), "dummy-session-tok")
                asyncio.run(cli.aclose())
            finally:
                db.close()

            # 3. Official onsite & pretest config templates align with 2026-12-20 manual
            repo_root = Path(__file__).resolve().parents[1]
            onsite_cfg = load_config(repo_root / "config.onsite.example.yaml")
            self.assertEqual(onsite_cfg.platform.game_id, 7)
            self.assertEqual(onsite_cfg.tier1.model, "deepseek-v4.1-flash-1214")
            self.assertEqual(onsite_cfg.tier2.model, "glm-5.3")
            self.assertEqual(onsite_cfg.tier3.model, "deepseek-v4.1-flash-1214")
            self.assertEqual(onsite_cfg.budget.max_total_usd, 2850.0)
            pretest_cfg = load_config(repo_root / "config.pretest.example.yaml")
            self.assertEqual(pretest_cfg.platform.game_id, 6)
            self.assertEqual(pretest_cfg.tier2.model, "glm-5.3")
            self.assertEqual(pretest_cfg.tier3.model, "deepseek-v4.1-flash-1214")

    def test_in_function_anchor_backtrack_and_observer_patch_line(self) -> None:
        """Zero-token static backtrack resolves upstream origin without crossing function boundaries."""
        from arkhound.controller.observer import Observer, find_in_function_anchor_lines

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_dir = root / "src" / "dfs_demo" / "services"
            src_dir.mkdir(parents=True)
            cpp_file = src_dir / "asset_handler.cpp"
            cpp_file.write_text(
                "\n".join(
                    [
                        "void OtherHelper(const std::string &dir) {",
                        "    std::string filenameWithPath = dir + \"/unrelated\";",
                        "}",
                        "",
                        "std::string AssetHandler::ExtractFile(const std::string &dir, const char *raw) {",
                        "    if (!raw) {",
                        "        return \"\";",
                        "    }",
                        "    std::string filenameWithPath(raw);",
                        "    filenameWithPath = dir + filenameWithPath;",
                        "    size_t pos = filenameWithPath.rfind('/');",
                        "    if (pos == std::string::npos) {",
                        "        return \"\";",
                        "    }",
                        "    std::string tail = filenameWithPath.substr(pos + 1);",
                        "    if (!IsDir(filenameWithPath)) {",
                        "        MkDirRecurse(filenameWithPath, 0755);",
                        "    }",
                        "    int ok = OpenCurrent();",
                        "    if (ok != 0) {",
                        "        LOGE(\"open failed\");",
                        "    }",
                        "    std::fstream file;",
                        "    file.open(filenameWithPath, std::ios_base::out | std::ios_base::binary);",
                        "    return filenameWithPath;",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            repo_dir = root / "src" / "dfs_demo"
            # Line 24 is `file.open(filenameWithPath, ...)` -> must backtrack to line 10 (NOT line 2 in OtherHelper!)
            anchors = find_in_function_anchor_lines(repo_dir, "services/asset_handler.cpp", 24)
            self.assertTrue(anchors)
            self.assertEqual(anchors[0], 10)
            self.assertNotIn(2, anchors)

            # Observer preserves validated LLM `patch_line` and static anchor inside capability_edge["_alt_l1_lines"]
            db = StateDB(root / "state.db")
            try:
                obs = Observer(db, repo_dir)
                raw_json = json.dumps(
                    {
                        "verdict": "CANDIDATE",
                        "confidence": 0.90,
                        "findings": [
                            {
                                "file_path": "services/asset_handler.cpp",
                                "trigger_line": 24,
                                "patch_line": 10,
                                "title": "Zip-Slip 路径遍历",
                                "root_cause": "未校验 .. 直接拼接路径并写入",
                                "cwe_id": "CWE-22",
                                "severity_est": "HIGH",
                                "confidence": 0.90,
                            }
                        ],
                    },
                    ensure_ascii=False,
                )
                res = obs.ingest_audit_result(
                    node_id="n1",
                    repo="dfs_demo",
                    worker_session="sess-1",
                    raw_output=f"```json\n{raw_json}\n```",
                )
                self.assertEqual(len(res["findings"]), 1)
                f = res["findings"][0]
                self.assertEqual(f.trigger_line, 24)  # Primary stays untouched!
                self.assertEqual(f.capability_edge.get("_alt_l1_lines")[0], 10)
            finally:
                db.close()

    def test_top2_anchor_dual_shot_and_adaptive_wrong_attempt_gate(self) -> None:
        """Top-2 high-conf dual-shot recovers offset line; wrong L1 escalation enforces 1-pass & 2-pass gates."""
        from arkhound.controller.competition_mode import (
            CompetitionOrchestrator,
            _adaptive_verification_policy,
            _count_challenge_l1_wrongs,
        )
        from arkhound.harness.model_router import LLMResponse, VOIModelRouter

        # 1. Policy escalation tiers
        p0 = _adaptive_verification_policy(2, 0.65)
        self.assertEqual((p0["tier"], p0["verify_passes"], p0["min_confidence"]), ("normal", 0, 0.65))
        p3 = _adaptive_verification_policy(3, 0.65)
        self.assertEqual((p3["tier"], p3["verify_passes"], p3["min_confidence"]), ("alert", 1, 0.78))
        p5 = _adaptive_verification_policy(5, 0.65)
        self.assertEqual((p5["tier"], p5["verify_passes"], p5["min_confidence"], p5["require_zero_broken_refs"]), ("endgame", 2, 0.85, True))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_dir = root / "src" / "dfs_demo"
            (repo_dir / "services").mkdir(parents=True)
            (repo_dir / "services" / "asset.cpp").write_text(
                "\n".join(
                    [
                        "void ExtractFile(const std::string &dir, const char *raw) {",
                        "    std::string filenameWithPath(raw);",
                        "    filenameWithPath = dir + filenameWithPath;",
                        "    int a = 1;",
                        "    int b = 2;",
                        "    int c = 3;",
                        "    int d = 4;",
                        "    int e = 5;",
                        "    int f = 6;",
                        "    int g = 7;",
                        "    std::fstream out;",
                        "    out.open(filenameWithPath, std::ios_base::out);",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            cfg = AppConfig(workspace_root=root / "ws", ohos_source_root=root / "src")
            cfg.platform.min_submit_confidence = 0.65
            cfg.repos = [RepoTarget(name="dfs_demo", rel_path="dfs_demo", archetype="SA_IPC")]
            db = StateDB(root / "ws" / "state.db")
            router = VOIModelRouter(cfg, db)
            runner = CompetitionOrchestrator(cfg, db, router)
            try:
                f_top = FindingRecord(
                    finding_id="FND-DUAL1",
                    node_id="n1",
                    repo="dfs_demo",
                    file_path="services/asset.cpp",
                    trigger_line=12,
                    title="Zip-Slip 路径写入",
                    root_cause="路径未校验直接拼接写入",
                    root_predicate="unvalidated path concat",
                    cwe_id="CWE-22",
                    falsify_verdict="SURVIVED",
                    severity_est="HIGH",
                    confidence=0.90,
                    capability_edge={"_alt_l1_lines": [3]},
                )
                runner.db.upsert_finding(f_top)

                # Mock platform: primary :12 -> WrongAnswer, dual-shot alt :3 -> Accepted!
                submitted_l1: list[str] = []

                async def fake_status(gid: int, cid: int) -> dict[str, Any]:
                    return {
                        "id": cid,
                        "attempts": len(submitted_l1),
                        "cooldown": {"wrongCount": len(submitted_l1), "wrongAnswerLimit": 5, "cooldownUntil": None},
                        "submissionControl": {
                            "challengeTotalTeam": {"limit": 10, "used": len(submitted_l1), "remaining": 10 - len(submitted_l1), "exceeded": False},
                        },
                        "challengeLock": {"isLocked": False},
                        "tracks": [
                            {
                                "trackId": "tr-1",
                                "isEnabled": True,
                                "levels": [
                                    {"level": 1, "status": "Solved" if "services/asset.cpp:3" in submitted_l1 else "Unsolved"},
                                    {"level": 2, "status": "Solved"},
                                    {"level": 3, "status": "Solved"},
                                ],
                            }
                        ],
                    }

                async def fake_submit_level(**kwargs: Any) -> dict[str, Any]:
                    ans = str(kwargs["answer"])
                    submitted_l1.append(ans)
                    accepted = ans.endswith(":3")
                    runner.db.record_submission(
                        game_id=kwargs["game_id"],
                        challenge_id=kwargs["challenge_id"],
                        finding_id=kwargs["finding_id"],
                        level=1,
                        answer=ans,
                        track_id="tr-1" if accepted else "",
                        status_label="Accepted" if accepted else "WrongAnswer",
                        accepted=accepted,
                        counted=True,
                    )
                    return {
                        "polledStatus": "Accepted" if accepted else "WrongAnswer",
                        "trackId": "tr-1" if accepted else None,
                    }

                runner.platform.get_challenge_status = fake_status  # type: ignore[method-assign]
                runner.platform.submit_level = fake_submit_level  # type: ignore[method-assign]

                summary = asyncio.run(
                    runner.solve_challenge(
                        game_id=7,
                        challenge_id=201,
                        target=cfg.repos[0],
                        max_nodes=0,
                        dry_run=False,
                    )
                )
                self.assertEqual(submitted_l1, ["services/asset.cpp:12", "services/asset.cpp:3"])
                self.assertIn("tr-1", summary["hit_tracks"])

                # 2. Endgame (wrong_l1 >= 5): 2-pass consensus blocks broken refs, passes when both approve cleanly!
                for idx in range(5):
                    runner.db.record_submission(
                        game_id=7,
                        challenge_id=202,
                        finding_id=f"FND-OLD-{idx}",
                        level=1,
                        answer=f"other/file_{idx}.cpp:{20 + idx}",
                        status_label="WrongAnswer",
                        accepted=False,
                        counted=True,
                    )
                self.assertEqual(_count_challenge_l1_wrongs(runner.db, game_id=7, challenge_id=202), 5)

                # Case A: Pass 1 cites a broken ref -> endgame gate MUST reject
                called_tiers: list[int] = []

                async def fake_complete_broken(**kwargs: Any) -> LLMResponse:
                    called_tiers.append(int(kwargs["tier"]))
                    return LLMResponse(
                        text='```json\n{"approve": true, "verified_line": 3, "verified_confidence": 0.90, "evidence_refs": ["services/nonexistent.cpp:999"], "reason": "broken ref"}\n```',
                        model_tier=int(kwargs["tier"]),
                        model_name="mock",
                        input_tokens=10,
                        cached_tokens=0,
                        output_tokens=10,
                        cost_usd=0.0,
                        latency_ms=1,
                    )

                runner.router.complete = fake_complete_broken  # type: ignore[method-assign]
                endgame_pol = _adaptive_verification_policy(5, 0.65)
                res_bad = asyncio.run(
                    runner._presubmit_verify_l1_candidate(
                        target=cfg.repos[0],
                        finding={"finding_id": "FND-EG1", "file_path": "services/asset.cpp", "cwe_id": "CWE-22", "title": "t", "root_cause": "rc", "confidence": 0.90},
                        candidate_line=3,
                        game_id=7,
                        challenge_id=202,
                        policy=endgame_pol,
                    )
                )
                self.assertFalse(res_bad["approved"])
                self.assertIn("grounding_failed", res_bad["reason"])
                self.assertEqual(called_tiers, [2])

                # Case B: Both Pass 1 (Tier-2) and Pass 2 (Tier-3) approve with real code refs -> approved!
                called_tiers.clear()

                async def fake_complete_ok(**kwargs: Any) -> LLMResponse:
                    called_tiers.append(int(kwargs["tier"]))
                    return LLMResponse(
                        text='```json\n{"approve": true, "verified_line": 3, "verified_confidence": 0.91, "evidence_refs": ["services/asset.cpp:3", "services/asset.cpp:12"], "reason": "verified"}\n```',
                        model_tier=int(kwargs["tier"]),
                        model_name="mock",
                        input_tokens=10,
                        cached_tokens=0,
                        output_tokens=10,
                        cost_usd=0.0,
                        latency_ms=1,
                    )

                runner.router.complete = fake_complete_ok  # type: ignore[method-assign]
                res_ok = asyncio.run(
                    runner._presubmit_verify_l1_candidate(
                        target=cfg.repos[0],
                        finding={"finding_id": "FND-EG2", "file_path": "services/asset.cpp", "cwe_id": "CWE-22", "title": "t", "root_cause": "rc", "confidence": 0.90},
                        candidate_line=3,
                        game_id=7,
                        challenge_id=202,
                        policy=endgame_pol,
                    )
                )
                self.assertTrue(res_ok["approved"])
                self.assertEqual(called_tiers, [2, 3])
                self.assertEqual(len(res_ok["passes"]), 2)
            finally:
                db.close()

    def test_cookie_jar_path_specificity_prefers_longer_path(self) -> None:
        """RFC 6265 path specificity prevents a stale `path=/` token from shadowing `/harmonyctf`."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jar_path = root / "agent.cookies"
            jar_path.write_text(
                "# Netscape HTTP Cookie File\n"
                "thuctf.tsinghua.edu.cn\tFALSE\t/\tFALSE\t\tHarmonyCTF_Token\tstale-root-token\n"
                "thuctf.tsinghua.edu.cn\tFALSE\t/harmonyctf\tTRUE\t1999999999\tHarmonyCTF_Token\tfresh-subpath-token\n",
                encoding="utf-8",
            )
            cfg = AppConfig()
            cfg.platform.cookie_jar = jar_path
            db = StateDB(root / "state.db")
            try:
                cli = CompetitionPlatformClient(cfg, db)
                hc = cli._get_client()
                req = hc.build_request("GET", "https://thuctf.tsinghua.edu.cn/harmonyctf/api/account/profile")
                cookie_hdr = req.headers.get("cookie", "")
                self.assertEqual(cookie_hdr, "HarmonyCTF_Token=fresh-subpath-token")
                asyncio.run(cli.aclose())
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
