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
from arkhound.controller.competition_mode import CompetitionOrchestrator, CooldownDeferredError
from arkhound.controller.onsite_launcher import (
    DECRYPT_MARKER_NAME,
    extract_passphrase_from_notices,
    is_already_decrypted,
    verify_sha256_file,
)
from arkhound.controller.state_db import FindingRecord, StateDB
from arkhound.harness.model_router import VOIModelRouter
from arkhound.harness.tools import OPENAI_TOOL_SCHEMAS, RepoReadOnlyTools, clear_code_files_cache
from arkhound.infra.git_archaeology.git_hydrator import ensure_git_repo_ready
from arkhound.infra.git_archaeology.sem_bisect import SemBisectEngine
from arkhound.infra.trust_slam.ipc_stub_parser import analyze_stub_file
from arkhound.infra.trust_slam.native_sink_parser import analyze_native_sinks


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


if __name__ == "__main__":
    unittest.main()
