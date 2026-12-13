"""Automated unit and integration tests for ArkHound core subsystems."""

from __future__ import annotations

import asyncio
import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from arkhound.adapters import (
    CaptchaRequiredError,
    CompetitionPlatformClient,
    ComplianceViolationError,
    PIISanitizer,
    ReportPackager,
    SubmissionGuardError,
    encrypt_api_data,
    redact_sensitive,
)
from arkhound.config import AppConfig, RepoTarget
from arkhound.controller import (
    EvidenceRecord,
    FindingRecord,
    Observer,
    PortfolioOptimizer,
    StateDB,
    TrustChainAnalyzer,
)
from arkhound.eval import evaluate_nday_benchmark, render_stats_html, render_stats_markdown
from arkhound.harness.model_router import LLMResponse
from arkhound.harness.runner import WorkerRunner, extract_tool_calls
from arkhound.harness.tools import RepoReadOnlyTools
from arkhound.controller.watchdog import ZeroStrategyWatchdog
from arkhound.infra.git_archaeology import SemBisectEngine
from arkhound.infra.trust_slam import TrustSlamCartographer, analyze_idl_server_rpcs, analyze_native_sinks


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


class TestTrustSlamCartographer(unittest.TestCase):
    def test_selinux_attributes_1hop_service_auth_and_pr_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sepolicy = root / "sepolicy"
            sepolicy.mkdir(parents=True)
            (sepolicy / "service_contexts").write_text("200 u:object_r:sa_accountmgr:s0\n", encoding="utf-8")
            (sepolicy / "app.te").write_text(
                "typeattribute normal_hap hap_domain;\n"
                "allow hap_domain sa_accountmgr:samgr_class { get };\n",
                encoding="utf-8",
            )

            repo_dir = root / "account_os_account"
            (repo_dir / "sa_profile").mkdir(parents=True)
            (repo_dir / "services").mkdir(parents=True)
            (repo_dir / "sa_profile" / "200.json").write_text(
                json.dumps({"process": "accountmgr", "systemability": [{"name": 200}]}),
                encoding="utf-8",
            )
            (repo_dir / "services" / "account_stub.cpp").write_text(
                """
class AccountStub {
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply);
};

void AccountStub::InitMap() {
    memberFuncMap_[1] = &AccountStub::HandleCreateAccount;
    memberFuncMap_[2] = &AccountStub::HandleDeleteAccount;
    memberFuncMap_[3] = &AccountStub::HandleQueryInfo;
    memberFuncMap_[4] = &AccountStub::HandleUncheckedRaw;
}

int32_t AccountStub::HandleCreateAccount(MessageParcel &data, MessageParcel &reply) {
    if (!VerifyCallingPermission("ohos.permission.MANAGE_LOCAL_ACCOUNTS")) {
        return -1;
    }
    std::string name = data.ReadString();
    return service_->CreateAccount(name);
}

int32_t AccountStub::HandleDeleteAccount(MessageParcel &data, MessageParcel &reply) {
    int32_t id = data.ReadInt32();
    return service_->DeleteAccount(id);
}

int32_t AccountStub::HandleQueryInfo(MessageParcel &data, MessageParcel &reply) {
    if (!IsSystemApp()) {
        return -1;
    }
    int32_t id = data.ReadInt32();
    return service_->QueryInfo(id);
}

int32_t AccountStub::HandleUncheckedRaw(MessageParcel &data, MessageParcel &reply) {
    uint32_t len = data.ReadUint32();
    const void *buf = data.ReadRawData(len);
    char dst[64];
    memcpy(dst, buf, len);
    return 0;
}
""".strip()
                + "\n",
                encoding="utf-8",
            )
            (repo_dir / "services" / "account_service.cpp").write_text(
                """
int32_t AccountService::DeleteAccount(int32_t id) {
    if (!VerifyCallingPermission("ohos.permission.MANAGE_LOCAL_ACCOUNTS")) {
        return -1;
    }
    return DoDelete(id);
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            # Initialize git for PR-Delta test
            _git(repo_dir, "init", "-b", "main")
            _git(repo_dir, "config", "user.name", "tester")
            _git(repo_dir, "config", "user.email", "tester@example.com")
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "base")
            base_sha = _git(repo_dir, "rev-parse", "HEAD")

            # Modify 1-hop service file in a follow-up commit
            svc_path = repo_dir / "services" / "account_service.cpp"
            svc_path.write_text(
                svc_path.read_text(encoding="utf-8").replace("DoDelete(id)", "DoDelete(id + 1)"),
                encoding="utf-8",
            )
            _git(repo_dir, "add", ".")
            _git(repo_dir, "commit", "-m", "touch delegated service")

            cfg = AppConfig(
                workspace_root=root / "ws",
                ohos_source_root=root,
                sepolicy_root=sepolicy,
                repos=[RepoTarget("account_os_account", "account_os_account", "SA_IPC")],
            )
            db = StateDB(cfg.db_path)
            try:
                carto = TrustSlamCartographer(cfg, db)
                nodes = carto.map_repository(cfg.repos[0])
                by_sym = {n.symbol: n for n in nodes}

                self.assertIn("AccountStub::HandleDeleteAccount", by_sym)
                self.assertIn("AccountStub::HandleUncheckedRaw", by_sym)

                del_node = by_sym["AccountStub::HandleDeleteAccount"]
                raw_node = by_sym["AccountStub::HandleUncheckedRaw"]

                # SELinux attribute expansion found normal_hap via hap_domain
                self.assertIn("normal_hap", raw_node.selinux_callers)
                self.assertTrue(raw_node.auth_summary["untrusted_selinux_reachable"])

                # 1-hop ServiceImpl resolution found VerifyCallingPermission in AccountService::DeleteAccount
                self.assertTrue(del_node.auth_summary["delegated_service_auth"])
                self.assertFalse(del_node.privilege_delta)

                # Truly unauthenticated outlier handler flagged with privilege_delta and pre_auth_reads=2
                self.assertTrue(raw_node.privilege_delta)
                self.assertEqual(raw_node.pre_auth_reads, 2)
                self.assertGreater(raw_node.priority_score, del_node.priority_score)

                # PR-Delta detects change in 1-hop delegated service file
                impacted = carto.map_pr_delta(cfg.repos[0], base_ref=base_sha, head_ref="HEAD")
                impacted_syms = {n.symbol for n in impacted}
                self.assertIn("AccountStub::HandleDeleteAccount", impacted_syms)

                # Native sink cartographer detects unguarded nothrow deref and smart-ptr manual delete,
                # while ignoring properly null-checked allocations.
                (repo_dir / "interfaces" / "native").mkdir(parents=True)
                (repo_dir / "interfaces" / "native" / "client_api.cpp").write_text(
                    """
static OHOS::sptr<Channel> g_ch;

static int32_t CreateChannelBad()
{
    if (g_ch == nullptr) {
        g_ch = new (std::nothrow) Channel();
    }
    return g_ch->Open();
}

static int32_t CreateChannelGood()
{
    auto p = new (std::nothrow) Channel();
    if (p == nullptr) {
        return -1;
    }
    return p->Open();
}

static void DestroyBad()
{
    delete g_ch;
    g_ch = nullptr;
}
""".strip()
                    + "\n",
                    encoding="utf-8",
                )
                sinks = {s.symbol: s for s in analyze_native_sinks(repo_dir, subdir="interfaces/native")}
                self.assertIn("CreateChannelBad", sinks)
                self.assertTrue(any("unchecked_alloc_deref:g_ch" in sig for sig in sinks["CreateChannelBad"].risk_signals))
                self.assertNotIn("CreateChannelGood", sinks)
                self.assertIn("DestroyBad", sinks)
                self.assertTrue(any("smart_ptr_manual_delete:g_ch" in sig for sig in sinks["DestroyBad"].risk_signals))

                # OpenHarmony 6.0/7.0 IDL interface -> Server RPC mapping & Privilege Delta
                (repo_dir / "idl").mkdir(parents=True)
                (repo_dir / "idl" / "IDemoPolicy.idl").write_text(
                    "interface IDemoPolicy {\n"
                    "    void SetMode([in] int mode);\n"
                    "    void SetVolume([in] int vol);\n"
                    "    void SetMute([in] boolean mute);\n"
                    "    void UpdatePolicy([in] String cfg);\n"
                    "};\n",
                    encoding="utf-8",
                )
                (repo_dir / "services" / "demo_policy_server.h").write_text(
                    "class DemoPolicyServer : public SystemAbility, public DemoPolicyStub {\n};\n",
                    encoding="utf-8",
                )
                (repo_dir / "services" / "demo_policy_server.cpp").write_text(
                    "int32_t DemoPolicyServer::SetMode(int mode) {\n"
                    "    if (!VerifySystemPermission()) { return -1; }\n"
                    "    return 0;\n"
                    "}\n"
                    "int32_t DemoPolicyServer::SetVolume(int vol) {\n"
                    "    if (!VerifySystemPermission()) { return -1; }\n"
                    "    return 0;\n"
                    "}\n"
                    "int32_t DemoPolicyServer::SetMute(bool mute) {\n"
                    "    if (!VerifySystemPermission()) { return -1; }\n"
                    "    return 0;\n"
                    "}\n"
                    "int32_t DemoPolicyServer::UpdatePolicy(const std::string &cfg) {\n"
                    "    char buf[16];\n"
                    "    memcpy(buf, cfg.data(), cfg.size());\n"
                    "    return 0;\n"
                    "}\n",
                    encoding="utf-8",
                )
                idl_rpcs = {r.method_name: r for r in analyze_idl_server_rpcs(repo_dir, untrusted_selinux=True)}
                self.assertIn("UpdatePolicy", idl_rpcs)
                self.assertTrue(idl_rpcs["UpdatePolicy"].privilege_delta)
                self.assertFalse(idl_rpcs["SetMode"].privilege_delta)
                self.assertGreater(idl_rpcs["UpdatePolicy"].priority_score, idl_rpcs["SetMode"].priority_score)

                # Lock-Delta detects unlocked member mutation when sibling method locks the same member,
                # while ignoring `std::atomic` members.
                (repo_dir / "services" / "stream_mgr.h").write_text(
                    "class StreamMgr {\n    int32_t streamCnt_ = 0;\n    std::atomic<int32_t> atomicCnt_{0};\n};\n",
                    encoding="utf-8",
                )
                (repo_dir / "services" / "stream_mgr.cpp").write_text(
                    "void StreamMgr::SetDecStreamCnt()\n{\n"
                    "    std::lock_guard<std::mutex> lock(lifeMutex_);\n"
                    "    streamCnt_--;\n"
                    "    atomicCnt_--;\n"
                    "}\n"
                    "void StreamMgr::SetIncStreamCnt()\n{\n"
                    "    streamCnt_++;\n"
                    "}\n"
                    "void StreamMgr::SetIncAtomicCnt()\n{\n"
                    "    atomicCnt_++;\n"
                    "}\n",
                    encoding="utf-8",
                )
                lock_sinks = {s.symbol: s for s in analyze_native_sinks(repo_dir, subdir="services")}
                self.assertIn("StreamMgr::SetIncStreamCnt", lock_sinks)
                self.assertTrue(
                    any("asymmetric_lock_mutation:streamCnt_@lifeMutex_" in sig for sig in lock_sinks["StreamMgr::SetIncStreamCnt"].risk_signals)
                )
                self.assertNotIn("StreamMgr::SetIncAtomicCnt", lock_sinks)

                # Parcel unchecked size/index & async raw `this` capture static detectors
                (repo_dir / "services" / "async_parcel.cpp").write_text(
                    "void AsyncSvc::HandleParcel(MessageParcel &data)\n{\n"
                    "    uint32_t cnt = data.ReadUint32();\n"
                    "    buf_.resize(cnt);\n"
                    "    handler_->PostTask([this]() { this->Run(); });\n"
                    "}\n",
                    encoding="utf-8",
                )
                extra_sinks = {s.symbol: s for s in analyze_native_sinks(repo_dir, subdir="services")}
                self.assertIn("AsyncSvc::HandleParcel", extra_sinks)
                sigs = extra_sinks["AsyncSvc::HandleParcel"].risk_signals
                self.assertTrue(any("parcel_unchecked_size_or_index:cnt" in s for s in sigs))
                self.assertIn("async_raw_this_capture", sigs)
            finally:
                db.close()


class TestSemBisectBlame(unittest.TestCase):
    def test_rename_symbol_anchor_bisect_and_upstream_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "tester")
            _git(repo, "config", "user.email", "tester@example.com")

            # C1: Safe initial implementation
            f1 = repo / "old_parser.cpp"
            f1.write_text(
                """
int ParsePacket(const uint8_t *buf, uint32_t len) {
    if (len > MAX_PACKET_LEN) {
        return -1;
    }
    char out[64];
    memcpy(out, buf, len);
    return 0;
}
""".strip()
                + "\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "C1: initial safe parser")

            # C2: Introducing commit removes upper bound check
            f1.write_text(
                """
int ParsePacket(const uint8_t *buf, uint32_t len) {
    char out[64];
    memcpy(out, buf, len);
    return 0;
}
""".strip()
                + "\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "C2: refactor drops len bound check")
            c2_sha = _git(repo, "rev-parse", "HEAD")

            # C3: Formatting / comment-only commit (must be skipped)
            f1.write_text(
                """
// pure comment update
int ParsePacket(const uint8_t *buf, uint32_t len) {
    char out[64];
    memcpy(out, buf, len);
    return 0;
}
""".strip()
                + "\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "C3: add comment only")

            # C4: Rename file and prepend 60 lines (testing rename tracking + line drift immunity)
            _git(repo, "mv", "old_parser.cpp", "new_parser.cpp")
            f2 = repo / "new_parser.cpp"
            padding = "\n".join(f"static const int PAD_{i} = {i};" for i in range(60))
            f2.write_text(padding + "\n\n" + f2.read_text(encoding="utf-8"), encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "C4: rename file and add constants")
            _git(repo, "tag", "OpenHarmony-7.0-Release")

            # C5: Upstream fix after release tag
            f2.write_text(
                f2.read_text(encoding="utf-8").replace(
                    "    char out[64];",
                    "    if (len > MAX_PACKET_LEN) { return -1; }\n    char out[64];",
                ),
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "C5: fix missing len check")

            engine = SemBisectEngine(repo)

            async def mock_eval(snapshot: str, _diff: str, _pred: str) -> tuple[bool, str]:
                has_flaw = ("memcpy(out, buf, len)" in snapshot) and ("MAX_PACKET_LEN" not in snapshot)
                return has_flaw, "checked MAX_PACKET_LEN guard presence"

            bisect_res = asyncio.run(
                engine.semantic_bisect(
                    ref="OpenHarmony-7.0-Release",
                    file_path="new_parser.cpp",
                    trigger_line=66,
                    predicate="memcpy without MAX_PACKET_LEN check",
                    evaluator=mock_eval,
                )
            )
            self.assertEqual(bisect_res.introducing_commit, c2_sha)
            self.assertLessEqual(bisect_res.steps_evaluated, 4)

            up_res = asyncio.run(
                engine.check_upstream_patched(
                    release_tag="OpenHarmony-7.0-Release",
                    upstream_ref="main",
                    file_path="new_parser.cpp",
                    trigger_line=66,
                    predicate="memcpy without MAX_PACKET_LEN check",
                    evaluator=mock_eval,
                )
            )
            self.assertEqual(up_res.status, "PATCHED_UPSTREAM")


class TestImpactGraphSanitizerPlatformAndEval(unittest.TestCase):
    def test_chains_portfolio_sanitizer_platform_and_dashboard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "security_access_token"
            repo_dir.mkdir(parents=True)
            src = repo_dir / "token_stub.cpp"
            src.write_text("int Foo() {\n    return Bar();\n}\nint Bar() { return 0; }\n", encoding="utf-8")

            # Tools path traversal & symbol search tests
            tools = RepoReadOnlyTools(repo_dir)
            self.assertIn("[ERROR]", tools.read_lines("../outside.txt", 1, 5))
            self.assertIn("token_stub.cpp:1", tools.find_definition("Foo"))
            self.assertIn("token_stub.cpp:2", tools.find_callers("Bar"))

            cfg = AppConfig(workspace_root=root / "ws", ohos_source_root=root)
            cfg.sanitizer.forbidden_terms = ["SecretTeamAlpha", "AliceZhang"]
            db = StateDB(cfg.db_path)
            try:
                obs = Observer(db, repo_dir)
                ok, line_txt = obs.verify_code_ref("token_stub.cpp", 2)
                self.assertTrue(ok)
                self.assertIn("Bar()", line_txt)

                # Seed confirmed findings for chain & Top-3 portfolio tests
                f1 = FindingRecord(
                    finding_id="FND-0001",
                    node_id="n1",
                    repo="security_access_token",
                    file_path="token_stub.cpp",
                    trigger_line=2,
                    title="Token bypass",
                    root_cause="Missing caller verification",
                    intro_commit="a" * 40,
                    cwe_id="CWE-862",
                    upstream_status="CLEAN_0DAY",
                    falsify_verdict="SURVIVED",
                    capability_edge={"requires": "normal_hap", "grants": "auth_bypass"},
                    severity_est="MEDIUM",
                    confidence=0.9,
                )
                f2 = FindingRecord(
                    finding_id="FND-0002",
                    node_id="n2",
                    repo="ability_ability_runtime",
                    file_path="ability_stub.cpp",
                    trigger_line=44,
                    title="Privileged ability start",
                    root_cause="Relies solely on bypassed token state",
                    intro_commit="b" * 40,
                    cwe_id="CWE-863",
                    upstream_status="CLEAN_0DAY",
                    falsify_verdict="SURVIVED",
                    capability_edge={"requires": "auth_bypass", "grants": "system_privilege"},
                    severity_est="HIGH",
                    confidence=0.85,
                )
                f_patched = FindingRecord(
                    finding_id="FND-0003",
                    node_id="n3",
                    repo="security_access_token",
                    file_path="token_stub.cpp",
                    trigger_line=1,
                    title="Already patched Nday",
                    root_cause="Fixed upstream",
                    upstream_status="PATCHED_UPSTREAM",
                    falsify_verdict="SURVIVED",
                    severity_est="CRITICAL",
                    confidence=0.99,
                )
                f_killed = FindingRecord(
                    finding_id="FND-0004",
                    node_id="n4",
                    repo="security_access_token",
                    file_path="token_stub.cpp",
                    trigger_line=3,
                    title="False positive",
                    root_cause="Guarded upstream",
                    falsify_verdict="KILLED_FP",
                    severity_est="HIGH",
                    confidence=0.2,
                )
                for f in (f1, f2, f_patched, f_killed):
                    db.upsert_finding(f)

                db.append_evidence(
                    EvidenceRecord(
                        node_id="n1",
                        worker_session="sess-1",
                        evidence_type="CODE_SLICE",
                        caller_context="normal_hap",
                        raw_ref="token_stub.cpp:2",
                        structured_fact={"note": "C:\\Users\\AliceZhang\\proj secret sk-1234567890abcdef12345"},
                    )
                )
                db.record_llm_call(
                    worker_session="sess-1",
                    pattern="triage",
                    repo="security_access_token",
                    model_tier=1,
                    model_name="deepseek-chat",
                    input_tokens=10000,
                    cached_tokens=7500,
                    output_tokens=400,
                    cost_usd=0.002,
                    latency_ms=800,
                )

                # TrustChainAnalyzer discovers cross-repo CRITICAL chain
                chains = TrustChainAnalyzer(db, target_repos={"security_access_token"}).find_chains()
                self.assertEqual(len(chains), 1)
                self.assertEqual(chains[0].combined_severity, "CRITICAL")
                self.assertEqual(chains[0].finding_ids, ["FND-0001", "FND-0002"])

                # PortfolioOptimizer excludes PATCHED_UPSTREAM
                ports = {p.repo: p for p in PortfolioOptimizer(db).build_portfolios(max_per_repo=3)}
                self.assertEqual([f["finding_id"] for f in ports["security_access_token"].selected_findings], ["FND-0001"])
                self.assertEqual(ports["security_access_token"].excluded_upstream_patched, ["FND-0003"])

                # PII Sanitizer & ReportPackager
                san = PIISanitizer(forbidden_terms=["SecretTeamAlpha"])
                cleaned = san.sanitize_text("Contact test@demo.edu 13812345678 from SecretTeamAlpha at /home/alice/x")
                self.assertNotIn("test@demo.edu", cleaned)
                self.assertNotIn("13812345678", cleaned)
                self.assertNotIn("SecretTeamAlpha", cleaned)
                self.assertNotIn("/home/alice", cleaned)
                with self.assertRaises(ComplianceViolationError):
                    san.assert_clean("leaked SecretTeamAlpha")

                bundle = ReportPackager(cfg, db).export_finding_bundle("FND-0001", root / "exports", index=1)
                self.assertTrue(bundle.is_file())
                with zipfile.ZipFile(bundle, "r") as zf:
                    names = set(zf.namelist())
                    self.assertEqual(names, {"report.md", "ai_audit.log"})
                    log_text = zf.read("ai_audit.log").decode("utf-8")
                    self.assertNotIn("AliceZhang", log_text)
                    self.assertNotIn("sk-1234567890abcdef12345", log_text)

                # Platform Client guards (aligned with official OpenHarmony CTF API)
                client = CompetitionPlatformClient(cfg, db)
                dry_res = asyncio.run(
                    client.submit_level(
                        game_id=1,
                        challenge_id=133,
                        finding_id="FND-0001",
                        level=1,
                        answer="token_stub.cpp:2",
                        dry_run=True,
                    )
                )
                self.assertTrue(dry_res["dry_run"])
                self.assertEqual(dry_res["endpoint"], "/api/game/1/challenges/133")
                with self.assertRaises(SubmissionGuardError):
                    asyncio.run(
                        client.submit_level(
                            game_id=1,
                            challenge_id=133,
                            finding_id="FND-0004",  # KILLED_FP must be blocked
                            level=1,
                            answer="token_stub.cpp:3",
                            dry_run=True,
                        )
                    )
                # Cooldown, lock, ban, already-solved, line-range, encryption, and captcha guards
                ok_cd, _ = client.check_challenge_state_guards(
                    {"cooldown": {"cooldownUntil": "2099-01-01T00:00:00Z"}}, level=1
                )
                self.assertFalse(ok_cd)
                ok_lk, _ = client.check_challenge_state_guards({"challengeLocked": True}, level=1)
                self.assertFalse(ok_lk)
                ok_ban, _ = client.check_challenge_state_guards(
                    {"challengeLock": {"isLocked": False, "bannedTrackId": "t-1", "bannedLevel": 2}},
                    level=2,
                    track_id="t-1",
                )
                self.assertFalse(ok_ban)
                ok_solved, _ = client.check_challenge_state_guards(
                    {"tracks": [{"trackId": "t-1", "levels": [{"level": 1, "status": "Solved"}]}]},
                    level=1,
                    track_id="t-1",
                )
                self.assertFalse(ok_solved)
                rel_p, line_spec = client.validate_level1("token_stub.cpp:1-3", repo_dir)
                self.assertEqual((rel_p, line_spec), ("token_stub.cpp", "1-3"))

                # Verify X25519 + SHA-256 + AES-GCM encryption matches official GZCTF wire format
                import base64
                from cryptography.hazmat.primitives import hashes, serialization
                from cryptography.hazmat.primitives.asymmetric import x25519
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM

                srv_priv = x25519.X25519PrivateKey.generate()
                srv_pub_b64 = base64.b64encode(
                    srv_priv.public_key().public_bytes(
                        encoding=serialization.Encoding.Raw,
                        format=serialization.PublicFormat.Raw,
                    )
                ).decode("ascii")
                enc_b64 = encrypt_api_data("token_stub.cpp:2", srv_pub_b64)
                raw_blob = base64.b64decode(enc_b64)
                eph_pub = x25519.X25519PublicKey.from_public_bytes(raw_blob[:32])
                nonce, ct = raw_blob[32:44], raw_blob[44:]
                digest = hashes.Hash(hashes.SHA256())
                digest.update(srv_priv.exchange(eph_pub))
                plain = AESGCM(digest.finalize()).decrypt(nonce, ct, None).decode("utf-8")
                self.assertEqual(plain, "token_stub.cpp:2")

                # Verify login refuses to auto-solve CAPTCHA/PoW challenges
                client._captcha_cache = {"type": "HashPow"}
                with self.assertRaises(CaptchaRequiredError):
                    asyncio.run(client.login("demo_user", "demo_pass"))

                red = redact_sensitive({"flag": "secret", "banOnAnswers": ["x"], "id": 7})
                self.assertEqual(red["flag"], "<redacted>")
                self.assertEqual(red["banOnAnswers"], "<redacted>")
                self.assertEqual(red["id"], 7)
                asyncio.run(client.aclose())

                # Nday benchmark & HTML / Markdown stats exporters
                gt_file = root / "gt.json"
                gt_file.write_text(
                    json.dumps(
                        [
                            {
                                "repo": "security_access_token",
                                "file_path": "token_stub.cpp",
                                "line_start": 1,
                                "line_end": 3,
                                "intro_commit": "a" * 40,
                                "cwe_id": "CWE-862",
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
                bench = evaluate_nday_benchmark(db, gt_file)
                self.assertEqual(bench["total_score"], 10)
                self.assertEqual(bench["l1_hits"], 1)
                self.assertEqual(bench["l2_hits"], 1)
                self.assertEqual(bench["l3_hits"], 1)

                md = render_stats_markdown(db, bench)
                self.assertIn("75.0%", md)
                html_doc = render_stats_html(db, benchmark_result=bench, target_repos={"security_access_token"})
                self.assertIn("ArkHound", html_doc)
                self.assertIn("CHAIN-", html_doc)
            finally:
                db.close()


class TestWorkerRunnerAndWatchdog(unittest.TestCase):
    def test_runner_tool_call_json_repair_and_watchdog_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "demo_repo"
            repo_dir.mkdir()
            (repo_dir / "sample.cpp").write_text("int Demo() {\n    return 42;\n}\n", encoding="utf-8")

            cfg = AppConfig(workspace_root=root / "ws", ohos_source_root=root)
            db = StateDB(cfg.db_path)
            try:
                # Scripted fake router: turn 1 calls read_lines, turn 2 returns plain text (triggers JSON repair),
                # turn 3 returns valid JSON block.
                replies = iter(
                    [
                        '<tool_call>{"name": "read_lines", "args": {"file_path": "sample.cpp", "start_line": 1, "end_line": 3}}</tool_call>',
                        "I checked sample.cpp and found it clean without JSON formatting.",
                        '```json\n{"verdict": "CLEAN", "confidence": 0.95, "findings": []}\n```',
                    ]
                )

                class _FakeRouter:
                    async def complete(self, **kwargs):  # type: ignore[no-untyped-def]
                        text = next(replies)
                        return LLMResponse(
                            text=text,
                            model_tier=kwargs["tier"],
                            model_name="mock-model",
                            input_tokens=200,
                            cached_tokens=100,
                            output_tokens=50,
                            cost_usd=0.0005,
                            latency_ms=10,
                        )

                runner = WorkerRunner(cfg, db, _FakeRouter())  # type: ignore[arg-type]
                res = asyncio.run(
                    runner.run(
                        repo="demo_repo",
                        repo_root=repo_dir,
                        pattern="triage",
                        tier=1,
                        task_prompt="Audit Demo()",
                        max_turns=5,
                    )
                )
                self.assertEqual(res.turns_used, 3)
                self.assertEqual(res.tool_calls_count, 1)
                self.assertIn('"verdict": "CLEAN"', res.final_text)
                self.assertTrue(res.jsonl_log_path.is_file())

                # Verify DeepSeek DSML XML invoke and DSML-terminated <tool_call> parsing
                dsml_xml = (
                    '<｜｜DSML｜｜ invoke name="read_lines">'
                    '<｜｜DSML｜｜ parameter name="file_path" string="true">sample.cpp</｜｜DSML｜｜ parameter>'
                    '<｜｜DSML｜｜ parameter name="start_line" string="false">1</｜｜DSML｜｜ parameter>'
                    '</｜｜DSML｜｜ invoke>'
                )
                self.assertEqual(
                    extract_tool_calls(dsml_xml),
                    [("read_lines", {"file_path": "sample.cpp", "start_line": 1})],
                )
                dsml_broken = '<tool_call>{"name": "find_callers", "args": {"symbol": "Foo"}}</｜｜DSML｜｜ invoke>'
                self.assertEqual(
                    extract_tool_calls(dsml_broken),
                    [("find_callers", {"symbol": "Foo"})],
                )
                dsml_mangled = (
                    '<｜｜DSML｜｜ invoke name="read_lines">'
                    '<｜｜DSML｜｜ parameter name="file_path" string="true">sample.cpp｜｜DSML｜｜ parameter>'
                    '<｜｜DSML｜｜ parameter name="start_line" string="false">1</｜｜DSML｜｜>'
                    '<｜｜DSML｜｜ parameter name="end_line" string="false">100</｜｜DSML｜｜>'
                )
                self.assertEqual(
                    extract_tool_calls(dsml_mangled),
                    [("read_lines", {"file_path": "sample.cpp", "start_line": 1, "end_line": 100})],
                )

                # Verify native OpenAI parallel tool_calls path executes multiple tools in 1 turn
                native_replies = iter(
                    [
                        LLMResponse(
                            text="",
                            model_tier=1,
                            model_name="mock-native",
                            input_tokens=150,
                            cached_tokens=50,
                            output_tokens=40,
                            cost_usd=0.0002,
                            latency_ms=10,
                            tool_calls=[
                                {
                                    "id": "call_1",
                                    "name": "read_lines",
                                    "args": {"file_path": "sample.cpp", "start_line": 1, "end_line": 3},
                                    "raw": {"id": "call_1", "type": "function", "function": {"name": "read_lines", "arguments": '{"file_path":"sample.cpp","start_line":1,"end_line":3}'}},
                                },
                                {
                                    "id": "call_2",
                                    "name": "find_definition",
                                    "args": {"symbol": "Demo"},
                                    "raw": {"id": "call_2", "type": "function", "function": {"name": "find_definition", "arguments": '{"symbol":"Demo"}'}},
                                },
                            ],
                        ),
                        LLMResponse(
                            text='```json\n{"verdict": "CLEAN", "confidence": 0.99, "findings": []}\n```',
                            model_tier=1,
                            model_name="mock-native",
                            input_tokens=200,
                            cached_tokens=100,
                            output_tokens=30,
                            cost_usd=0.0002,
                            latency_ms=10,
                        ),
                    ]
                )

                class _NativeRouter:
                    async def complete(self, **kwargs):  # type: ignore[no-untyped-def]
                        return next(native_replies)

                native_runner = WorkerRunner(cfg, db, _NativeRouter())  # type: ignore[arg-type]
                nres = asyncio.run(
                    native_runner.run(
                        repo="demo_repo",
                        repo_root=repo_dir,
                        pattern="triage",
                        tier=1,
                        task_prompt="Audit Demo() with native parallel tools",
                        max_turns=4,
                    )
                )
                self.assertEqual(nres.turns_used, 2)
                self.assertEqual(nres.tool_calls_count, 2)
                self.assertIn('"verdict": "CLEAN"', nres.final_text)

                # Watchdog recovers from a transient crash on attempt 1 and completes on attempt 2
                attempts = {"n": 0}

                async def _flaky_task() -> None:
                    attempts["n"] += 1
                    if attempts["n"] == 1:
                        raise ConnectionError("transient network drop")

                wd = ZeroStrategyWatchdog(db, max_restarts=3, base_backoff_s=0.01, max_backoff_s=0.05)
                asyncio.run(wd.supervise("flaky_demo", _flaky_task))
                self.assertEqual(attempts["n"], 2)
                cp = db.load_checkpoint("watchdog:flaky_demo")
                self.assertIsNotNone(cp)
                self.assertEqual(cp["state"], "COMPLETED")
                self.assertEqual(cp["restarts"], 1)

                # Verify Anthropic native tool schema + alternating message translation + HTTP 402 fail-fast
                from arkhound.harness.model_router import BudgetExceededError, VOIModelRouter
                from arkhound.harness.tools import OPENAI_TOOL_SCHEMAS

                ant_tools = VOIModelRouter._to_anthropic_tools(OPENAI_TOOL_SCHEMAS)
                self.assertEqual(len(ant_tools), len(OPENAI_TOOL_SCHEMAS))
                self.assertEqual(ant_tools[0]["name"], "read_lines")
                self.assertIn("input_schema", ant_tools[0])

                oai_msgs = [
                    {"role": "user", "content": "Audit sample.cpp"},
                    {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "call_a",
                                "type": "function",
                                "function": {"name": "read_lines", "arguments": '{"file_path":"sample.cpp","start_line":1,"end_line":3}'},
                            },
                            {
                                "id": "call_b",
                                "type": "function",
                                "function": {"name": "find_callers", "arguments": '{"symbol":"Demo"}'},
                            },
                        ],
                    },
                    {"role": "tool", "tool_call_id": "call_a", "content": "1: int Demo() {}"},
                    {"role": "tool", "tool_call_id": "call_b", "content": "[NO CALLERS]"},
                    {"role": "user", "content": "[FINAL TURN] Output JSON."},
                ]
                ant_msgs = VOIModelRouter._to_anthropic_messages(oai_msgs)
                self.assertEqual([m["role"] for m in ant_msgs], ["user", "assistant", "user"])
                self.assertEqual([b["type"] for b in ant_msgs[1]["content"]], ["tool_use", "tool_use"])
                self.assertEqual([b["type"] for b in ant_msgs[2]["content"]], ["tool_result", "tool_result", "text"])

                # Verify WorkerRunner uses native tools + tool_choice="none" on final turn for provider="anthropic"
                cfg.tier1.provider = "anthropic"
                seen_calls: list[dict] = []
                ant_replies = iter(
                    [
                        LLMResponse(
                            text="",
                            model_tier=1,
                            model_name="mock-ant",
                            input_tokens=100,
                            cached_tokens=0,
                            output_tokens=20,
                            cost_usd=0.0001,
                            latency_ms=5,
                            tool_calls=[
                                {
                                    "id": "call_ant_1",
                                    "name": "read_lines",
                                    "args": {"file_path": "sample.cpp", "start_line": 1, "end_line": 3},
                                    "raw": {"id": "call_ant_1", "type": "function", "function": {"name": "read_lines", "arguments": '{"file_path":"sample.cpp","start_line":1,"end_line":3}'}},
                                }
                            ],
                        ),
                        LLMResponse(
                            text='```json\n{"verdict": "CLEAN", "confidence": 0.99, "findings": []}\n```',
                            model_tier=1,
                            model_name="mock-ant",
                            input_tokens=150,
                            cached_tokens=0,
                            output_tokens=20,
                            cost_usd=0.0001,
                            latency_ms=5,
                        ),
                    ]
                )

                class _AntCaptureRouter:
                    async def complete(self, **kwargs):  # type: ignore[no-untyped-def]
                        seen_calls.append(kwargs)
                        return next(ant_replies)

                ant_runner = WorkerRunner(cfg, db, _AntCaptureRouter())  # type: ignore[arg-type]
                ares = asyncio.run(
                    ant_runner.run(
                        repo="demo_repo",
                        repo_root=repo_dir,
                        pattern="triage",
                        tier=1,
                        task_prompt="Audit Demo() via Anthropic native tools",
                        max_turns=2,
                    )
                )
                self.assertEqual(ares.tool_calls_count, 1)
                self.assertIsNotNone(seen_calls[0]["tools"])
                self.assertEqual(seen_calls[1].get("tool_choice"), "none")

                # Verify HTTP 402 fails fast as BudgetExceededError without retrying
                router = VOIModelRouter(cfg, db)
                router._next_api_key = lambda tier, tier_cfg: "dummy-key"  # type: ignore[method-assign]
                call_count = {"n": 0}

                class _Fake402Error(Exception):
                    class _Resp:
                        status_code = 402

                    response = _Resp()

                async def _fail_402(*args, **kwargs):  # type: ignore[no-untyped-def]
                    call_count["n"] += 1
                    raise _Fake402Error("Payment Required")

                router._call_anthropic = _fail_402  # type: ignore[method-assign]
                with self.assertRaises(BudgetExceededError):
                    asyncio.run(
                        router.complete(
                            tier=1,
                            system_prompt="sys",
                            cached_prefix="",
                            messages=[{"role": "user", "content": "hi"}],
                            worker_session="s",
                            pattern="triage",
                            repo="demo_repo",
                        )
                    )
                self.assertEqual(call_count["n"], 1)
            finally:
                db.close()


class TestAdvisoryMirrorL1CalibrationAndVariantHunt(unittest.TestCase):
    def test_advisory_mirror_merge_base_l1_calibration_and_variant_hunt(self) -> None:
        from arkhound.controller.observer import Observer
        from arkhound.controller.variant_hunter import find_variant_nodes
        from arkhound.infra.git_archaeology import AdvisoryMirror

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Advisory mirror parsing (Markdown table + heading sections) & 0day dedup gate
            adv_dir = root / "security_advisories" / "zh" / "security-bulletins"
            adv_dir.mkdir(parents=True)
            (adv_dir / "2026-08.md").write_text(
                "\n".join(
                    [
                        "# OpenHarmony 安全公告 2026-08",
                        "| CVE 编号 | 影响模块 | 漏洞描述 | 修复 PR |",
                        "| --- | --- | --- | --- |",
                        "| CVE-2026-27766 | multimedia_audio_framework | audio_service 存在条件竞争漏洞 | https://gitcode.com/openharmony/multimedia_audio_framework/pulls/412 |",
                        "",
                        "### CVE-2026-50049 越界写漏洞",
                        "受影响仓库：arkcompiler_ets_runtime，文件 regexp_executor.cpp 存在缓冲区越界写（CWE-787）。",
                    ]
                ),
                encoding="utf-8",
            )
            mirror = AdvisoryMirror(root / "security_advisories")
            self.assertEqual(mirror.load(), 2)
            hits = mirror.search(
                repo="multimedia_audio_framework",
                file_path="services/audio_service/server/src/audio_service.cpp",
                cwe_id="CWE-362",
                title="Data race in SetIncMaxLoopbackStreamCnt",
            )
            self.assertTrue(hits)
            self.assertEqual(hits[0].record.cve_id, "CVE-2026-27766")
            self.assertGreaterEqual(hits[0].score, 0.70)

            # Test check_upstream_patched returns KNOWN_ADVISORY without needing git refs
            dummy_git = root / "audio_repo"
            dummy_git.mkdir()
            engine = SemBisectEngine(dummy_git)
            up_res = asyncio.run(
                engine.check_upstream_patched(
                    release_tag="OpenHarmony-7.0-Release",
                    upstream_ref="origin/master",
                    file_path="services/audio_service/server/src/audio_service.cpp",
                    trigger_line=1420,
                    predicate="missing lock",
                    advisory_mirror=mirror,
                    repo_name="multimedia_audio_framework",
                    cwe_id="CWE-362",
                )
            )
            self.assertEqual(up_res.status, "KNOWN_ADVISORY")
            self.assertEqual(up_res.matched_advisories[0]["cve_id"], "CVE-2026-27766")

            # Verify PortfolioOptimizer excludes KNOWN_ADVISORY just like PATCHED_UPSTREAM
            db = StateDB(root / "state.db")
            try:
                db.upsert_finding(
                    FindingRecord(
                        finding_id="FND-KNOWN",
                        node_id="n1",
                        repo="multimedia_audio_framework",
                        file_path="services/audio_service/server/src/audio_service.cpp",
                        trigger_line=1420,
                        title="Known advisory race",
                        root_cause="race",
                        root_predicate="race",
                        cwe_id="CWE-362",
                        upstream_status="KNOWN_ADVISORY",
                        falsify_verdict="SURVIVED",
                        severity_est="HIGH",
                        confidence=0.95,
                    )
                )
                ports = PortfolioOptimizer(db).build_portfolios(max_per_repo=3)
                self.assertEqual(len(ports[0].selected_findings), 0)
                self.assertIn("FND-KNOWN", ports[0].excluded_upstream_patched)

                # 2. Observer deterministic L1 validation: reject out-of-subdir + snap comment line to executable line
                repo_root = root / "ets_repo"
                (repo_root / "ecmascript" / "base").mkdir(parents=True)
                (repo_root / "ecmascript" / "other.cpp").write_text("int x = 1;\n", encoding="utf-8")
                (repo_root / "ecmascript" / "base" / "json_stringifier_optimized.cpp").write_text(
                    "\n".join(
                        [
                            "namespace panda::ecmascript::base {",
                            "bool JsonStringifier::SerializeElements(JSHandle<JSObject> obj)",
                            "{",
                            "    uint32_t elementsLen = ElementAccessor::GetElementsLength(thread_, obj);",
                            "    for (uint32_t i = 0; i < elementsLen; ++i) {",
                            "        // OOB element read after re-entrancy",
                            "        JSTaggedValue val = ElementAccessor::Get(thread_, obj, i);",
                            "        AppendJsonString(val);",
                            "    }",
                            "    return true;",
                            "}",
                            "}",
                        ]
                    ),
                    encoding="utf-8",
                )
                # Twin file `json_stringifier.cpp` sharing the same primitive
                (repo_root / "ecmascript" / "base" / "json_stringifier.cpp").write_text(
                    "\n".join(
                        [
                            "namespace panda::ecmascript::base {",
                            "bool JsonStringifier::SerializeElements(JSHandle<JSObject> obj)",
                            "{",
                            "    uint32_t len = ElementAccessor::GetElementsLength(thread_, obj);",
                            "    for (uint32_t i = 0; i < len; ++i) {",
                            "        JSTaggedValue val = ElementAccessor::Get(thread_, obj, i);",
                            "        SerializeJSONProperty(val);",
                            "    }",
                            "    return true;",
                            "}",
                            "}",
                        ]
                    ),
                    encoding="utf-8",
                )

                obs = Observer(db, repo_root, required_subdir="ecmascript/base")
                ok_out, _, msg_out = obs.verify_trigger_line("ecmascript/other.cpp", 1)
                self.assertFalse(ok_out)
                self.assertIn("Out-of-scope", msg_out)

                # Line 6 is a pure comment -> should deterministically snap to line 7 (`ElementAccessor::Get`)
                ok_snap, snapped_ln, snapped_txt = obs.verify_trigger_line(
                    "ecmascript/base/json_stringifier_optimized.cpp", 6
                )
                self.assertTrue(ok_snap)
                self.assertEqual(snapped_ln, 7)
                self.assertIn("ElementAccessor::Get", snapped_txt)

                # 3. Variant-Hunt discovers twin file `json_stringifier.cpp` deterministically & boundedly
                seed = FindingRecord(
                    finding_id="FND-SEED",
                    node_id="seed-node",
                    repo="arkcompiler_ets_runtime",
                    file_path="ecmascript/base/json_stringifier_optimized.cpp",
                    trigger_line=7,
                    title="Stale elementsLen OOB read across re-entrancy",
                    root_cause="Caches ElementAccessor::GetElementsLength then calls ElementAccessor::Get after AppendJsonString",
                    root_predicate="ElementAccessor::Get uses stale elementsLen",
                    cwe_id="CWE-125",
                    falsify_verdict="SURVIVED",
                    severity_est="HIGH",
                    confidence=0.80,
                )
                vnodes = find_variant_nodes(
                    repo_root=repo_root,
                    seeds=[seed],
                    archetype="ENGINE_SUBDIR",
                    required_subdir="ecmascript/base",
                    max_per_seed=3,
                    max_total=12,
                )
                self.assertEqual(len(vnodes), 1)
                self.assertEqual(vnodes[0].file_path, "ecmascript/base/json_stringifier.cpp")
                self.assertTrue(vnodes[0].auth_summary["variant_seed"]["twin_file"])

                # 4. Truncated JSON salvage recovers complete findings[] even if trailing finding is cut at max_tokens
                from arkhound.controller.observer import extract_json_payload, extract_strict_json_payload
                from arkhound.harness.tools import RepoReadOnlyTools

                trunc_json = (
                    '```json\n{\n  "entry_ref": "ecmascript/base/json_parser.cpp:922",\n'
                    '  "verdict": "CANDIDATE",\n  "confidence": 0.78,\n  "findings": [\n'
                    '    {"file_path": "ecmascript/base/json_parser.cpp", "trigger_line": 940, '
                    '"title": "OOB read", "root_cause": "cursor past range_", "cwe_id": "CWE-125", "confidence": 0.78},\n'
                    '    {"file_path": "ecmascript/base/json_parser.cpp", "trigger_line": 980, "title": "truncated mid-str'
                )
                self.assertIsNone(extract_strict_json_payload(trunc_json))
                salvaged = extract_json_payload(trunc_json)
                self.assertIsNotNone(salvaged)
                self.assertEqual(salvaged["verdict"], "CANDIDATE")
                self.assertEqual(len(salvaged["findings"]), 1)
                self.assertEqual(salvaged["findings"][0]["trigger_line"], 940)

                # 5. find_definition matches C++ template qualifiers AND inline header class methods with peek body
                (repo_root / "ecmascript" / "base" / "json_parser.cpp").write_text(
                    "template<typename T>\nJSTaggedValue JsonParser<T>::ParseNumber(bool inObj)\n{\n    return {};\n}\n",
                    encoding="utf-8",
                )
                (repo_root / "ecmascript" / "base" / "json_parser.h").write_text(
                    "class JsonParser {\npublic:\n    inline void Advance() {\n        ++pc_;\n    }\n};\n",
                    encoding="utf-8",
                )
                rtools = RepoReadOnlyTools(repo_root)
                def_out = rtools.find_definition("JsonParser::ParseNumber")
                self.assertIn("json_parser.cpp:2", def_out)
                self.assertIn("return {};", def_out)
                inline_out = rtools.find_definition("JsonParser::Advance")
                self.assertIn("json_parser.h:3", inline_out)
                self.assertIn("++pc_;", inline_out)

                # 6. Onsite Nday Precision Re-Ranker demotes low-yield smells & daemon-auth noise and caps clusters
                from arkhound.controller.competition_mode import rank_onsite_candidates

                ranked = rank_onsite_candidates(
                    [
                        {"finding_id": "smell", "file_path": "a.cpp", "trigger_line": 10, "cwe_id": "CWE-457", "severity_est": "MEDIUM", "confidence": 0.90},
                        {"finding_id": "daemon_auth1", "file_path": "storage_daemon_provider.cpp", "trigger_line": 20, "cwe_id": "CWE-862", "severity_est": "HIGH", "confidence": 0.85},
                        {"finding_id": "daemon_auth2", "file_path": "storage_daemon_provider.cpp", "trigger_line": 30, "cwe_id": "CWE-862", "severity_est": "HIGH", "confidence": 0.84},
                        {"finding_id": "daemon_auth3", "file_path": "storage_daemon_provider.cpp", "trigger_line": 40, "cwe_id": "CWE-862", "severity_est": "HIGH", "confidence": 0.83},
                        {"finding_id": "real_oob", "file_path": "regexp_executor.cpp", "trigger_line": 120, "cwe_id": "CWE-787", "severity_est": "HIGH", "confidence": 0.80},
                        {"finding_id": "real_null", "file_path": "medical_native_impl.cpp", "trigger_line": 73, "cwe_id": "CWE-476", "severity_est": "MEDIUM", "confidence": 0.80},
                    ],
                    max_per_cluster=2,
                )
                self.assertEqual(ranked[0]["finding_id"], "real_oob")
                self.assertEqual(ranked[1]["finding_id"], "real_null")
                # 3rd duplicate in same (file, cwe) cluster must be capped out
                self.assertNotIn("daemon_auth3", [r["finding_id"] for r in ranked])

                # Soft file-repeat decay must keep a strong 2nd finding in same file ahead of a weak sibling file
                ranked_sd = rank_onsite_candidates(
                    [
                        {"finding_id": "strong_f1", "file_path": "containers_vector.cpp", "trigger_line": 117, "cwe_id": "CWE-190", "severity_est": "HIGH", "confidence": 0.90},
                        {"finding_id": "strong_f2", "file_path": "containers_vector.cpp", "trigger_line": 673, "cwe_id": "CWE-787", "severity_est": "HIGH", "confidence": 0.82},
                        {"finding_id": "weak_other", "file_path": "containers_list.cpp", "trigger_line": 71, "cwe_id": "CWE-755", "severity_est": "MEDIUM", "confidence": 0.62},
                    ]
                )
                self.assertEqual([r["finding_id"] for r in ranked_sd], ["strong_f1", "strong_f2", "weak_other"])

                # 7. Deterministic `if (...) {` -> inner memory-sink +1 snap (prevents 1-line L1 misses like regexp:954->955)
                (repo_root / "ecmascript" / "base" / "snap_test.cpp").write_text(
                    "void f(char *q, char c) {\n    if (q != nullptr) {\n        *q++ = c;\n    }\n}\n",
                    encoding="utf-8",
                )
                ok_ms, ln_ms, txt_ms = obs.verify_trigger_line(
                    "ecmascript/base/snap_test.cpp", 2, cwe_id="CWE-121"
                )
                self.assertTrue(ok_ms)
                self.assertEqual(ln_ms, 3)
                self.assertIn("*q++ = c;", txt_ms)

                # 8. Truncated JSON without "verdict" key still salvages complete findings[] losslessly
                vless_trunc = (
                    '```json\n{"findings": [\n'
                    '  {"file_path": "ecmascript/base/json_stringifier_optimized.cpp", "trigger_line": 7, '
                    '"title": "OOB read", "root_cause": "stale len", "cwe_id": "CWE-125", "confidence": 0.85},\n'
                    '  {"file_path": "ecmascript/base/json_stringifier.cpp", "trigger_line": 7, "title": "cut...'
                )
                v_salv = extract_json_payload(vless_trunc)
                self.assertIsNotNone(v_salv)
                self.assertEqual(v_salv["verdict"], "CANDIDATE")
                self.assertEqual(len(v_salv["findings"]), 1)

                # 9. Active SLAM per-file frontier decay prevents one boilerplate stub file from starving sibling files
                from arkhound.controller.scheduler import diversify_frontier
                from arkhound.controller.state_db import SurfaceNode

                stub_nodes = [
                    SurfaceNode(
                        node_id=f"stub-{i}",
                        repo="demo",
                        module_group="ipc",
                        archetype="SA_IPC",
                        file_path="ipc_stub.c",
                        start_line=i * 10,
                        end_line=i * 10 + 9,
                        symbol=f"Handle{i}",
                        priority_score=100.0,
                    )
                    for i in range(10)
                ]
                core_node = SurfaceNode(
                    node_id="core-1",
                    repo="demo",
                    module_group="core",
                    archetype="NATIVE_SINK",
                    file_path="x509_parser.c",
                    start_line=10,
                    end_line=90,
                    symbol="ParseCert",
                    priority_score=75.0,
                )
                picked = diversify_frontier([*stub_nodes, core_node], max_nodes=6, per_file_decay=6.0)
                self.assertIn("core-1", [n.node_id for n in picked])
                self.assertEqual(picked[0].node_id, "stub-0")

                # 10. Engine parser must not treat a function's own header as recursion (requires >= 2 occurrences)
                from arkhound.infra.trust_slam.engine_parser import _score_code_block

                non_rec_score, non_rec_sigs = _score_code_block(
                    "static Span<int> GetTable() {\n    static const int T[] = {1, 2};\n    return Span<int>(T);\n}\n",
                    ["GetTable"],
                )
                self.assertNotIn("vm_parser_buffer_or_recursion_ops", non_rec_sigs)
                rec_score, rec_sigs = _score_code_block(
                    "void ParseArray(const char *p) {\n    if (*p == '[') ParseArray(p + 1);\n}\n",
                    ["ParseArray"],
                )
                self.assertIn("vm_parser_buffer_or_recursion_ops", rec_sigs)
                self.assertGreater(rec_score, non_rec_score)

                # 11. Cross-wave submission dedup skips new finding_ids landing on an already-submitted file:line
                from arkhound.controller.competition_mode import filter_unsubmitted_locations

                wave_findings = [
                    {"finding_id": "old_1", "file_path": "a.cpp", "trigger_line": 100, "submit_attempts": 1},
                    {"finding_id": "dup_new", "file_path": "a.cpp", "trigger_line": 102, "submit_attempts": 0},
                    {"finding_id": "fresh_1", "file_path": "a.cpp", "trigger_line": 140, "submit_attempts": 0},
                    {"finding_id": "fresh_2", "file_path": "b.cpp", "trigger_line": 100, "submit_attempts": 0},
                ]
                filtered = filter_unsubmitted_locations(wave_findings, line_tolerance=3)
                self.assertEqual([f["finding_id"] for f in filtered], ["fresh_1", "fresh_2"])

                # 12. Primary SA_IPC/NATIVE_SINK findings outrank tied HOT_SVC fallback findings, and server outranks /client/
                ranked_fb = rank_onsite_candidates(
                    [
                        {"finding_id": "fb", "node_id": "repo::HOT_SVC::services/a.cpp::f:1", "file_path": "services/a.cpp", "trigger_line": 10, "cwe_id": "CWE-476", "severity_est": "HIGH", "confidence": 0.90},
                        {"finding_id": "cli", "node_id": "repo::NATIVE_SINK::services/x/client/c.cpp::h:1", "file_path": "services/x/client/c.cpp", "trigger_line": 15, "cwe_id": "CWE-476", "severity_est": "HIGH", "confidence": 0.90},
                        {"finding_id": "srv", "node_id": "repo::NATIVE_SINK::services/x/server/s.cpp::g:1", "file_path": "services/x/server/s.cpp", "trigger_line": 20, "cwe_id": "CWE-476", "severity_est": "HIGH", "confidence": 0.90},
                    ]
                )
                self.assertEqual([r["finding_id"] for r in ranked_fb], ["srv", "cli", "fb"])
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
