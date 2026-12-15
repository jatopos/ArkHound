"""Unit tests for the ArkHound Cybernetic Observatory FastAPI backend."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from arkhound.controller.state_db import EvidenceRecord, FindingRecord, StateDB, SurfaceNode
from arkhound.web import create_app


class TestObservatoryWebAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.runs_dir = Path(self.tmp.name) / "runs"
        ws_a = self.runs_dir / "run_a"
        ws_b = self.runs_dir / "run_b"
        (ws_a / "logs").mkdir(parents=True, exist_ok=True)
        (ws_b / "logs").mkdir(parents=True, exist_ok=True)

        # Populate Workspace A
        db_a = StateDB(ws_a / "arkhound.db")
        db_a.upsert_surface_nodes(
            [
                SurfaceNode(
                    node_id="repo_x::services/svc.cpp::HandleReq",
                    repo="repo_x",
                    module_group="services",
                    archetype="SA_IPC",
                    file_path="services/svc.cpp",
                    start_line=10,
                    end_line=60,
                    symbol="HandleReq",
                    pre_auth_reads=2,
                    privilege_delta=True,
                    priority_score=88.5,
                    status="CONFIRMED",
                ),
                SurfaceNode(
                    node_id="repo_x::client/cli.cpp::SendReq",
                    repo="repo_x",
                    module_group="client",
                    archetype="SA_IPC",
                    file_path="client/cli.cpp",
                    start_line=1,
                    end_line=40,
                    symbol="SendReq",
                    priority_score=42.0,
                    status="UNVISITED",
                ),
            ]
        )
        db_a.append_evidence(
            EvidenceRecord(
                node_id="repo_x::services/svc.cpp::HandleReq",
                worker_session="deep_audit-repo_x-001",
                evidence_type="OBSERVATION",
                caller_context="normal_hap",
                raw_ref="services/svc.cpp:32",
                structured_fact={"note": "unlocked write"},
            )
        )
        db_a.upsert_finding(
            FindingRecord(
                finding_id="FND-TEST01",
                node_id="repo_x::services/svc.cpp::HandleReq",
                repo="repo_x",
                file_path="services/svc.cpp",
                trigger_line=32,
                title="Unlocked stream counter mutation",
                root_cause="Missing mutex guard around shared counter.",
                root_predicate="Shared counter incremented without mutex.",
                intro_commit="abcdef1234567890abcdef1234567890abcdef12",
                cwe_id="CWE-362",
                falsify_verdict="SURVIVED",
                falsify_reason="Verified across all callers.",
                severity_est="HIGH",
                confidence=0.92,
            )
        )
        db_a.record_llm_call(
            worker_session="deep_audit-repo_x-001",
            pattern="deep_audit",
            repo="repo_x",
            model_tier=2,
            model_name="GLM-5.3-Flash",
            input_tokens=4000,
            cached_tokens=2000,
            output_tokens=400,
            cost_usd=0.0042,
            latency_ms=6500,
        )
        db_a.close()

        # Sample JSONL trace in ws_a
        trace_events = [
            {"ts": 100.0, "event": "session_start", "session_id": "deep_audit-repo_x-001", "repo": "repo_x", "pattern": "deep_audit", "tier": 2, "native_tools": True},
            {"ts": 104.0, "event": "assistant_turn", "turn": 1, "model": "GLM-5.3-Flash", "input_tokens": 4000, "cached_tokens": 2000, "output_tokens": 400, "cost_usd": 0.0042, "native_tool_calls": 1},
            {"ts": 104.2, "event": "tool_result", "turn": 1, "tool": "find_definition", "args": {"symbol": "HandleReq"}, "result_preview": "int HandleReq() {}"},
            {"ts": 106.0, "event": "session_end", "turns_used": 1, "tool_calls_count": 1, "total_cost_usd": 0.0042},
        ]
        (ws_a / "logs" / "deep_audit-repo_x-001.jsonl").write_text(
            "\n".join(json.dumps(e) for e in trace_events), encoding="utf-8"
        )

        # Populate Workspace B (improved cost & latency for A/B compare)
        db_b = StateDB(ws_b / "arkhound.db")
        db_b.upsert_surface_nodes(
            [
                SurfaceNode(
                    node_id="repo_x::services/svc.cpp::HandleReq",
                    repo="repo_x",
                    module_group="services",
                    archetype="SA_IPC",
                    file_path="services/svc.cpp",
                    start_line=10,
                    end_line=60,
                    symbol="HandleReq",
                    priority_score=88.5,
                    status="CONFIRMED",
                )
            ]
        )
        db_b.record_llm_call(
            worker_session="deep_audit-repo_x-002",
            pattern="deep_audit",
            repo="repo_x",
            model_tier=2,
            model_name="GLM-5.3-Flash",
            input_tokens=2000,
            cached_tokens=1500,
            output_tokens=200,
            cost_usd=0.0021,
            latency_ms=3200,
        )
        db_b.close()

        self.app = create_app(runs_dir=self.runs_dir)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        if hasattr(self.app.state, "ops_store"):
            self.app.state.ops_store.close()
        self.tmp.cleanup()

    def test_observatory_endpoints_and_security_guards(self) -> None:
        # Workspaces discovery
        ws_resp = self.client.get("/api/workspaces")
        self.assertEqual(ws_resp.status_code, 200)
        ws_ids = {w["ws_id"] for w in ws_resp.json()["workspaces"]}
        self.assertIn("run_a", ws_ids)
        self.assertIn("run_b", ws_ids)

        # Overview + Graph + Nodes
        ov = self.client.get("/api/overview", params={"ws": "run_a"}).json()
        self.assertEqual(ov["kpis"]["total_nodes"], 2)
        self.assertEqual(ov["kpis"]["survived"], 1)

        gr = self.client.get("/api/graph", params={"ws": "run_a"}).json()
        self.assertEqual(len(gr["nodes"]), 2)
        self.assertEqual(len(gr["findings"]), 1)

        # Findings ranking & detail
        fl = self.client.get("/api/findings", params={"ws": "run_a", "sort": "onsite"}).json()
        self.assertEqual(fl["total"], 1)
        self.assertEqual(fl["findings"][0]["onsite_rank"], 1)
        self.assertGreater(fl["findings"][0]["onsite_score"], 1.0)

        fd = self.client.get("/api/findings/FND-TEST01", params={"ws": "run_a"}).json()
        self.assertEqual(len(fd["evidence"]), 1)
        self.assertEqual(fd["sessions"], ["deep_audit-repo_x-001"])

        # Trace listing, replay & traversal rejection
        tl = self.client.get("/api/traces", params={"ws": "run_a"}).json()
        self.assertEqual(tl["total"], 1)
        td = self.client.get("/api/traces/deep_audit-repo_x-001", params={"ws": "run_a"}).json()
        self.assertEqual(len(td["events"]), 4)

        bad_trace = self.client.get("/api/traces/..%2Fsecret", params={"ws": "run_a"})
        self.assertIn(bad_trace.status_code, (400, 404))

        # A/B Comparison
        cmp = self.client.get("/api/compare", params={"ws_a": "run_a", "ws_b": "run_b"}).json()
        self.assertAlmostEqual(cmp["deltas"]["cost_usd"]["pct"], -50.0, places=1)

        # Settings read (must never leak raw secrets) & Markdown report export
        st = self.client.get("/api/settings")
        self.assertEqual(st.status_code, 200)
        st_data = st.json()
        self.assertIn("tier2", st_data["models"])
        self.assertNotIn("api_key", st_data["models"]["tier2"])

        md = self.client.get("/api/findings/FND-TEST01/markdown", params={"ws": "run_a"})
        self.assertEqual(md.status_code, 200)
        self.assertIn("Unlocked stream counter mutation", md.text)
        self.assertIn("services/svc.cpp:32", md.text)

        # Combat Operations endpoints: dashboard, tasks, repos, approvals, advisory-check, bundle ZIP
        dash = self.client.get("/api/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertGreaterEqual(dash.json()["stats"]["total_survived"], 1)

        tasks_r = self.client.get("/api/tasks")
        self.assertEqual(tasks_r.status_code, 200)
        self.assertGreaterEqual(len(tasks_r.json()["tasks"]), 2)

        # Structured Mission Monitor & Per-Task Main Session endpoints
        mission_r = self.client.get("/api/tasks/mission", params={"ws": "run_a"})
        self.assertEqual(mission_r.status_code, 200)
        m_data = mission_r.json()
        self.assertEqual(m_data["stages"]["mapping"]["total_nodes"], 2)
        self.assertEqual(m_data["stages"]["falsifying"]["survived"], 1)
        self.assertGreaterEqual(len(m_data["workers"]), 1)
        self.assertGreaterEqual(len(m_data["events"]), 1)

        ms_r = self.client.get("/api/tasks/main-session", params={"ws": "run_a"})
        self.assertEqual(ms_r.status_code, 200)
        ms_data = ms_r.json()
        self.assertEqual(ms_data["brief"]["survived_count"], 1)
        self.assertEqual(ms_data["brief"]["total_calls"], 1)

        from arkhound.web.main_session import _dispatch_db_tool
        insp = _dispatch_db_tool(self.runs_dir / "run_a" / "arkhound.db", "inspect_finding", {"finding_id": "FND-TEST01"})
        self.assertIn("Unlocked stream counter mutation", insp)

        repos_r = self.client.get("/api/repos", params={"ws": "run_a"})
        self.assertEqual(repos_r.status_code, 200)

        # Approval Gate enqueue + dry-run approve + reject
        apr = self.client.post(
            "/api/approvals",
            json={
                "ws_id": "run_a",
                "finding_id": "FND-TEST01",
                "game_id": 2,
                "challenge_id": 141,
                "level": 1,
                "answer": "services/svc.cpp:32",
            },
        )
        self.assertEqual(apr.status_code, 200)
        aid = apr.json()["approval_id"]
        self.assertEqual(apr.json()["status"], "PENDING")

        apr_dry = self.client.post(f"/api/approvals/{aid}/approve", json={"dry_run": True})
        self.assertEqual(apr_dry.status_code, 200)
        self.assertEqual(apr_dry.json()["status"], "APPROVED")

        subs_r = self.client.get("/api/submissions")
        self.assertEqual(subs_r.status_code, 200)
        self.assertGreaterEqual(subs_r.json()["summary"]["total"], 1)

        adv = self.client.post("/api/findings/FND-TEST01/advisory-check", params={"ws": "run_a"})
        self.assertEqual(adv.status_code, 200)

        zip_r = self.client.get("/api/findings/FND-TEST01/bundle", params={"ws": "run_a"})
        self.assertEqual(zip_r.status_code, 200)
        self.assertEqual(zip_r.headers["content-type"], "application/zip")
        self.assertTrue(zip_r.content.startswith(b"PK"))


if __name__ == "__main__":
    unittest.main()
