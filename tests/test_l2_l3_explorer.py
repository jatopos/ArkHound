"""Unit tests for iterative unlimited +5 L2/L3 exploration."""

from __future__ import annotations

import asyncio
import subprocess
import tempfile
import unittest
from pathlib import Path

from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from arkhound.config import AppConfig, RepoTarget
from arkhound.controller.state_db import FindingRecord, StateDB, SurfaceNode
from arkhound.infra.l2_l3_explorer import (
    explore_l2_round,
    explore_l3_round,
    load_exploration_state,
    record_level_submission_outcome,
)
from arkhound.web import create_app


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), *args],
        text=True,
        stderr=subprocess.STDOUT,
    ).strip()


class TestL2L3Explorer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.oh_root = self.root / "oh"
        self.repo_dir = self.oh_root / "demo_repo"
        self.repo_dir.mkdir(parents=True, exist_ok=True)
        self.ws_dir = self.root / "ws"
        self.ws_dir.mkdir(parents=True, exist_ok=True)

        # Initialize a real git repo with 12 distinct commits touching services/demo.cpp
        _git(self.repo_dir, "init")
        _git(self.repo_dir, "config", "user.email", "dev@example.com")
        _git(self.repo_dir, "config", "user.name", "Dev")
        src = self.repo_dir / "services" / "demo.cpp"
        src.parent.mkdir(parents=True, exist_ok=True)
        for i in range(1, 13):
            src.write_text(
                f"// rev {i}\n"
                f"int Handle(int *p) {{\n"
                f"    int x = {i};\n"
                f"    return *p + x;\n"
                f"}}\n",
                encoding="utf-8",
            )
            _git(self.repo_dir, "add", "services/demo.cpp")
            _git(self.repo_dir, "commit", "-m", f"rev {i}: touch Handle")

        self.cfg = AppConfig(
            ohos_source_root=self.oh_root,
            workspace_root=self.ws_dir,
            repos=[
                RepoTarget(
                    name="demo_repo",
                    rel_path="demo_repo",
                    archetype="SA_IPC",
                    git_repo_path=str(self.repo_dir),
                    baseline_ref="HEAD",
                )
            ],
        )
        self.db = StateDB(self.ws_dir / "arkhound.db")
        self.db.upsert_surface_nodes(
            [
                SurfaceNode(
                    node_id="demo_repo::services/demo.cpp::Handle",
                    repo="demo_repo",
                    module_group="services",
                    archetype="SA_IPC",
                    file_path="services/demo.cpp",
                    start_line=2,
                    end_line=5,
                    symbol="Handle",
                    priority_score=90.0,
                    status="CONFIRMED",
                )
            ]
        )
        self.finding = FindingRecord(
            finding_id="FND-EXP01",
            node_id="demo_repo::services/demo.cpp::Handle",
            repo="demo_repo",
            file_path="services/demo.cpp",
            trigger_line=4,
            title="Null pointer dereference on p",
            root_cause="p is dereferenced at line 4 without nullptr check",
            root_predicate="p == nullptr && *p dereferenced",
            cwe_id="CWE-476",
            falsify_verdict="SURVIVED",
            severity_est="HIGH",
            confidence=0.91,
        )
        self.db.upsert_finding(self.finding)

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def test_l3_unlimited_rounds_add_five_unique_each(self) -> None:
        f_dict = self.db.list_findings()[0]
        seen: set[str] = set()
        for expected_round in (1, 2, 3, 4):
            res = asyncio.run(
                explore_l3_round(
                    self.cfg,
                    None,
                    ws_dir=self.ws_dir,
                    finding=f_dict,
                    batch_size=5,
                )
            )
            self.assertEqual(res["round"], expected_round)
            self.assertEqual(len(res["added"]), 5)
            new_vals = [x["value"] for x in res["added"]]
            self.assertEqual(len(set(new_vals)), 5)
            self.assertTrue(seen.isdisjoint(new_vals))
            seen.update(new_vals)
            self.assertEqual(len(res["all_candidates"]), expected_round * 5)

        # Record a wrong + accepted outcome and confirm persistence
        record_level_submission_outcome(
            self.ws_dir,
            finding_id="FND-EXP01",
            level=3,
            answer="CWE-476",
            status_label="WrongAnswer",
        )
        state = load_exploration_state(self.ws_dir)["FND-EXP01"]
        cwe476 = next(x for x in state["l3_candidates"] if x["value"] == "CWE-476")
        self.assertEqual(cwe476["status"], "wrong")

    def test_l2_progressive_rounds_cover_git_history_without_duplicates(self) -> None:
        f_dict = self.db.list_findings()[0]
        r1 = asyncio.run(
            explore_l2_round(
                self.cfg,
                self.db,
                None,
                ws_dir=self.ws_dir,
                finding=f_dict,
                batch_size=5,
                run_sem_bisect_on_first_round=False,
            )
        )
        self.assertEqual(r1["round"], 1)
        self.assertEqual(len(r1["added"]), 5)
        self.assertFalse(r1["exhausted"])

        r2 = asyncio.run(
            explore_l2_round(
                self.cfg,
                self.db,
                None,
                ws_dir=self.ws_dir,
                finding=f_dict,
                batch_size=5,
                run_sem_bisect_on_first_round=False,
            )
        )
        self.assertEqual(r2["round"], 2)
        self.assertEqual(len(r2["added"]), 5)
        self.assertFalse(r2["exhausted"])

        r3 = asyncio.run(
            explore_l2_round(
                self.cfg,
                self.db,
                None,
                ws_dir=self.ws_dir,
                finding=f_dict,
                batch_size=5,
                run_sem_bisect_on_first_round=False,
            )
        )
        self.assertEqual(r3["round"], 3)
        self.assertEqual(len(r3["added"]), 2)
        self.assertTrue(r3["exhausted"])
        all_shas = [x["value"] for x in r3["all_candidates"]]
        self.assertEqual(len(all_shas), 12)
        self.assertEqual(len(set(all_shas)), 12)

    def test_api_explore_level_and_mission_reflects_candidates(self) -> None:
        runs_dir = self.root / "runs"
        ws = runs_dir / "ws_api"
        ws.mkdir(parents=True, exist_ok=True)
        db = StateDB(ws / "arkhound.db")
        db.upsert_finding(self.finding)
        db.close()

        app = create_app(runs_dir=runs_dir)
        client = TestClient(app)
        try:
            r1 = client.post(
                "/api/tasks/explore-level",
                json={"ws_id": "ws_api", "finding_id": "FND-EXP01", "level": 3, "count": 5},
            )
            self.assertEqual(r1.status_code, 200, r1.text)
            body1 = r1.json()
            self.assertTrue(body1["ok"])
            self.assertEqual(len(body1["added"]), 5)

            r2 = client.post(
                "/api/tasks/explore-level",
                json={"ws_id": "ws_api", "finding_id": "FND-EXP01", "level": 3, "count": 5},
            )
            self.assertEqual(r2.status_code, 200)
            self.assertEqual(len(r2.json()["all_candidates"]), 10)

            mission = client.get("/api/tasks/mission", params={"ws": "ws_api"}).json()
            cand = mission["submittable_candidates"][0]
            self.assertEqual(cand["l3_rounds"], 2)
            self.assertEqual(len(cand["l3_candidates"]), 10)

            # Regression test: POST /api/tasks/submit-candidate updates approval via ops.update_approval
            mock_res = {
                "trackId": "trk-12345678",
                "polledStatus": {"status": "Accepted", "trackId": "trk-12345678"},
            }
            with patch(
                "arkhound.web.combat_routes.CompetitionPlatformClient.submit_level",
                new=AsyncMock(return_value=mock_res),
            ):
                s_resp = client.post(
                    "/api/tasks/submit-candidate",
                    json={
                        "ws_id": "ws_api",
                        "finding_id": "FND-EXP01",
                        "game_id": 2,
                        "challenge_id": 146,
                        "level": 1,
                        "answer": "services/demo.cpp:4",
                    },
                )
            self.assertEqual(s_resp.status_code, 200, s_resp.text)
            s_body = s_resp.json()
            self.assertTrue(s_body["ok"])
            self.assertEqual(s_body["status_label"], "Accepted")
            self.assertEqual(s_body["track_id"], "trk-12345678")
        finally:
            if hasattr(app.state, "ops_store"):
                app.state.ops_store.close()


if __name__ == "__main__":
    unittest.main()
