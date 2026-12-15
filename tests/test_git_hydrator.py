"""End-to-end tests for both Manual and Automatic (Lazy) `.git` history hydration."""

from __future__ import annotations

import asyncio
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from arkhound.config import AppConfig, RepoTarget, load_config
from arkhound.controller.state_db import FindingRecord, StateDB, SurfaceNode
from arkhound.infra.git_archaeology.git_hydrator import (
    discover_manifest_remote_name,
    ensure_git_repo_ready,
    resolve_existing_git_repo,
)
from arkhound.infra.git_archaeology.sem_bisect import SemBisectEngine
from arkhound.infra.l2_l3_explorer import explore_l2_round
from arkhound.infra.trust_slam.cartographer import TrustSlamCartographer
from arkhound.web.server import create_app


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_TERMINAL_PROMPT": "0",
    }
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    return proc.stdout.strip()


def _create_sample_mirror_repo(repo_dir: Path) -> dict[str, str]:
    """Create a 3-commit git repo representing OpenHarmony history + release tag."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-b", "master")
    src_file = repo_dir / "src" / "sensor_impl.cpp"
    src_file.parent.mkdir(parents=True, exist_ok=True)

    # Commit 1: safe baseline
    src_file.write_text(
        "int ReadSensor(int *ptr) {\n"
        "    if (ptr == nullptr) return -1;\n"
        "    return *ptr;\n"
        "}\n",
        encoding="utf-8",
    )
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "feat: initial safe ReadSensor")
    c1 = _git(repo_dir, "rev-parse", "HEAD")
    _git(repo_dir, "tag", "OpenHarmony-v5.0-Release")

    # Commit 2: introduces CWE-476 null deref on the return statement
    src_file.write_text(
        "int ReadSensor(int *ptr) {\n"
        "    return *ptr + 1;\n"
        "}\n",
        encoding="utf-8",
    )
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "refactor: drop null check in ReadSensor")
    c2 = _git(repo_dir, "rev-parse", "HEAD")

    # Commit 3: unrelated doc/comment edit
    src_file.write_text(
        "// Sensor implementation\n"
        "int ReadSensor(int *ptr) {\n"
        "    return *ptr + 1;\n"
        "}\n",
        encoding="utf-8",
    )
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "docs: add file header comment")
    c3 = _git(repo_dir, "rev-parse", "HEAD")
    _git(repo_dir, "tag", "OpenHarmony-v6.0-Release")
    return {"c1": c1, "c2": c2, "c3": c3, "content": src_file.read_text(encoding="utf-8")}


class TestGitHydrator(unittest.TestCase):
    def test_manual_hydration_api_and_manifest_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mirror_dir = root / "mirror"
            commits = _create_sample_mirror_repo(mirror_dir / "sensors_demo_sensor.git")

            # Simulated extracted OpenHarmony full tarball (NO .git anywhere!)
            tar_root = root / "ohos-v6.0-tarball"
            sub_dir = tar_root / "base" / "sensors" / "demo_sensor"
            (sub_dir / "src").mkdir(parents=True, exist_ok=True)
            (sub_dir / "src" / "sensor_impl.cpp").write_text(commits["content"], encoding="utf-8")
            (tar_root / ".repo" / "manifests").mkdir(parents=True, exist_ok=True)
            (tar_root / ".repo" / "manifests" / "default.xml").write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<manifest><project name="sensors_demo_sensor" path="base/sensors/demo_sensor" /></manifest>\n',
                encoding="utf-8",
            )

            self.assertEqual(
                discover_manifest_remote_name(tar_root, "base/sensors/demo_sensor", "sensors_demo_sensor"),
                "sensors_demo_sensor",
            )

            ws_root = root / "workspace"
            ws_root.mkdir(parents=True, exist_ok=True)
            cfg_path = ws_root / "config.yaml"
            cfg_path.write_text(
                yaml.safe_dump(
                    {
                        "workspace_root": str(ws_root),
                        "ohos_source_root": str(tar_root),
                        "sepolicy_root": str(tar_root / "base" / "security" / "selinux_adapter"),
                        "release_tag": "OpenHarmony-v6.0-Release",
                        "repos": [
                            {
                                "name": "sensors_demo_sensor",
                                "rel_path": "base/sensors/demo_sensor",
                                "archetype": "NATIVE_SINK",
                            }
                        ],
                    },
                    sort_keys=False,
                ),
                encoding="utf-8",
            )

            old_mirror = os.environ.get("ARKHOUND_GIT_MIRROR_BASE")
            os.environ["ARKHOUND_GIT_MIRROR_BASE"] = str(mirror_dir)
            try:
                app = create_app(config_path=cfg_path, runs_dir=ws_root / "runs")
                client = TestClient(app)

                # Before manual hydration: source exists, git is missing
                r_before = client.get("/api/repos")
                self.assertEqual(r_before.status_code, 200)
                repo_before = next(x for x in r_before.json()["repos"] if x["name"] == "sensors_demo_sensor")
                self.assertTrue(repo_before["source_exists"])
                self.assertFalse(repo_before["has_git"])
                self.assertEqual(repo_before["git_source"], "missing")
                self.assertIsNone(repo_before["git_head"])

                # Trigger manual hydration via POST /api/repos/hydrate-git
                r_hyd = client.post("/api/repos/hydrate-git", json={"repo": "sensors_demo_sensor"})
                self.assertEqual(r_hyd.status_code, 200)
                body = r_hyd.json()
                self.assertTrue(body["ok"])
                self.assertEqual(body["hydrate"]["source_kind"], "hydrated_cache")
                self.assertFalse(body["hydrate"]["already_present"])
                self.assertIsNotNone(body["hydrate"]["git_head"])

                # Tarball source directory stays clean (no .git injected into user's extracted files)
                self.assertFalse((sub_dir / ".git").exists())

                # Verify updated repo inventory reflects hydrated git cache
                repo_after = next(x for x in body["repos"] if x["name"] == "sensors_demo_sensor")
                self.assertTrue(repo_after["has_git"])
                self.assertEqual(repo_after["git_source"], "hydrated_cache")
                self.assertTrue(commits["c3"].startswith(repo_after["git_head"]))

                # Second manual call hits cache immediately
                r_hyd2 = client.post("/api/repos/hydrate-git", json={"repo": "sensors_demo_sensor"})
                self.assertTrue(r_hyd2.json()["hydrate"]["already_present"])

                # SemBisectEngine works cleanly against the --no-checkout hydrated cache!
                hydrated_path = Path(body["hydrate"]["git_repo_path"])
                engine = SemBisectEngine(hydrated_path)
                anchor = engine.get_blame_anchor("OpenHarmony-v6.0-Release", "src/sensor_impl.cpp", 3)
                self.assertEqual(anchor, commits["c2"])
            finally:
                if old_mirror is None:
                    os.environ.pop("ARKHOUND_GIT_MIRROR_BASE", None)
                else:
                    os.environ["ARKHOUND_GIT_MIRROR_BASE"] = old_mirror

    def test_automatic_lazy_hydration_on_l2_exploration_and_pr_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mirror_dir = root / "mirror"
            commits = _create_sample_mirror_repo(mirror_dir / "demo_auto_sensor.git")

            # Gitless extracted source directory
            tar_root = root / "ohos-tar"
            src_dir = tar_root / "demo_auto_sensor"
            (src_dir / "src").mkdir(parents=True, exist_ok=True)
            (src_dir / "src" / "sensor_impl.cpp").write_text(commits["content"], encoding="utf-8")

            ws_root = root / "workspace"
            task_dir = ws_root / "runs" / "task_test_auto"
            task_dir.mkdir(parents=True, exist_ok=True)
            cfg = AppConfig(
                workspace_root=task_dir,
                ohos_source_root=tar_root,
                sepolicy_root=tar_root / "security_selinux_adapter",
                release_tag="OpenHarmony-v6.0-Release",
                repos=[RepoTarget(name="demo_auto_sensor", rel_path="demo_auto_sensor", archetype="NATIVE_SINK")],
            )

            # Confirm git is missing initially
            existing, kind = resolve_existing_git_repo(cfg, "demo_auto_sensor")
            self.assertIsNone(existing)
            self.assertEqual(kind, "missing")

            db = StateDB(task_dir / "arkhound.db")
            node = SurfaceNode(
                node_id="demo_auto_sensor::src/sensor_impl.cpp::ReadSensor",
                repo="demo_auto_sensor",
                module_group="src",
                archetype="NATIVE_SINK",
                file_path="src/sensor_impl.cpp",
                start_line=2,
                end_line=4,
                symbol="ReadSensor",
            )
            db.upsert_surface_nodes([node])
            finding = FindingRecord(
                finding_id="FND-autohyd01",
                node_id=node.node_id,
                repo="demo_auto_sensor",
                file_path="src/sensor_impl.cpp",
                trigger_line=3,
                title="ReadSensor 空指针解引用",
                root_cause="ReadSensor 未判空直接解引用 ptr",
                root_predicate="ReadSensor dereferences ptr without nullptr check",
                cwe_id="CWE-476",
                falsify_verdict="SURVIVED",
                confidence=0.9,
            )
            db.upsert_finding(finding)

            old_mirror = os.environ.get("ARKHOUND_GIT_MIRROR_BASE")
            os.environ["ARKHOUND_GIT_MIRROR_BASE"] = str(mirror_dir)
            try:
                # 1. Trigger L2 exploration WITHOUT manual hydration -> must auto-hydrate!
                fdict = db.list_findings()[0]
                res = asyncio.run(
                    explore_l2_round(
                        cfg,
                        db,
                        None,
                        ws_dir=task_dir,
                        finding=fdict,
                        batch_size=5,
                        run_sem_bisect_on_first_round=False,
                    )
                )
                self.assertGreater(len(res["added"]), 0)
                shas = [c["value"] for c in res["all_candidates"]]
                self.assertIn(commits["c2"], shas)

                # Confirm shared cache under <workspace>/.arkhound_git_cache/demo_auto_sensor was populated
                hydrated_p, hydrated_kind = resolve_existing_git_repo(cfg, "demo_auto_sensor")
                self.assertIsNotNone(hydrated_p)
                self.assertEqual(hydrated_kind, "hydrated_cache")
                assert hydrated_p is not None
                self.assertEqual(hydrated_p.parent, (ws_root / ".arkhound_git_cache").resolve())

                # 2. Verify PR-Delta also auto-hydrates a second gitless repo cleanly
                _create_sample_mirror_repo(mirror_dir / "demo_pr_delta.git")
                pr_src = tar_root / "demo_pr_delta"
                (pr_src / "src").mkdir(parents=True, exist_ok=True)
                (pr_src / "src" / "sensor_impl.cpp").write_text(commits["content"], encoding="utf-8")
                pr_target = RepoTarget(name="demo_pr_delta", rel_path="demo_pr_delta", archetype="NATIVE_SINK")
                cfg.repos.append(pr_target)
                self.assertIsNone(resolve_existing_git_repo(cfg, "demo_pr_delta")[0])

                carto = TrustSlamCartographer(cfg, db)
                carto.map_pr_delta(pr_target, base_ref="OpenHarmony-v5.0-Release", head_ref="OpenHarmony-v6.0-Release")
                pr_git_p, pr_git_kind = resolve_existing_git_repo(cfg, "demo_pr_delta")
                self.assertIsNotNone(pr_git_p)
                self.assertEqual(pr_git_kind, "hydrated_cache")
            finally:
                db.close()
                if old_mirror is None:
                    os.environ.pop("ARKHOUND_GIT_MIRROR_BASE", None)
                else:
                    os.environ["ARKHOUND_GIT_MIRROR_BASE"] = old_mirror


if __name__ == "__main__":
    unittest.main()
