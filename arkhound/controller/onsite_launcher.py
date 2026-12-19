"""Zero-human onsite contest launcher: notice polling -> SHA-256 verify -> streaming decrypt -> watchdog run.

Aligned with the 2nd OpenHarmony CTF Onsite Technical Manual:
- Polls official platform notices (`/api/game/{gameId}/notices`) for the decryption passphrase.
- Verifies `~/target.tar.zst.enc` against `~/target.tar.zst.enc.sha256` in 4 MiB chunks (low RAM).
- Executes the official streaming pipeline:
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:ARKHOUND_DEC_KEY -in <archive>
      | zstd -d -T<threads>
      | tar -xf - -C <output_dir>
- Writes an idempotent `.arkhound_decrypted_ok` marker so watchdog/systemd restarts resume directly
  into `CompetitionOrchestrator.solve_all_challenges()` without re-extracting 58 GB of source code.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from arkhound.adapters.platform_client import CompetitionPlatformClient, _parse_timestamp_epoch
from arkhound.config import AppConfig, validate_offline_gateway_allowlist
from arkhound.controller.competition_mode import CompetitionOrchestrator, clear_repo_index_cache
from arkhound.controller.state_db import StateDB
from arkhound.controller.watchdog import ZeroStrategyWatchdog
from arkhound.harness.model_router import VOIModelRouter
from arkhound.harness.tools import RepoReadOnlyTools, clear_code_files_cache
from arkhound.infra.fs_walk import ALL_CODE_EXTS, walk_repo_files
from arkhound.infra.git_archaeology.sem_bisect import SemBisectEngine

logger = logging.getLogger(__name__)

DECRYPT_MARKER_NAME = ".arkhound_decrypted_ok"

DEFAULT_PASSPHRASE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-pass\s+pass:([^\s\"'`<>]+)"),
    re.compile(
        r"(?:解密)?(?:密钥|口令|密码|passphrase|password|decrypt[_\s-]*key|secret[_\s-]*key)"
        r"\s*(?:为|是|:|：|=)\s*[\"'`「【\[]?([A-Za-z0-9_@#!%^&*+=.,:/-]{4,128})[\"'`」】\]]?",
        re.IGNORECASE,
    ),
)


def verify_sha256_file(archive_path: Path, sha256_path: Path) -> tuple[bool, str]:
    """Verify `archive_path` against a `.sha256` checksum file using bounded 4 MiB streaming reads."""
    if not archive_path.is_file():
        return False, f"Archive not found: {archive_path}"
    if not sha256_path.is_file():
        return False, f"Checksum file not found: {sha256_path}"

    raw = sha256_path.read_text(encoding="utf-8", errors="replace").strip()
    expected: str | None = None
    for line in raw.splitlines():
        toks = line.strip().split()
        if toks and re.fullmatch(r"[0-9a-fA-F]{64}", toks[0]):
            expected = toks[0].lower()
            break
    if not expected:
        return False, f"No valid 64-hex SHA-256 digest found in {sha256_path}"

    h = hashlib.sha256()
    with archive_path.open("rb") as fh:
        while True:
            chunk = fh.read(4 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    actual = h.hexdigest().lower()
    if actual != expected:
        return False, f"SHA-256 mismatch: expected={expected}, actual={actual}"
    return True, actual


def _notice_text_blobs(notice: dict[str, Any]) -> list[str]:
    blobs: list[str] = []
    for key in ("content", "message", "body", "text", "title", "detail"):
        val = notice.get(key)
        if isinstance(val, str) and val.strip():
            blobs.append(val)
    vals = notice.get("values")
    if isinstance(vals, list):
        for v in vals:
            if isinstance(v, str) and v.strip():
                blobs.append(v)
    return blobs


def _notice_sort_key(notice: dict[str, Any]) -> tuple[float, float]:
    """Return a crash-proof `(epoch_ts, numeric_id)` sort key supporting ISO-8601 strings and epochs."""
    ts = (
        _parse_timestamp_epoch(notice.get("time"))
        or _parse_timestamp_epoch(notice.get("createdAt"))
        or _parse_timestamp_epoch(notice.get("timestamp"))
        or 0.0
    )
    raw_id = notice.get("id")
    try:
        nid = float(raw_id) if raw_id is not None else 0.0
    except (TypeError, ValueError):
        nid = 0.0
    return (ts, nid)


def extract_passphrase_from_notices(
    notices: list[dict[str, Any]],
    *,
    custom_pattern: str | None = None,
) -> str | None:
    """Scan platform notices (newest first) for an announced archive decryption passphrase."""
    patterns: list[re.Pattern[str]] = []
    if custom_pattern:
        patterns.append(re.compile(custom_pattern))
    patterns.extend(DEFAULT_PASSPHRASE_PATTERNS)

    ordered = sorted(
        [n for n in notices if isinstance(n, dict)],
        key=_notice_sort_key,
        reverse=True,
    )
    for notice in ordered:
        combined = "\n".join(_notice_text_blobs(notice))
        if not combined:
            continue
        for pat in patterns:
            m = pat.search(combined)
            if m:
                cand = (m.group(1) if m.lastindex else m.group(0)).strip()
                if cand and cand.lower() not in {"<开赛公告公布的密钥>", "your_key", "passphrase"}:
                    return cand
    return None


def is_already_decrypted(output_dir: Path) -> bool:
    """Return True if `output_dir` carries a valid `.arkhound_decrypted_ok` marker and extracted content."""
    marker = output_dir / DECRYPT_MARKER_NAME
    if not marker.is_file():
        return False
    return any(p.name != DECRYPT_MARKER_NAME for p in output_dir.iterdir())


def decrypt_and_extract_archive(
    archive_path: Path,
    output_dir: Path,
    passphrase: str,
    *,
    sha256_path: Path | None = None,
    zstd_threads: int = 0,
    force: bool = False,
) -> Path:
    """Stream-decrypt `target.tar.zst.enc` -> `zstd -d -T<N>` -> `tar -xf` into `output_dir`."""
    archive = archive_path.expanduser().resolve()
    out_dir = output_dir.expanduser().resolve()

    if not force and out_dir.is_dir() and is_already_decrypted(out_dir):
        logger.info("[ONSITE] Target directory %s already decrypted; skipping re-extraction.", out_dir)
        return out_dir

    if not archive.is_file():
        raise FileNotFoundError(f"Encrypted archive not found: {archive}")

    if sha256_path is not None:
        sha_p = sha256_path.expanduser().resolve()
        if sha_p.is_file():
            logger.info("[ONSITE] Verifying SHA-256 for %s...", archive)
            ok, msg = verify_sha256_file(archive, sha_p)
            if not ok:
                raise RuntimeError(f"Archive checksum verification failed: {msg}")
            logger.info("[ONSITE] SHA-256 verified OK (%s).", msg[:16])
        else:
            logger.warning("[ONSITE] SHA-256 file %s not found; skipping checksum verification.", sha_p)

    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        disk_free_gib = shutil.disk_usage(out_dir).free / (1024**3)
        archive_size_mib = archive.stat().st_size / (1024**2)
        if archive_size_mib > 100.0 and disk_free_gib < 65.0:
            logger.warning(
                "[ONSITE][DISK_LOW] Only %.1f GiB free on %s before extracting %.1f MiB archive "
                "(official 58 GB source tree needs >= 65 GiB headroom).",
                disk_free_gib,
                out_dir,
                archive_size_mib,
            )
    except OSError:
        pass
    env = dict(os.environ)
    env["ARKHOUND_DEC_KEY"] = passphrase

    t0 = time.perf_counter()
    zstd_t_arg = f"-T{max(0, int(zstd_threads))}"
    logger.info("[ONSITE] Streaming decrypt & extract %s -> %s (zstd %s) ...", archive, out_dir, zstd_t_arg)

    # Route each stage's stderr to a dedicated temporary file instead of PIPE so >64 KiB warnings/progress
    # from openssl/zstd can NEVER deadlock the 3-stage pipeline while extracting 58 GB archives.
    def _read_tail(fh: Any, max_bytes: int = 2048) -> str:
        try:
            fh.flush()
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            return fh.read().decode("utf-8", "replace").strip()
        except OSError:
            return ""

    with (
        tempfile.TemporaryFile() as ssl_err_f,
        tempfile.TemporaryFile() as zstd_err_f,
        tempfile.TemporaryFile() as tar_err_f,
    ):
        procs: list[subprocess.Popen[bytes]] = []
        try:
            p_openssl = subprocess.Popen(
                [
                    "openssl",
                    "enc",
                    "-d",
                    "-aes-256-cbc",
                    "-pbkdf2",
                    "-iter",
                    "600000",
                    "-pass",
                    "env:ARKHOUND_DEC_KEY",
                    "-in",
                    str(archive),
                ],
                stdout=subprocess.PIPE,
                stderr=ssl_err_f,
                env=env,
            )
            procs.append(p_openssl)
            assert p_openssl.stdout is not None
            p_zstd = subprocess.Popen(
                ["zstd", "-d", zstd_t_arg],
                stdin=p_openssl.stdout,
                stdout=subprocess.PIPE,
                stderr=zstd_err_f,
            )
            procs.append(p_zstd)
            p_openssl.stdout.close()
            assert p_zstd.stdout is not None
            p_tar = subprocess.Popen(
                ["tar", "-xf", "-", "-C", str(out_dir)],
                stdin=p_zstd.stdout,
                stdout=subprocess.DEVNULL,
                stderr=tar_err_f,
            )
            procs.append(p_tar)
            p_zstd.stdout.close()

            tar_rc = p_tar.wait()
            zstd_rc = p_zstd.wait()
            ssl_rc = p_openssl.wait()
        except Exception:
            for p in procs:
                if p.poll() is None:
                    try:
                        p.kill()
                    except OSError:
                        pass
            for p in procs:
                try:
                    p.wait(timeout=5)
                except Exception:  # noqa: BLE001
                    pass
            raise

        if ssl_rc != 0 or zstd_rc != 0 or tar_rc != 0:
            raise RuntimeError(
                "Streaming decrypt/extract failed "
                f"(openssl={ssl_rc}: {_read_tail(ssl_err_f)[:200]!r}; "
                f"zstd={zstd_rc}: {_read_tail(zstd_err_f)[:200]!r}; "
                f"tar={tar_rc}: {_read_tail(tar_err_f)[:200]!r})"
            )

    elapsed = round(time.perf_counter() - t0, 2)
    marker = out_dir / DECRYPT_MARKER_NAME
    marker.write_text(
        json.dumps({"archive": str(archive), "decrypted_at": time.time(), "elapsed_s": elapsed}, ensure_ascii=False),
        encoding="utf-8",
    )
    logger.info("[ONSITE] Decryption & extraction completed in %.1fs -> %s", elapsed, out_dir)
    return out_dir


class OnsiteAutoLauncher:
    """Closed-loop unattended onsite runner: notice polling -> decrypt -> watchdog compete-all."""

    def __init__(self, cfg: AppConfig, db: StateDB, router: VOIModelRouter) -> None:
        self.cfg = cfg
        self.db = db
        self.router = router

    async def wait_for_passphrase(
        self,
        *,
        game_id: int,
        poll_interval_s: float = 10.0,
        max_wait_s: float = 14400.0,
        custom_pattern: str | None = None,
    ) -> str:
        """Poll platform notices until the decryption passphrase is published."""
        client = CompetitionPlatformClient(self.cfg, self.db)
        deadline = time.time() + max_wait_s
        try:
            attempt = 0
            while True:
                attempt += 1
                try:
                    notices = await client.get_notices(game_id)
                    key = extract_passphrase_from_notices(notices, custom_pattern=custom_pattern)
                    if key:
                        logger.info("[ONSITE] Extracted decryption key from platform notices (poll #%d).", attempt)
                        self.db.save_checkpoint(
                            "onsite:decrypt_key_detected",
                            {"game_id": game_id, "poll_attempt": attempt, "detected_at": time.time()},
                        )
                        return key
                except Exception as exc:  # noqa: BLE001
                    resp_obj = getattr(exc, "response", None)
                    status_code = int(getattr(resp_obj, "status_code", 0) or 0)
                    err_str = str(exc)
                    if status_code in {401, 403} or "401" in err_str or "403" in err_str:
                        logger.error(
                            "[ONSITE][AUTH_ERROR] Notice poll #%d rejected (HTTP %s): cookie session may be expired! "
                            "Re-authenticate before contest start. Detail: %s",
                            attempt,
                            status_code or "401/403",
                            exc,
                        )
                    else:
                        logger.warning("[ONSITE] Notice poll #%d failed: %s", attempt, exc)

                if time.time() >= deadline:
                    raise TimeoutError(f"Timed out after {int(max_wait_s)}s waiting for decrypt key in notices.")
                if attempt == 1 or attempt % 6 == 0:
                    logger.info(
                        "[ONSITE] Waiting for decryption key announcement on game #%d (poll #%d)...",
                        game_id,
                        attempt,
                    )
                await asyncio.sleep(max(1.0, poll_interval_s))
        finally:
            await client.aclose()

    async def run(
        self,
        *,
        game_id: int,
        archive_path: Path | None = None,
        sha256_path: Path | None = None,
        output_dir: Path | None = None,
        passphrase: str | None = None,
        skip_decrypt: bool = False,
        key_regex: str | None = None,
        poll_interval_s: float = 10.0,
        max_nodes: int = 65,
        min_priority: float = 25.0,
        max_waves: int = 3,
        parallel_challenges: int = 2,
        max_restarts: int = 20,
        dry_run: bool = True,
        allow_cooldown: bool = True,
        variant_hunt: bool = True,
        zstd_threads: int = 0,
        allow_external_llm: bool = False,
    ) -> dict[str, Any]:
        # Enforce strict onsite gateway allowlist by default; allow external LLMs only on explicit test opt-in
        if not allow_external_llm:
            validate_offline_gateway_allowlist(self.cfg, strict_onsite=True)
        target_dir = (output_dir or self.cfg.ohos_source_root).expanduser().resolve()
        if not skip_decrypt and archive_path is not None:
            if not is_already_decrypted(target_dir):
                eff_key = passphrase or await self.wait_for_passphrase(
                    game_id=game_id,
                    poll_interval_s=poll_interval_s,
                    custom_pattern=key_regex,
                )
                await asyncio.to_thread(
                    decrypt_and_extract_archive,
                    archive_path,
                    target_dir,
                    eff_key,
                    sha256_path=sha256_path,
                    zstd_threads=zstd_threads,
                )
            else:
                logger.info("[ONSITE] Using already-decrypted source directory %s.", target_dir)

        # If archive unpacked into a single non-git wrapper folder (e.g. `target/`), unwrap automatically
        # NEVER unwrap if `.repo/` exists at target_dir root (sub-repo `.git` relative symlinks depend on `.repo/`!)
        if target_dir.is_dir() and not (target_dir / ".repo").exists():
            visible_children = [
                p for p in target_dir.iterdir() if p.name != DECRYPT_MARKER_NAME and not p.name.startswith(".")
            ]
            if len(visible_children) == 1 and visible_children[0].is_dir() and not (visible_children[0] / ".git").exists():
                target_dir = visible_children[0]

        self.cfg.ohos_source_root = target_dir
        clear_repo_index_cache()
        clear_code_files_cache()
        sepol = target_dir / "base" / "security" / "selinux_adapter"
        if sepol.is_dir():
            self.cfg.sepolicy_root = sepol
        else:
            # Generically locate selinux policy directory even if top-level directories were renamed
            from arkhound.infra.fs_walk import ALWAYS_SKIP_DIRS, TEST_SKIP_DIRS

            skip = ALWAYS_SKIP_DIRS | TEST_SKIP_DIRS
            root_depth = len(target_dir.parts)
            for dirpath, dirnames, filenames in os.walk(target_dir):
                cur = Path(dirpath)
                if any("service_contexts" in fn for fn in filenames):
                    self.cfg.sepolicy_root = cur.parent if cur.parent != target_dir else cur
                    break
                has_git = ".git" in dirnames or (cur / ".git").exists()
                if (has_git and "selinux" not in cur.name.lower()) or (len(cur.parts) - root_depth >= 5):
                    dirnames[:] = []
                    continue
                dirnames[:] = [d for d in dirnames if d.lower() not in skip]

        result_holder: dict[str, Any] = {}
        watchdog = ZeroStrategyWatchdog(self.db, max_restarts=max_restarts)

        async def _contest_task() -> None:
            orch = CompetitionOrchestrator(self.cfg, self.db, self.router)
            try:
                res = await orch.solve_all_challenges(
                    game_id=game_id,
                    max_nodes_per_challenge=max_nodes,
                    min_priority=min_priority,
                    dry_run=dry_run,
                    variant_hunt=variant_hunt,
                    allow_cooldown=allow_cooldown,
                    max_waves=max_waves,
                    parallel_challenges=parallel_challenges,
                )
                result_holder.clear()
                result_holder.update(res)
            finally:
                await orch.aclose()

        await watchdog.supervise(f"onsite_game_{game_id}", _contest_task)
        return result_holder


async def run_onsite_selftest(
    cfg: AppConfig,
    db: StateDB,
    *,
    demo_archive: Path | None = Path("~/demo.tar.zst.enc"),
    demo_passphrase: str = "demo123",
    test_repo_dir: Path | None = Path("~/openharmony_target_test"),
    game_id: int | None = None,
    skip_llm: bool = False,
    skip_demo: bool = False,
    skip_test_repo: bool = False,
    skip_platform: bool = False,
    allow_external_llm: bool = False,
) -> dict[str, Any]:
    """Run the 4-item official pre-contest sign-off checklist (LLM gateway, demo decrypt, offline git repo, platform)."""
    checks: dict[str, dict[str, Any]] = {}

    # 1. Dual-model Unified LLM Gateway connectivity + offline allowlist check
    if skip_llm:
        checks["llm_gateway"] = {"status": "SKIPPED", "detail": "skipped via --skip-llm"}
    else:
        try:
            import httpx

            probe_specs: list[tuple[str, str, str, dict[str, str], dict[str, Any]]] = []
            origin_label = ""
            if not allow_external_llm:
                validate_offline_gateway_allowlist(cfg, strict_onsite=True)
                api_keys = cfg.tier1.resolve_api_keys() or cfg.tier2.resolve_api_keys() or cfg.tier3.resolve_api_keys()
                if not api_keys:
                    raise RuntimeError(
                        f"No gateway API key found in env vars: {sorted(set(cfg.tier1.api_key_envs + cfg.tier3.api_key_envs))}"
                    )
                api_key = api_keys[0]
                parsed = urlparse(cfg.tier1.base_url.strip())
                origin_label = f"{parsed.scheme}://{parsed.netloc}"
                models_to_probe = list(dict.fromkeys([cfg.tier1.model, cfg.tier3.model, "glm-5.3", "deepseek-v4-pro"]))
                for model_id in models_to_probe:
                    probe_specs.append(
                        (
                            model_id,
                            "openai",
                            f"{origin_label}/v1/chat/completions",
                            {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                            {
                                "model": model_id,
                                "messages": [{"role": "user", "content": "ping"}],
                                "max_tokens": 16,
                            },
                        )
                    )
                    probe_specs.append(
                        (
                            model_id,
                            "anthropic",
                            f"{origin_label}/v1/messages",
                            {
                                "x-api-key": api_key,
                                "anthropic-version": "2023-06-01",
                                "content-type": "application/json",
                            },
                            {
                                "model": model_id,
                                "max_tokens": 16,
                                "messages": [{"role": "user", "content": "ping"}],
                            },
                        )
                    )
            else:
                # Online / legacy-platform test mode: probe each distinct configured tier endpoint & model
                seen_targets: set[tuple[str, str, str]] = set()
                for t_idx in (1, 2, 3):
                    tcfg = cfg.get_tier_config(t_idx)
                    key_tuple = (tcfg.provider, tcfg.base_url.rstrip("/"), tcfg.model)
                    if key_tuple in seen_targets:
                        continue
                    seen_targets.add(key_tuple)
                    keys = tcfg.resolve_api_keys()
                    if not keys:
                        raise RuntimeError(f"No API key resolved for Tier {t_idx} ({tcfg.api_key_envs})")
                    api_key = keys[0]
                    base = tcfg.base_url.rstrip("/")
                    origin_label = origin_label or base
                    if tcfg.provider == "anthropic":
                        url = base if base.endswith("/messages") else (f"{base}/messages" if base.endswith("/v1") else f"{base}/v1/messages")
                        probe_specs.append(
                            (
                                tcfg.model,
                                "anthropic",
                                url,
                                {
                                    "x-api-key": api_key,
                                    "anthropic-version": "2023-06-01",
                                    "content-type": "application/json",
                                },
                                {
                                    "model": tcfg.model,
                                    "max_tokens": 16,
                                    "messages": [{"role": "user", "content": "ping"}],
                                },
                            )
                        )
                    else:
                        p_url = urlparse(base)
                        if base.endswith("/chat/completions"):
                            url = base
                        elif not p_url.path or p_url.path == "/":
                            url = f"{base}/v1/chat/completions"
                        else:
                            url = f"{base}/chat/completions"
                        probe_specs.append(
                            (
                                tcfg.model,
                                "openai",
                                url,
                                {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                                {
                                    "model": tcfg.model,
                                    "messages": [{"role": "user", "content": "ping"}],
                                    "max_tokens": 16,
                                },
                            )
                        )

            probe_results: list[dict[str, Any]] = []
            all_llm_ok = True
            async with httpx.AsyncClient(timeout=25.0) as client:
                for model_id, proto, path, headers, payload in probe_specs:
                    t0 = time.perf_counter()
                    try:
                        resp = await client.post(path, headers=headers, json=payload)
                        ok = resp.status_code == 200
                        probe_results.append(
                            {
                                "model": model_id,
                                "protocol": proto,
                                "status_code": resp.status_code,
                                "latency_ms": int((time.perf_counter() - t0) * 1000),
                                "ok": ok,
                            }
                        )
                        if not ok:
                            all_llm_ok = False
                    except Exception as exc:  # noqa: BLE001
                        all_llm_ok = False
                        probe_results.append(
                            {"model": model_id, "protocol": proto, "ok": False, "error": str(exc)}
                        )
            checks["llm_gateway"] = {
                "status": "PASS" if all_llm_ok else "FAIL",
                "origin": origin_label,
                "allow_external_llm": allow_external_llm,
                "probes": probe_results,
            }
        except Exception as exc:  # noqa: BLE001
            checks["llm_gateway"] = {"status": "FAIL", "error": str(exc)}

    # 2. Streaming decrypt pipeline round-trip on ~/demo.tar.zst.enc (passphrase demo123)
    if skip_demo:
        checks["demo_decrypt"] = {"status": "SKIPPED", "detail": "skipped via --skip-demo"}
    else:
        try:
            arc = (demo_archive or Path("~/demo.tar.zst.enc")).expanduser().resolve()
            if not arc.is_file():
                raise FileNotFoundError(f"Demo archive not found: {arc}")
            with tempfile.TemporaryDirectory(prefix="arkhound_demo_selftest_") as tmp_dir:
                out_dir = Path(tmp_dir) / "demo_check"
                decrypt_and_extract_archive(arc, out_dir, demo_passphrase, zstd_threads=0, force=True)
                git_repos = [
                    p.parent
                    for p in out_dir.rglob(".git")
                    if p.is_dir() or p.is_file()
                ]
                git_log_line = ""
                if git_repos:
                    gp = subprocess.run(
                        ["git", "-C", str(git_repos[0]), "log", "-1", "--oneline"],
                        capture_output=True,
                        text=True,
                        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
                        timeout=10,
                        check=False,
                    )
                    if gp.returncode != 0:
                        raise RuntimeError(f"git log -1 failed on {git_repos[0]}: {gp.stderr.strip()}")
                    git_log_line = gp.stdout.strip()
                checks["demo_decrypt"] = {
                    "status": "PASS",
                    "archive": str(arc),
                    "git_repos_found": len(git_repos),
                    "sample_commit": git_log_line,
                }
        except Exception as exc:  # noqa: BLE001
            checks["demo_decrypt"] = {"status": "FAIL", "error": str(exc)}

    # 3. Offline source search + git log/blame/show verification on ~/openharmony_target_test/
    if skip_test_repo:
        checks["offline_test_repo"] = {"status": "SKIPPED", "detail": "skipped via --skip-test-repo"}
    else:
        try:
            t_root = (test_repo_dir or Path("~/openharmony_target_test")).expanduser().resolve()
            if not t_root.is_dir():
                raise FileNotFoundError(f"Test repo directory not found: {t_root}")
            git_repos: list[Path] = []
            for dirpath, dirnames, _ in os.walk(t_root):
                cur = Path(dirpath)
                if ".git" in dirnames or (cur / ".git").exists():
                    git_repos.append(cur)
                    dirnames[:] = []
                    continue
                if len(cur.parts) - len(t_root.parts) >= 6:
                    dirnames[:] = []
            if not git_repos:
                raise RuntimeError(f"No .git repository found under {t_root}")
            sample_repo = git_repos[0]
            code_files = walk_repo_files(sample_repo, exts=ALL_CODE_EXTS, include_tests=False, max_files=20)
            if not code_files:
                code_files = walk_repo_files(sample_repo, include_tests=True, max_files=20)
            if not code_files:
                raise RuntimeError(f"No files found inside test repo {sample_repo}")
            rel_sample = code_files[0].relative_to(sample_repo).as_posix()
            tools = RepoReadOnlyTools(sample_repo, release_tag="HEAD")
            log_out = tools.git_log_file(rel_sample, max_commits=3)
            blame_out = tools.git_blame_line(rel_sample, 1)
            eng = SemBisectEngine(sample_repo)
            resolved_ref = eng.resolve_valid_ref("HEAD")
            rp = subprocess.run(
                ["git", "-C", str(sample_repo), "rev-parse", "--verify", f"{resolved_ref}^{{commit}}"],
                capture_output=True,
                text=True,
                env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
                timeout=5,
                check=False,
            )
            head_sha = rp.stdout.strip() if rp.returncode == 0 else ""
            show_out = tools.git_show_commit(head_sha, file_path=rel_sample) if head_sha else "[ERROR] cannot resolve HEAD"
            clear_code_files_cache()
            ok_repo = (
                bool(head_sha)
                and bool(log_out)
                and not log_out.startswith("[ERROR]")
                and bool(blame_out)
                and not blame_out.startswith("[ERROR]")
                and bool(show_out)
                and not show_out.startswith("[ERROR]")
            )
            checks["offline_test_repo"] = {
                "status": "PASS" if ok_repo else "FAIL",
                "root": str(t_root),
                "git_repos_found": len(git_repos),
                "sample_repo": sample_repo.name,
                "sample_file": rel_sample,
                "resolved_ref": head_sha or resolved_ref,
                "has_rg": tools._has_rg,
            }
        except Exception as exc:  # noqa: BLE001
            checks["offline_test_repo"] = {"status": "FAIL", "error": str(exc)}

    # 4. Competition platform connectivity, cookie auth & game_id notice probe
    if skip_platform:
        checks["platform_auth"] = {"status": "SKIPPED", "detail": "skipped via --skip-platform"}
    else:
        eff_gid = game_id if game_id is not None else cfg.platform.game_id
        client = CompetitionPlatformClient(cfg, db)
        try:
            jar_exists = client.cookie_jar_path.is_file()
            who = await client.whoami()
            notices_cnt: int | None = None
            game_title: str | None = None
            if eff_gid is not None:
                game_meta = await client.get_game(eff_gid)
                game_title = str(game_meta.get("title") or "")
                notices = await client.get_notices(eff_gid)
                notices_cnt = len(notices)
            checks["platform_auth"] = {
                "status": "PASS" if (jar_exists and eff_gid is not None) else "WARN",
                "cookie_jar": str(client.cookie_jar_path),
                "cookie_jar_exists": jar_exists,
                "user": who.get("userName") or who.get("name") or who.get("id"),
                "game_id": eff_gid,
                "game_title": game_title,
                "notices_count": notices_cnt,
                "warning": None if eff_gid is not None else "platform.game_id is not set yet; set before onsite-run!",
            }
        except Exception as exc:  # noqa: BLE001
            checks["platform_auth"] = {"status": "FAIL", "error": str(exc)}
        finally:
            await client.aclose()

    overall_ok = all(item.get("status") in {"PASS", "SKIPPED", "WARN"} for item in checks.values())
    return {
        "overall_ok": overall_ok,
        "offline_mode": cfg.is_offline_mode(),
        "ohos_source_root": str(cfg.ohos_source_root),
        "checks": checks,
    }
