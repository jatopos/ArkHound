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
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from arkhound.adapters.platform_client import CompetitionPlatformClient, _parse_timestamp_epoch
from arkhound.config import AppConfig
from arkhound.controller.competition_mode import CompetitionOrchestrator
from arkhound.controller.state_db import StateDB
from arkhound.controller.watchdog import ZeroStrategyWatchdog
from arkhound.harness.model_router import VOIModelRouter

logger = logging.getLogger(__name__)

DECRYPT_MARKER_NAME = ".arkhound_decrypted_ok"

DEFAULT_PASSPHRASE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-pass\s+pass:([^\s\"'`<>]+)"),
    re.compile(
        r"(?:解密)?(?:密钥|口令|密码|passphrase|password|decrypt(?:ion)?[_\s-]*key|secret[_\s-]*key)"
        r"\s*(?:为|是|:|：|=)\s*[\"'`「【\[*_]*([^\s\"'`」】\]<>]{4,128})",
        re.IGNORECASE,
    ),
)


def _clean_passphrase_candidate(raw: str) -> str:
    """Strip Markdown wrappers (`**key**`, `` `key` ``) and trailing sentence punctuation without mangling real symbols."""
    cand = raw.strip()
    # Unwrap symmetric Markdown bold/italic/code delimiters
    for delim in ("**", "__", "`", '"', "'"):
        if len(cand) > 2 * len(delim) and cand.startswith(delim) and cand.endswith(delim):
            cand = cand[len(delim) : -len(delim)].strip()
    if len(cand) > 2 and cand.startswith("*") and cand.endswith("*"):
        cand = cand[1:-1].strip()
    # Strip trailing Chinese/English sentence-ending punctuation (keep `!`, `#`, `@`, etc. which are common in passwords)
    cand = cand.rstrip(".,;。，；、）】」』>\"'`*")
    cand = cand.lstrip("（【「『<\"'`*")
    return cand.strip()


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

    def _notice_sort_key(notice: dict[str, Any]) -> tuple[float, float]:
        ts = _parse_timestamp_epoch(notice.get("time"))
        raw_id = notice.get("id")
        try:
            nid = float(raw_id) if raw_id is not None else 0.0
        except (TypeError, ValueError):
            nid = 0.0
        return (ts if ts is not None else 0.0, nid)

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
                raw_cand = (m.group(1) if m.lastindex else m.group(0)).strip()
                cand = _clean_passphrase_candidate(raw_cand)
                if cand and cand.lower() not in {"<开赛公告公布的密钥>", "开赛公告公布的密钥", "your_key", "passphrase"}:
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
    zstd_threads: int = 2,
    force: bool = False,
) -> Path:
    """Stream-decrypt `target.tar.zst.enc` -> `zstd -d` -> `tar -xf` into `output_dir`."""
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

    out_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["ARKHOUND_DEC_KEY"] = passphrase

    t0 = time.perf_counter()
    logger.info("[ONSITE] Streaming decrypt & extract %s -> %s ...", archive, out_dir)

    # Capture openssl & zstd stderr into temporary files instead of PIPE to eliminate 64KB pipe deadlocks
    with tempfile.TemporaryFile() as ssl_err_fh, tempfile.TemporaryFile() as zstd_err_fh:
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
            stderr=ssl_err_fh,
            env=env,
        )
        assert p_openssl.stdout is not None
        p_zstd = subprocess.Popen(
            ["zstd", "-d", f"-T{max(1, int(zstd_threads))}"],
            stdin=p_openssl.stdout,
            stdout=subprocess.PIPE,
            stderr=zstd_err_fh,
        )
        p_openssl.stdout.close()
        assert p_zstd.stdout is not None
        p_tar = subprocess.Popen(
            ["tar", "-xf", "-", "-C", str(out_dir)],
            stdin=p_zstd.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        p_zstd.stdout.close()

        _, tar_err = p_tar.communicate()
        p_zstd.wait()
        p_openssl.wait()

        ssl_err_fh.seek(0)
        zstd_err_fh.seek(0)
        ssl_err = ssl_err_fh.read(2048)
        zstd_err = zstd_err_fh.read(2048)

        if p_openssl.returncode != 0 or p_zstd.returncode != 0 or p_tar.returncode != 0:
            raise RuntimeError(
                "Streaming decrypt/extract failed "
                f"(openssl={p_openssl.returncode}: {ssl_err.decode('utf-8', 'replace')[:200]!r}; "
                f"zstd={p_zstd.returncode}: {zstd_err.decode('utf-8', 'replace')[:200]!r}; "
                f"tar={p_tar.returncode}: {tar_err.decode('utf-8', 'replace')[:200]!r})"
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
        max_nodes: int = 45,
        min_priority: float = 25.0,
        max_waves: int = 3,
        max_restarts: int = 20,
        dry_run: bool = True,
        allow_cooldown: bool = True,
        variant_hunt: bool = True,
        zstd_threads: int = 2,
    ) -> dict[str, Any]:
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
        if target_dir.is_dir():
            visible_children = [
                p for p in target_dir.iterdir() if p.name != DECRYPT_MARKER_NAME and not p.name.startswith(".")
            ]
            if len(visible_children) == 1 and visible_children[0].is_dir() and not (visible_children[0] / ".git").exists():
                target_dir = visible_children[0]

        self.cfg.ohos_source_root = target_dir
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
                # Avoid descending into unrelated git repos except selinux-like ones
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
                )
                result_holder.clear()
                result_holder.update(res)
            finally:
                await orch.aclose()

        await watchdog.supervise(f"onsite_game_{game_id}", _contest_task)
        return result_holder
