"""On-demand & manual `.git` history hydration for gitless OpenHarmony tarball sources.

Official OpenHarmony full release tarballs (`code-v6.0-Release.tar.gz`,
`code-v7.0-Release.tar.gz`) ship source snapshots without `.git` directories.
This module transparently hydrates full Git commit history into a shared
non-intrusive cache directory (`<workspace>/.arkhound_git_cache/<repo_name>`)
using `git clone --no-checkout` so:
- Original extracted tarball source files stay untouched.
- `SemBisectEngine` (L2 introducing-commit bisect), `l2_l3_explorer`, and
  `PR-Delta` work seamlessly with full commit history and release tags.
- Hydration happens either automatically on-demand (lazy) when L2/PR-Delta is
  triggered, or manually via the Console UI / API / Global Commander Chat.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arkhound.config import AppConfig

logger = logging.getLogger(__name__)

DEFAULT_MIRROR_BASES = (
    "https://gitcode.com/openharmony",
    "https://gitee.com/openharmony",
)


@dataclass(slots=True)
class HydrateResult:
    ok: bool
    repo: str
    git_repo_path: str | None = None
    git_head: str | None = None
    remote_url: str | None = None
    already_present: bool = False
    source_kind: str = "missing"  # inline | hydrated_cache | missing
    elapsed_s: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "repo": self.repo,
            "git_repo_path": self.git_repo_path,
            "git_head": self.git_head,
            "remote_url": self.remote_url,
            "already_present": self.already_present,
            "source_kind": self.source_kind,
            "elapsed_s": round(self.elapsed_s, 2),
            "error": self.error,
        }


def default_git_cache_root(cfg: AppConfig) -> Path:
    """Resolve shared `.arkhound_git_cache` directory shared across console & task workspaces."""
    env_dir = os.environ.get("ARKHOUND_GIT_CACHE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    ws = cfg.workspace_root.resolve()
    if ws.parent.name == "runs":
        return (ws.parent.parent / ".arkhound_git_cache").resolve()
    return (ws / ".arkhound_git_cache").resolve()


def _git_short_head(repo_dir: Path) -> str | None:
    if not (repo_dir / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout.strip() or None
    except Exception:
        pass
    return None


def resolve_existing_git_repo(cfg: AppConfig, repo_name: str) -> tuple[Path | None, str]:
    """Return `(git_repo_path, source_kind)` if a valid `.git` history exists for `repo_name`."""
    # 1. Explicit git_repo_path in config
    for repo in cfg.repos:
        if repo.name == repo_name and repo.git_repo_path:
            p = Path(repo.git_repo_path).expanduser()
            if (p / ".git").exists():
                kind = "hydrated_cache" if ".arkhound_git_cache" in p.parts else "inline"
                return p.resolve(), kind

    # 2. Inline .git inside the source directory itself
    src_path = cfg.resolve_repo_path(repo_name)
    if (src_path / ".git").exists():
        return src_path.resolve(), "inline"

    # 3. Shared hydrated cache directory
    cached = default_git_cache_root(cfg) / repo_name
    if (cached / ".git").exists():
        return cached.resolve(), "hydrated_cache"

    return None, "missing"


def discover_manifest_remote_name(
    ohos_source_root: Path | None,
    rel_path: str | None,
    repo_name: str,
) -> str | None:
    """Parse OpenHarmony `.repo/manifests/*.xml` or `manifest.xml` if present to map path -> git repo name."""
    if not ohos_source_root or not ohos_source_root.is_dir():
        return None

    xml_candidates: list[Path] = []
    for rel_xml in (
        Path("manifest.xml"),
        Path(".repo/manifest.xml"),
        Path(".repo/manifests/default.xml"),
    ):
        cand = ohos_source_root / rel_xml
        if cand.is_file():
            xml_candidates.append(cand)
    manifests_dir = ohos_source_root / ".repo" / "manifests"
    if manifests_dir.is_dir():
        for p in sorted(manifests_dir.glob("*.xml"))[:8]:
            if p not in xml_candidates:
                xml_candidates.append(p)

    norm_rel = (rel_path or "").replace("\\", "/").strip("/")
    for xml_path in xml_candidates:
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
            for proj in root.iter("project"):
                p_path = (proj.attrib.get("path") or "").replace("\\", "/").strip("/")
                p_name = (proj.attrib.get("name") or "").strip()
                if not p_name:
                    continue
                if norm_rel and p_path == norm_rel:
                    return p_name
                if p_name == repo_name:
                    return p_name
        except Exception:
            continue
    return None


def candidate_remote_urls(
    repo_name: str,
    *,
    ohos_source_root: Path | None = None,
    rel_path: str | None = None,
    explicit_url: str | None = None,
) -> list[str]:
    """Build ordered list of candidate Git clone URLs for an OpenHarmony repository."""
    urls: list[str] = []
    if explicit_url and explicit_url.strip():
        urls.append(explicit_url.strip())

    names: list[str] = []
    manifest_name = discover_manifest_remote_name(ohos_source_root, rel_path, repo_name)
    if manifest_name:
        names.append(manifest_name)
    if repo_name not in names:
        names.append(repo_name)

    # Allow user/test override via ARKHOUND_GIT_MIRROR_BASE (supports local dir or https URL)
    custom_base = os.environ.get("ARKHOUND_GIT_MIRROR_BASE", "").strip()
    bases: list[str] = []
    if custom_base:
        bases.append(custom_base.rstrip("/"))
    bases.extend(DEFAULT_MIRROR_BASES)

    for nm in names:
        clean_nm = nm.removesuffix(".git").strip("/")
        if not clean_nm:
            continue
        for base in bases:
            if base.startswith(("http://", "https://", "ssh://", "git@", "file://")):
                cand = f"{base}/{clean_nm}.git"
            else:
                # Local filesystem mirror directory (used for offline setups & tests)
                local_base = Path(base).expanduser()
                if (local_base / f"{clean_nm}.git").exists():
                    cand = str((local_base / f"{clean_nm}.git").resolve())
                elif (local_base / clean_nm).exists():
                    cand = str((local_base / clean_nm).resolve())
                else:
                    cand = str((local_base / f"{clean_nm}.git").resolve())
            if cand not in urls:
                urls.append(cand)
    return urls


def hydrate_repo_git(
    cfg: AppConfig,
    repo_name: str,
    *,
    rel_path: str | None = None,
    remote_url: str | None = None,
    force: bool = False,
    timeout_s: float = 240.0,
) -> HydrateResult:
    """Hydrate full `.git` history for `repo_name` into `.arkhound_git_cache/<repo_name>`."""
    t0 = time.perf_counter()
    if not force:
        existing, kind = resolve_existing_git_repo(cfg, repo_name)
        if existing is not None:
            return HydrateResult(
                ok=True,
                repo=repo_name,
                git_repo_path=str(existing),
                git_head=_git_short_head(existing),
                already_present=True,
                source_kind=kind,
                elapsed_s=time.perf_counter() - t0,
            )

    cache_root = default_git_cache_root(cfg)
    cache_root.mkdir(parents=True, exist_ok=True)
    target_dir = cache_root / repo_name

    if force and target_dir.exists():
        shutil.rmtree(target_dir, ignore_errors=True)

    # Resolve rel_path from config if not explicitly passed
    if not rel_path:
        for r in cfg.repos:
            if r.name == repo_name:
                rel_path = r.rel_path
                break

    urls = candidate_remote_urls(
        repo_name,
        ohos_source_root=cfg.ohos_source_root,
        rel_path=rel_path,
        explicit_url=remote_url,
    )
    if not urls:
        return HydrateResult(
            ok=False,
            repo=repo_name,
            error="无法推导远端 Git 仓库地址，请手动指定 remote_url。",
            elapsed_s=time.perf_counter() - t0,
        )

    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    errors: list[str] = []

    for url in urls:
        tmp_dir = cache_root / f".tmp_{repo_name}_{os.getpid()}_{int(time.time() * 1000) % 100000}"
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)
        try:
            logger.info("[GIT-HYDRATE] Cloning --no-checkout %s -> %s", url, target_dir)
            proc = subprocess.run(
                ["git", "clone", "--no-checkout", url, str(tmp_dir)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                env=env,
                check=False,
            )
            if proc.returncode != 0 or not (tmp_dir / ".git").exists():
                err_tail = (proc.stderr or proc.stdout or f"exit={proc.returncode}").strip().splitlines()
                errors.append(f"{url}: {err_tail[-1] if err_tail else 'clone failed'}")
                shutil.rmtree(tmp_dir, ignore_errors=True)
                continue

            # Atomic handoff into cache target_dir (handles concurrent workers safely)
            if target_dir.exists():
                if (target_dir / ".git").exists() and not force:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                else:
                    shutil.rmtree(target_dir, ignore_errors=True)
                    tmp_dir.replace(target_dir)
            else:
                tmp_dir.replace(target_dir)

            # Bind in-memory config so immediate callers resolve git_repo_path without reload
            for r in cfg.repos:
                if r.name == repo_name:
                    r.git_repo_path = str(target_dir)

            head = _git_short_head(target_dir)
            logger.info("[GIT-HYDRATE] Hydrated %s (head=%s) in %.1fs", repo_name, head, time.perf_counter() - t0)
            return HydrateResult(
                ok=True,
                repo=repo_name,
                git_repo_path=str(target_dir),
                git_head=head,
                remote_url=url,
                already_present=False,
                source_kind="hydrated_cache",
                elapsed_s=time.perf_counter() - t0,
            )
        except subprocess.TimeoutExpired:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            errors.append(f"{url}: clone timed out after {int(timeout_s)}s")
        except Exception as exc:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            errors.append(f"{url}: {exc}")

    return HydrateResult(
        ok=False,
        repo=repo_name,
        error=" ; ".join(errors[:3]) or "Git 历史拉取失败",
        elapsed_s=time.perf_counter() - t0,
    )


def ensure_git_repo_ready(
    cfg: AppConfig,
    repo_name: str,
    *,
    auto_hydrate: bool = True,
    rel_path: str | None = None,
    remote_url: str | None = None,
) -> Path | None:
    """Return a valid local `.git` repository path for `repo_name`, auto-hydrating on demand if missing."""
    existing, _ = resolve_existing_git_repo(cfg, repo_name)
    if existing is not None:
        return existing
    if (
        not auto_hydrate
        or cfg.is_offline_mode()
        or os.environ.get("ARKHOUND_DISABLE_AUTO_GIT_HYDRATE", "").strip() == "1"
    ):
        return None
    res = hydrate_repo_git(cfg, repo_name, rel_path=rel_path, remote_url=remote_url)
    if res.ok and res.git_repo_path:
        return Path(res.git_repo_path)
    logger.warning("[GIT-HYDRATE] Auto-hydrate failed for %s: %s", repo_name, res.error)
    return None


async def async_ensure_git_repo_ready(
    cfg: AppConfig,
    repo_name: str,
    *,
    auto_hydrate: bool = True,
    rel_path: str | None = None,
    remote_url: str | None = None,
) -> Path | None:
    """Async non-blocking wrapper around `ensure_git_repo_ready`."""
    return await asyncio.to_thread(
        ensure_git_repo_ready,
        cfg,
        repo_name,
        auto_hydrate=auto_hydrate,
        rel_path=rel_path,
        remote_url=remote_url,
    )
