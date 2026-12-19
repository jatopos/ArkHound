"""Timed Onsite / Nday Multi-Track Competition Orchestrator (aligned with OpenHarmony CTF API).

Coordinates zero-human-intervention onsite runs:
1. Live challenge preflight state check (cooldown / lock / ban / remaining-budget guard).
2. OH-TrustSLAM static mapping (auto-inferring archetype & subdir for multi-challenge runs).
3. Cybernetic VOI-Router audit + Cold-Start Falsifier.
4. Onsite Nday Precision Re-Ranker (`rank_onsite_candidates`):
   - Prioritizes high-signal CVE/Pwn CWE families (`CWE-125/787/119/416/415/476/362/190/843/22/78/674/835`)
   - Demotes low-yield code smells (`CWE-457/775/772/401/248/664/668/770/789`) & internal `*_daemon` CWE-862 noise
   - Caps each `(file_path, cwe_id)` cluster (`max_per_cluster=2`) so no repeated hypothesis burns the 10-attempt limit
5. Strict trackId-bound sequential submission (L1 -> Lazy L2 -> L3) with bounded L2/L3 fallback:
   - L2 tries `[introducing_commit, blame_anchor_commit, exposure_commit_hint]` (max 3 deduped attempts)
   - L3 tries `[cwe_id, adjacent_cwe]` (max 2 deduped attempts)
   - Automatically skips already-`Solved` levels and halts immediately on `banDetected` or pre-cooldown ceiling
   - Defaults safely to `dry_run=True` unless explicitly invoked with `--live`.
"""

from __future__ import annotations

import asyncio
import logging
import math
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from arkhound.adapters.platform_client import (
    CompetitionPlatformClient,
    SubmissionGuardError,
    _parse_timestamp_epoch,
)
from arkhound.config import AppConfig, RepoTarget
from arkhound.controller.observer import extract_json_payload
from arkhound.controller.scheduler import CyberneticScheduler
from arkhound.controller.state_db import FindingRecord, StateDB
from arkhound.harness.model_router import VOIModelRouter
from arkhound.harness.patterns import build_cwe_prompt
from arkhound.harness.tools import clear_code_files_cache
from arkhound.infra.fs_walk import ALL_CODE_EXTS, ALWAYS_SKIP_DIRS, TEST_SKIP_DIRS, RepoFileIndex, walk_repo_files
from arkhound.infra.git_archaeology.sem_bisect import SemBisectEngine
from arkhound.infra.l2_l3_explorer import EXPANDED_CWE_ADJACENT, _git_merge_pair_commits
from arkhound.infra.trust_slam import TrustSlamCartographer

logger = logging.getLogger(__name__)


class CooldownDeferredError(SubmissionGuardError):
    """Raised when a challenge enters cooldown and should be requeued instead of stalling sibling challenges."""

    def __init__(self, message: str, *, ready_at: float) -> None:
        super().__init__(message)
        self.ready_at = ready_at

HIGH_SIGNAL_NDAY_CWES: frozenset[str] = frozenset(
    {
        "CWE-119",
        "CWE-120",
        "CWE-121",
        "CWE-122",
        "CWE-125",
        "CWE-129",
        "CWE-190",
        "CWE-191",
        "CWE-20",
        "CWE-200",
        "CWE-22",
        "CWE-276",
        "CWE-284",
        "CWE-362",
        "CWE-367",
        "CWE-369",
        "CWE-415",
        "CWE-416",
        "CWE-476",
        "CWE-617",
        "CWE-639",
        "CWE-674",
        "CWE-754",
        "CWE-755",
        "CWE-78",
        "CWE-787",
        "CWE-835",
        "CWE-843",
        "CWE-862",
        "CWE-863",
    }
)

LOW_SIGNAL_SMELL_CWES: frozenset[str] = frozenset(
    {
        "CWE-248",
        "CWE-252",
        "CWE-253",
        "CWE-401",
        "CWE-457",
        "CWE-561",
        "CWE-664",
        "CWE-668",
        "CWE-697",
        "CWE-710",
        "CWE-762",
        "CWE-770",
        "CWE-772",
        "CWE-775",
        "CWE-789",
    }
)

# Bounded CWE fallback map (expanded general C/C++ adjacency from l2_l3_explorer)
CWE_ADJACENT_FALLBACK: dict[str, tuple[str, ...]] = EXPANDED_CWE_ADJACENT

SEV_TIE_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _onsite_precision_score(finding: dict[str, Any]) -> float:
    """General, repo-agnostic security priority score: confidence + defect-class impact + trust-boundary prior."""
    conf = float(finding.get("confidence") or 0.5)
    cwe = str(finding.get("cwe_id") or "").strip().upper()
    fp_lower = str(finding.get("file_path") or "").lower()
    sev = str(finding.get("severity_est") or "MEDIUM").upper()

    score = conf
    if cwe in {"CWE-862", "CWE-863"}:
        # Generic missing-auth claims are slightly more context-dependent than concrete memory/crash bugs
        score += 0.04
        if "daemon" in fp_lower:
            score -= 0.16
    elif cwe in HIGH_SIGNAL_NDAY_CWES:
        score += 0.16
    elif cwe in LOW_SIGNAL_SMELL_CWES:
        score -= 0.25

    # General trust-boundary prior: privileged server/service code ahead of /client/ and IPC *_proxy.cpp wrappers
    is_ipc_proxy = fp_lower.endswith(("_proxy.cpp", "_proxy.h", "proxy.cpp"))
    is_client_path = "/client/" in fp_lower or fp_lower.endswith(("_client.cpp", "_client.h"))
    if (
        (
            fp_lower.startswith("services/")
            or "/services/" in fp_lower
            or "/server/" in fp_lower
            or fp_lower.endswith(("_service.cpp", "_server.cpp"))
        )
        and not is_client_path
        and not is_ipc_proxy
    ):
        score += 0.08
    if is_ipc_proxy:
        score -= 0.14
    if "_debug." in fp_lower:
        score -= 0.22
    elif any(tok in fp_lower for tok in ("/liteos/", "/liteos_m/", "/liteos_a/", "/mini/", "/lite/")):
        score -= 0.06
    if "::HOT_SVC::" in str(finding.get("node_id") or ""):
        score -= 0.10

    if sev in {"CRITICAL", "HIGH"}:
        score += 0.04
    elif sev == "LOW":
        score -= 0.02

    return round(score, 4)


def rank_onsite_candidates(
    findings: list[dict[str, Any]],
    *,
    max_per_cluster: int = 2,
    max_total: int = 16,
) -> list[dict[str, Any]]:
    """Deduplicate, cluster-cap, and precision-rank SURVIVED findings for timed onsite submission."""
    scored: list[tuple[float, float, int, dict[str, Any]]] = []
    for f in findings:
        p_score = _onsite_precision_score(f)
        conf = float(f.get("confidence") or 0.0)
        s_rank = SEV_TIE_RANK.get(str(f.get("severity_est") or "").upper(), 0)
        scored.append((p_score, conf, s_rank, f))
    scored.sort(key=lambda t: (t[0], t[1], t[2]), reverse=True)

    pool: list[dict[str, Any]] = []
    seen_locs: list[tuple[str, int]] = []
    cluster_cnt: dict[tuple[str, str], int] = {}
    file_cnt: dict[str, int] = {}

    for p_score, _, _, f in scored:
        fp = str(f["file_path"])
        ln = int(f["trigger_line"])
        if any(sfp == fp and abs(sln - ln) <= 8 for sfp, sln in seen_locs):
            continue
        seen_locs.append((fp, ln))
        ck = (fp, str(f.get("cwe_id") or "").upper())
        if cluster_cnt.get(ck, 0) >= max_per_cluster:
            continue
        cluster_cnt[ck] = cluster_cnt.get(ck, 0) + 1
        # Soft File-Repeat Decay (-0.03 per extra finding in same file): preserves cross-file diversity
        # among tied scores WITHOUT letting weak 0.70 findings jump ahead of strong 1.02 high-signal hits.
        rep = file_cnt.get(fp, 0)
        file_cnt[fp] = rep + 1
        item = dict(f)
        item["_onsite_score"] = round(p_score - 0.03 * rep, 4)
        pool.append(item)

    pool.sort(
        key=lambda x: (
            float(x["_onsite_score"]),
            float(x.get("confidence") or 0.0),
            SEV_TIE_RANK.get(str(x.get("severity_est") or "").upper(), 0),
        ),
        reverse=True,
    )
    return pool[:max_total]


def filter_unsubmitted_locations(
    findings: list[dict[str, Any]],
    *,
    line_tolerance: int = 3,
) -> list[dict[str, Any]]:
    """Skip findings already submitted in earlier waves (by finding_id OR overlapping file:line location)."""
    prior_locs = [
        (str(f["file_path"]), int(f["trigger_line"]))
        for f in findings
        if int(f.get("submit_attempts") or 0) > 0
    ]
    out: list[dict[str, Any]] = []
    for f in findings:
        if int(f.get("submit_attempts") or 0) > 0:
            continue
        fp = str(f["file_path"])
        ln = int(f["trigger_line"])
        if any(pfp == fp and abs(pln - ln) <= line_tolerance for pfp, pln in prior_locs):
            continue
        out.append(f)
    return out


def _format_l1_path(target: RepoTarget, rel_file: str, line_no: int) -> str:
    cleaned_file = rel_file.replace("\\", "/").lstrip("/")
    prefix = target.l1_path_prefix.replace("\\", "/").strip("/")
    if prefix and not cleaned_file.startswith(prefix + "/") and cleaned_file != prefix:
        full_rel = f"{prefix}/{cleaned_file}"
    else:
        full_rel = cleaned_file
    return f"{full_rel}:{line_no}"


def _extract_status_label(resp: dict[str, Any]) -> str:
    polled = resp.get("polledStatus")
    if isinstance(polled, str) and polled.strip():
        return polled.strip()
    if isinstance(polled, dict):
        for k in ("status", "state", "message"):
            if polled.get(k):
                return str(polled[k]).strip()
    for k in ("status", "message"):
        if resp.get(k):
            return str(resp[k]).strip()
    return ""


def _extract_track_id(resp: dict[str, Any]) -> str | None:
    for k in ("trackId", "activeTrackId", "resolvedTrackId"):
        if resp.get(k):
            return str(resp[k])
    polled = resp.get("polledStatus")
    if isinstance(polled, dict):
        for k in ("trackId", "activeTrackId"):
            if polled.get(k):
                return str(polled[k])
    return None


def _track_level_statuses(challenge_state: dict[str, Any], track_id: str) -> dict[int, str]:
    for t in challenge_state.get("tracks") or []:
        if str(t.get("trackId")) == str(track_id):
            return {int(lv["level"]): str(lv.get("status", "")) for lv in (t.get("levels") or []) if "level" in lv}
    return {}


def _track_attempts_used(challenge_state: dict[str, Any], track_id: str) -> int:
    for t in challenge_state.get("tracks") or []:
        if str(t.get("trackId")) == str(track_id):
            return sum(int(lv.get("attemptsUsed") or 0) for lv in (t.get("levels") or []))
    return 0


def _count_unsolved_tracks(challenge_state: dict[str, Any]) -> int:
    unsolved = 0
    for t in challenge_state.get("tracks") or []:
        levels = t.get("levels") or []
        if any(str(lv.get("status", "")) != "Solved" for lv in levels):
            unsolved += 1
    return unsolved


_REPO_INDEX_CACHE: dict[Path, list[tuple[str, bool]]] = {}


def _manifest_repo_map(oh_root: Path) -> dict[str, str]:
    """Parse `.repo/manifests/*.xml` or `manifest.xml` to map repo name/alias -> relative path."""
    mapping: dict[str, str] = {}
    xml_candidates: list[Path] = []
    for rel_xml in (Path("manifest.xml"), Path(".repo/manifest.xml"), Path(".repo/manifests/default.xml")):
        cand = oh_root / rel_xml
        if cand.is_file():
            xml_candidates.append(cand)
    manifests_dir = oh_root / ".repo" / "manifests"
    if manifests_dir.is_dir():
        for p in sorted(manifests_dir.glob("*.xml"))[:12]:
            if p not in xml_candidates:
                xml_candidates.append(p)
    for xml_path in xml_candidates:
        try:
            root = ET.parse(xml_path).getroot()
            for proj in root.iter("project"):
                p_path = (proj.attrib.get("path") or "").replace("\\", "/").strip("/")
                p_name = (proj.attrib.get("name") or "").strip().removesuffix(".git")
                if p_path and p_name:
                    mapping[p_name.lower()] = p_path
                    mapping[p_name.rsplit("/", 1)[-1].lower()] = p_path
        except Exception:  # noqa: BLE001
            continue
    return mapping


def _discover_candidate_dirs(oh_root: Path, *, max_depth: int = 4) -> list[tuple[str, bool]]:
    """Dynamically index all repo/component directories under `oh_root` without hardcoded top-level names."""
    resolved = oh_root.resolve()
    cached = _REPO_INDEX_CACHE.get(resolved)
    if cached is not None:
        return cached
    skip = ALWAYS_SKIP_DIRS | TEST_SKIP_DIRS
    found: list[tuple[str, bool]] = []
    root_depth = len(resolved.parts)
    for dirpath, dirnames, _ in os.walk(resolved):
        cur = Path(dirpath)
        depth = len(cur.parts) - root_depth
        has_git = ".git" in dirnames or (cur / ".git").exists()
        if depth > 0:
            rel = cur.relative_to(resolved).as_posix()
            found.append((rel, has_git))
            # Stop descending into a repo root once `.git` is found (makes 58 GB trees scan in <50ms)
            if has_git or depth >= max_depth:
                dirnames[:] = []
                continue
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in skip)
    if len(_REPO_INDEX_CACHE) >= 4:
        _REPO_INDEX_CACHE.clear()
    _REPO_INDEX_CACHE[resolved] = found
    return found


def _tokenize_name(text: str) -> list[str]:
    return [t for t in re.split(r"[/_\-.]+", text.lower()) if t]


def _detect_archetype_from_content(base_dir: Path, repo_lower: str, subdir: str | None) -> str:
    """Detect repo archetype primarily from actual directory/file signals rather than fixed names."""
    if subdir:
        return "ENGINE_SUBDIR"
    if "ets_runtime" in repo_lower:
        return "ENGINE_SUBDIR"
    if "dsoftbus" in repo_lower or "netmanager" in repo_lower:
        return "DSOFTBUS_NET"
    if "player" in repo_lower or "image" in repo_lower or "media" in repo_lower or "av_codec" in repo_lower:
        return "MEDIA_PARSER"

    idx = RepoFileIndex.build(base_dir)
    if idx.sa_profile_files or idx.idl_files:
        return "SA_IPC"
    if any("stub" in p.name.lower() for p in idx.cpp_files):
        return "SA_IPC"
    # No SA profile, IDL, or stub files -> treat generically as a native C/C++/Rust/JS library or driver
    return "NATIVE_LIB"


def _infer_repo_target(cfg: AppConfig, ch_meta: dict[str, Any]) -> RepoTarget | None:
    """Resolve a live platform challenge metadata entry into a local RepoTarget without hardcoded dir names."""
    title = str(ch_meta.get("title") or "").strip()
    repo_raw = str(ch_meta.get("repository") or title).strip()

    # 1. Exact match against configured cfg.repos first
    for r in cfg.repos:
        if r.name.lower() == repo_raw.lower() or r.name.lower() == title.lower():
            if r.subdir and title.startswith(r.subdir):
                return r
            if not r.subdir and "/" not in title:
                return r

    # 2. Auto-detect subdir challenges like `ecmascript/regexp` -> subdir `ecmascript/regexp`
    subdir: str | None = None
    if "/" in title and not title.startswith("http"):
        subdir = title.replace("\\", "/").strip("/")

    oh_root = cfg.ohos_source_root
    if not oh_root.exists():
        return None

    repo_lower = repo_raw.lower()
    cand_rel: str | None = None

    # 3. Direct path match or manifest XML mapping
    direct = oh_root / repo_raw
    if direct.is_dir():
        cand_rel = repo_raw
    else:
        manifest_map = _manifest_repo_map(oh_root)
        m_rel = manifest_map.get(repo_lower) or manifest_map.get(title.lower())
        if m_rel and (oh_root / m_rel).is_dir():
            cand_rel = m_rel

    # 4. Generic directory discovery across ALL subdirectories (works even if top-level dirs are renamed)
    if not cand_rel:
        suffix = repo_lower.split("_", 1)[1] if "_" in repo_lower else repo_lower
        repo_toks = _tokenize_name(repo_raw)
        repo_tok_set = set(repo_toks)
        best_score = 0.0
        best_rel: str | None = None

        for rel, has_git in _discover_candidate_dirs(oh_root, max_depth=5):
            rel_low = rel.lower()
            parts = rel_low.split("/")
            leaf = parts[-1]
            parent_leaf = f"{parts[-2]}_{leaf}" if len(parts) >= 2 else leaf
            flat_rel = "_".join(parts)

            score = 0.0
            if subdir and (oh_root / rel / subdir).is_dir():
                score += 1000.0
            if rel_low == repo_lower or flat_rel == repo_lower:
                score += 500.0
            elif parent_leaf == repo_lower:
                score += 420.0
            elif leaf == repo_lower:
                score += 360.0
            elif leaf == suffix and suffix:
                score += 220.0
            elif rel_low.endswith("/" + suffix.replace("_", "/")):
                score += 240.0

            rel_toks = set(_tokenize_name(rel))
            overlap = len(repo_tok_set & rel_toks)
            if overlap > 0 and repo_tok_set:
                coverage = overlap / len(repo_tok_set)
                score += 120.0 * coverage + 15.0 * overlap
                # Require strong token overlap when no exact/suffix/subdir hit occurred
                if score < 140.0 and overlap < min(2, len(repo_tok_set)):
                    score = 0.0

            if score > 0.0:
                if has_git:
                    score += 30.0
                score -= 2.0 * len(parts)  # Prefer shallower repo roots over nested folders on ties
                if score > best_score:
                    best_score = score
                    best_rel = rel

        if best_rel is not None and best_score >= 120.0:
            cand_rel = best_rel

    if not cand_rel:
        return None

    base_dir = oh_root / cand_rel
    archetype = _detect_archetype_from_content(base_dir, repo_lower, subdir)
    baseline_ref: str | None = None
    if (base_dir / ".git").exists():
        head_file = base_dir / ".git" / "HEAD"
        if head_file.is_file():
            head_txt = head_file.read_text(encoding="utf-8", errors="replace").strip()
            if len(head_txt) == 40 and all(c in "0123456789abcdefABCDEF" for c in head_txt):
                baseline_ref = head_txt
        if baseline_ref is None:
            try:
                rp = subprocess.run(
                    ["git", "-C", str(base_dir), "rev-parse", "--verify", "HEAD^{commit}"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if rp.returncode == 0 and rp.stdout.strip():
                    baseline_ref = rp.stdout.strip()
            except (OSError, subprocess.SubprocessError):
                pass

    # Look for configured or sibling full-history `*_repo` git clone (critical for accurate L2 SemBisect-Blame)
    git_repo_path: str | None = None
    for r in cfg.repos:
        if r.name.lower() == repo_lower and r.git_repo_path:
            git_repo_path = r.git_repo_path
            break
    if not git_repo_path:
        suffix = repo_lower.split("_", 1)[1] if "_" in repo_lower else repo_lower
        leaf = Path(cand_rel).name.lower()
        exact_names = {f"{x}_repo" for x in {suffix, leaf, repo_lower} if x}
        repo_tokens = [tok for tok in repo_lower.split("_") if len(tok) >= 3]
        for anc in list(oh_root.parents)[:4]:
            # Pass 1: exact `*_repo` directory match
            for cname in exact_names:
                cdir = anc / cname
                if (cdir / ".git").exists():
                    git_repo_path = str(cdir)
                    break
            if git_repo_path:
                break
            # Pass 2: general token-overlap match among sibling `*_repo` clones
            best_score = 0
            best_dir: Path | None = None
            for cdir in anc.glob("*_repo"):
                if not (cdir / ".git").exists():
                    continue
                stem_toks = [t for t in cdir.name[:-5].lower().split("_") if len(t) >= 3]
                overlap = sum(
                    1
                    for st in stem_toks
                    if any(rt.startswith(st) or st.startswith(rt) for rt in repo_tokens)
                )
                if overlap >= 2 and overlap > best_score:
                    best_score = overlap
                    best_dir = cdir
            if best_dir is not None:
                git_repo_path = str(best_dir)
                break

    return RepoTarget(
        name=repo_raw,
        rel_path=cand_rel,
        archetype=archetype,
        git_repo_path=git_repo_path,
        subdir=subdir,
        l1_path_prefix="",
        baseline_ref=baseline_ref,
    )


def _estimate_target_size(cfg: AppConfig, target: RepoTarget) -> int:
    """Count non-test source files in target using pruned os.walk (for smallest-first scheduling)."""
    root = cfg.ohos_source_root / target.rel_path
    scan = (root / target.subdir) if target.subdir else root
    if not scan.exists():
        return 10**9
    return len(walk_repo_files(scan, exts=ALL_CODE_EXTS))


class CompetitionOrchestrator:
    """Zero-manual-intervention multi-track solver for timed Nday / onsite evaluations."""

    def __init__(self, cfg: AppConfig, db: StateDB, router: VOIModelRouter) -> None:
        self.cfg = cfg
        self.db = db
        self.router = router
        self.cartographer = TrustSlamCartographer(cfg, db)
        self.scheduler = CyberneticScheduler(cfg, db, router)
        self.platform = CompetitionPlatformClient(cfg, db)

    async def aclose(self) -> None:
        await self.platform.aclose()

    async def _wait_for_cooldown_if_needed(
        self,
        game_id: int,
        challenge_id: int,
        *,
        max_wait_s: int = 1800,
    ) -> dict[str, Any]:
        """Respect platform cooldown legitimately by sleeping until `cooldownUntil` passes.
        Still halts immediately on Trap/Ban or ChallengeLock.
        """
        state = await self.platform.get_challenge_status(game_id, challenge_id)
        cd = state.get("cooldown") if isinstance(state.get("cooldown"), dict) else {}
        until_ts = _parse_timestamp_epoch(cd.get("cooldownUntil"))
        now = time.time()
        if until_ts is not None and until_ts > now:
            wait_s = math.ceil(until_ts - now) + 2
            if wait_s > max_wait_s:
                raise SubmissionGuardError(
                    f"Cooldown wait {wait_s}s exceeds safety cap ({max_wait_s}s) for challenge #{challenge_id}."
                )
            logger.info(
                "[COOLDOWN] Challenge #%d cooling down; waiting %ds before resuming submission...",
                challenge_id,
                wait_s,
            )
            remaining = wait_s
            while remaining > 0:
                chunk = min(30, remaining)
                await asyncio.sleep(chunk)
                remaining -= chunk
                if remaining > 0:
                    logger.info("[COOLDOWN] Challenge #%d resuming in %ds...", challenge_id, remaining)
            state = await self.platform.get_challenge_status(game_id, challenge_id)
        return state

    async def _submit_with_cooldown_retry(
        self,
        *,
        game_id: int,
        challenge_id: int,
        finding_id: str,
        level: int,
        answer: str,
        dry_run: bool,
        allow_cooldown: bool,
        track_id_override: str | None = None,
        prefetched_state: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit L1/L2/L3; when `allow_cooldown=True`, automatically wait out platform cooldown and retry."""
        state_for_submit = prefetched_state
        if not dry_run and allow_cooldown and state_for_submit is None:
            state_for_submit = await self._wait_for_cooldown_if_needed(game_id, challenge_id)
        try:
            return await self.platform.submit_level(
                game_id=game_id,
                challenge_id=challenge_id,
                finding_id=finding_id,
                level=level,
                answer=answer,
                track_id_override=track_id_override,
                dry_run=dry_run,
                prefetched_state=state_for_submit,
            )
        except SubmissionGuardError as cd_exc:
            if not dry_run and allow_cooldown and "cooldown" in str(cd_exc).lower():
                fresh_state = await self._wait_for_cooldown_if_needed(game_id, challenge_id)
                return await self.platform.submit_level(
                    game_id=game_id,
                    challenge_id=challenge_id,
                    finding_id=finding_id,
                    level=level,
                    answer=answer,
                    track_id_override=track_id_override,
                    dry_run=dry_run,
                    prefetched_state=fresh_state,
                )
            raise

    async def _reclassify_cwe_excluding(
        self,
        finding: dict[str, Any],
        rejected_cwes: list[str],
    ) -> list[str]:
        """1-turn fallback CWE classifier when initial L3 CWE was rejected (fixes misclassified CWEs like CWE-806 -> CWE-862/863)."""
        repo_name = str(finding["repo"])
        repo_root = self.cfg.resolve_repo_path(repo_name)
        f_obj = FindingRecord(
            finding_id=str(finding["finding_id"]),
            node_id=str(finding["node_id"]),
            repo=repo_name,
            file_path=str(finding["file_path"]),
            trigger_line=int(finding["trigger_line"]),
            title=str(finding["title"]),
            root_cause=str(finding["root_cause"]),
            root_predicate=str(finding.get("root_predicate") or finding["root_cause"]),
            cwe_id=finding.get("cwe_id"),
            falsify_verdict=str(finding.get("falsify_verdict", "SURVIVED")),
            severity_est=str(finding.get("severity_est", "MEDIUM")),
            confidence=float(finding.get("confidence", 0.5)),
        )
        code_slice = self.scheduler._read_source_slice(
            repo_root, f_obj.file_path, f_obj.trigger_line, f_obj.trigger_line, pad_before=25, pad_after=25
        )
        prompt = build_cwe_prompt(f_obj, code_slice)
        if rejected_cwes:
            prompt += (
                "\n\n[ALREADY REJECTED BY PLATFORM — DO NOT OUTPUT THESE]: "
                + ", ".join(rejected_cwes)
                + "\nRe-examine the exact root cause (e.g. authorization/permission bypass = CWE-863/CWE-862/CWE-285, "
                "heap/stack OOB write = CWE-787/CWE-122/CWE-121, OOB read = CWE-125, UAF = CWE-416, "
                "integer overflow = CWE-190, null deref = CWE-476) and output the single most accurate root-cause CWE.\n"
            )
        try:
            resp = await self.router.complete(
                tier=3,
                system_prompt="Classify root-cause CWE strictly as JSON.",
                cached_prefix="",
                messages=[{"role": "user", "content": prompt}],
                worker_session=f"l3-reclassify-{f_obj.finding_id}",
                pattern="cwe_reclassify",
                repo=repo_name,
            )
            parsed = extract_json_payload(resp.text) or {}
            cwe = str(parsed.get("cwe_id") or "").strip().upper()
            if cwe.startswith("CWE-") and cwe not in rejected_cwes:
                out = [cwe]
                for adj in CWE_ADJACENT_FALLBACK.get(cwe, ()):
                    if adj not in rejected_cwes and adj not in out:
                        out.append(adj)
                return out
        except Exception as exc:  # noqa: BLE001
            logger.warning("[L3-RECLASSIFY] Fallback CWE classification failed for %s: %s", f_obj.finding_id, exc)
        return []

    async def _complete_track_l2_l3(
        self,
        *,
        game_id: int,
        challenge_id: int,
        finding: dict[str, Any],
        track_str: str,
        ch_state: dict[str, Any],
        track_report: dict[str, Any],
        allow_cooldown: bool,
        defer_on_cooldown: bool,
    ) -> None:
        """Complete unfinished L2 and/or L3 on an already-unlocked trackId (used after L1 hit AND on Wave 2 resume)."""
        fid = str(finding["finding_id"])
        lvls = _track_level_statuses(ch_state, track_str)
        l2_solved = lvls.get(2) == "Solved"
        l3_solved = lvls.get(3) == "Solved"

        # On-demand lazy L2 SemBisect-Blame ONLY when L2 is NOT already solved!
        l2_candidates: list[str] = []
        if finding.get("intro_commit"):
            l2_candidates.append(str(finding["intro_commit"]))
        if not l2_solved:
            f_obj = FindingRecord(
                finding_id=fid,
                node_id=str(finding["node_id"]),
                repo=str(finding["repo"]),
                file_path=str(finding["file_path"]),
                trigger_line=int(finding["trigger_line"]),
                title=str(finding["title"]),
                root_cause=str(finding["root_cause"]),
                root_predicate=str(finding.get("root_predicate") or finding["root_cause"]),
                cwe_id=finding.get("cwe_id"),
                falsify_verdict=str(finding.get("falsify_verdict", "SURVIVED")),
                severity_est=str(finding.get("severity_est", "MEDIUM")),
                confidence=float(finding.get("confidence", 0.5)),
                platform_track=track_str,
                submit_attempts=int(finding.get("submit_attempts") or 0),
            )
            bres = await self.scheduler.bisect_finding_full(f_obj)
            if bres is not None:
                for sha in (bres.introducing_commit, bres.blame_anchor_commit, bres.exposure_commit_hint):
                    if sha and sha not in l2_candidates:
                        l2_candidates.append(sha)
            # Expand with paired PR Merge <-> Author (^2) commits, then fallback to sibling commits in
            # `evaluated_trace` and `extract_semantic_history` so partial-track resume never stalls on 1 rejected SHA!
            git_root = self.cfg.resolve_git_repo_path(str(finding["repo"]))
            if (git_root / ".git").exists():
                engine = SemBisectEngine(git_root)
                bref = self.cfg.resolve_baseline_ref(str(finding["repo"]))
                for seed_sha in list(l2_candidates):
                    for pair_sha, _ in _git_merge_pair_commits(engine, seed_sha, bref):
                        if pair_sha and pair_sha not in l2_candidates:
                            l2_candidates.append(pair_sha)
                if bres is not None and bres.evaluated_trace:
                    for step in bres.evaluated_trace:
                        t_sha = str(step.get("sha") or "")
                        if t_sha and t_sha not in l2_candidates:
                            l2_candidates.append(t_sha)
                if len(l2_candidates) < 6:
                    try:
                        trig = int(finding["trigger_line"])
                        sem_hist = await asyncio.to_thread(
                            engine.extract_semantic_history,
                            bref,
                            str(finding["file_path"]),
                            max(1, trig - 25),
                            trig + 25,
                        )
                        for rec in sem_hist:
                            if rec.sha and rec.sha not in l2_candidates:
                                l2_candidates.append(rec.sha)
                    except Exception:  # noqa: BLE001
                        pass
        track_report["l2_candidates"] = l2_candidates[:8]
        if l2_candidates:
            track_report["l2"] = l2_candidates[0]

        if not l2_solved and l2_candidates:
            hard_cap = min(self.cfg.platform.safe_attempt_cap, self.cfg.platform.max_attempts_per_vuln)
            used_live = _track_attempts_used(ch_state, track_str)
            used_local = self.db.count_challenge_submissions(
                game_id=game_id,
                challenge_id=challenge_id,
                track_id=track_str,
            )
            remaining_for_track = max(0, hard_cap - max(used_live, used_local))
            # Reserve at least 1 attempt for L3 when budget > 2 so L2 retries never exhaust the 10-attempt cap
            l2_budget = min(3, max(1, remaining_for_track - 1)) if remaining_for_track > 1 else remaining_for_track
            tried_l2 = 0
            for sha_cand in l2_candidates:
                if tried_l2 >= l2_budget:
                    break
                try:
                    r2 = await self._submit_with_cooldown_retry(
                        game_id=game_id,
                        challenge_id=challenge_id,
                        finding_id=fid,
                        level=2,
                        answer=sha_cand,
                        track_id_override=track_str,
                        dry_run=False,
                        allow_cooldown=(allow_cooldown and not defer_on_cooldown),
                        prefetched_state=ch_state if tried_l2 == 0 else None,
                    )
                except SubmissionGuardError as l2_exc:
                    if "duplicate" in str(l2_exc).lower():
                        logger.info("Skipping already-submitted L2 candidate %s on %s", sha_cand[:12], track_str)
                        continue
                    raise
                tried_l2 += 1
                track_report["results"].append({"level": 2, "answer": sha_cand, "response": r2})
                if r2.get("banDetected"):
                    track_report["blocked_reason"] = "Ban indicator detected on Level 2; halting track."
                    return
                st2 = _extract_status_label(r2)
                if st2 in {"Accepted", "FlagSubmitted"}:
                    l2_solved = True
                    track_report["l2"] = sha_cand
                    break

        if l2_solved and not l3_solved:
            hard_cap = min(self.cfg.platform.safe_attempt_cap, self.cfg.platform.max_attempts_per_vuln)
            used_live = _track_attempts_used(ch_state, track_str)
            used_local = self.db.count_challenge_submissions(
                game_id=game_id,
                challenge_id=challenge_id,
                track_id=track_str,
            )
            l3_budget = min(3, max(0, hard_cap - max(used_live, used_local)))
            primary_cwe = str(finding.get("cwe_id") or "").strip().upper()
            # Also harvest CWE consensus from any sibling SURVIVED findings within ±6 lines in the same file
            sibling_cwes: list[str] = []
            f_path = str(finding["file_path"])
            f_line = int(finding["trigger_line"])
            for sib in self.db.list_findings(repo=str(finding["repo"]), falsify_verdict="SURVIVED"):
                if str(sib["file_path"]) == f_path and abs(int(sib["trigger_line"]) - f_line) <= 6:
                    sc = str(sib.get("cwe_id") or "").strip().upper()
                    if sc.startswith("CWE-") and sc not in sibling_cwes:
                        sibling_cwes.append(sc)

            raw_l3 = [c for c in [primary_cwe, *sibling_cwes] if c]
            for base_c in list(raw_l3):
                raw_l3.extend(CWE_ADJACENT_FALLBACK.get(base_c, ()))
            dedup_l3: list[str] = []
            for c in raw_l3:
                if c and c not in dedup_l3:
                    dedup_l3.append(c)

            tried_l3 = 0
            rejected_l3: list[str] = []
            idx = 0
            reclassified = False
            while tried_l3 < l3_budget:
                if idx >= len(dedup_l3):
                    if reclassified:
                        break
                    reclassified = True
                    extra_cwes = await self._reclassify_cwe_excluding(finding, rejected_l3)
                    for ec in extra_cwes:
                        if ec not in dedup_l3:
                            dedup_l3.append(ec)
                    if idx >= len(dedup_l3):
                        break
                cwe_cand = dedup_l3[idx]
                idx += 1
                try:
                    r3 = await self._submit_with_cooldown_retry(
                        game_id=game_id,
                        challenge_id=challenge_id,
                        finding_id=fid,
                        level=3,
                        answer=cwe_cand,
                        track_id_override=track_str,
                        dry_run=False,
                        allow_cooldown=(allow_cooldown and not defer_on_cooldown),
                    )
                except SubmissionGuardError as l3_exc:
                    if "duplicate" in str(l3_exc).lower():
                        logger.info("Skipping already-submitted L3 candidate %s on %s", cwe_cand, track_str)
                        rejected_l3.append(cwe_cand)
                        continue
                    raise
                tried_l3 += 1
                track_report["results"].append({"level": 3, "answer": cwe_cand, "response": r3})
                if r3.get("banDetected"):
                    track_report["blocked_reason"] = "Ban indicator detected on Level 3; halting track."
                    return
                st3 = _extract_status_label(r3)
                if st3 in {"Accepted", "FlagSubmitted"}:
                    track_report["l3"] = cwe_cand
                    break
                rejected_l3.append(cwe_cand)

    async def solve_challenge(
        self,
        *,
        game_id: int,
        challenge_id: int,
        target: RepoTarget,
        max_nodes: int = 45,
        min_priority: float = 20.0,
        dry_run: bool = True,
        variant_hunt: bool = False,
        max_l1_submissions: int = 12,
        allow_cooldown: bool = False,
        defer_on_cooldown: bool = False,
        target_new_findings: int | None = None,
        reexplore_covered: bool = False,
        skip_audit_if_pending: bool = False,
        max_challenge_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Run end-to-end Preflight -> Map -> Audit/Falsify -> Ranked L1 -> Lazy L2/L3."""
        t_start = time.perf_counter()
        # Ensure target is registered in cfg.repos so scheduler resolves subdir/git_repo_path/baseline_ref
        if not any(r.name == target.name and r.subdir == target.subdir for r in self.cfg.repos):
            self.cfg.repos.append(target)

        try:
            return await self._solve_challenge_impl(
                t_start=t_start,
                game_id=game_id,
                challenge_id=challenge_id,
                target=target,
                max_nodes=max_nodes,
                min_priority=min_priority,
                dry_run=dry_run,
                variant_hunt=variant_hunt,
                max_l1_submissions=max_l1_submissions,
                allow_cooldown=allow_cooldown,
                defer_on_cooldown=defer_on_cooldown,
                target_new_findings=target_new_findings,
                reexplore_covered=reexplore_covered,
                skip_audit_if_pending=skip_audit_if_pending,
                max_challenge_seconds=max_challenge_seconds,
            )
        finally:
            clear_code_files_cache()

    async def _solve_challenge_impl(
        self,
        *,
        t_start: float,
        game_id: int,
        challenge_id: int,
        target: RepoTarget,
        max_nodes: int,
        min_priority: float,
        dry_run: bool,
        variant_hunt: bool,
        max_l1_submissions: int,
        allow_cooldown: bool,
        defer_on_cooldown: bool,
        target_new_findings: int | None,
        reexplore_covered: bool,
        skip_audit_if_pending: bool = False,
        max_challenge_seconds: float | None = None,
    ) -> dict[str, Any]:
        challenge_state: dict[str, Any] | None = None
        had_unsolved_initially = True
        eff_max_l1 = max_l1_submissions
        if not dry_run:
            challenge_state = await self.platform.get_challenge_status(game_id, challenge_id)
            cd = challenge_state.get("cooldown") if isinstance(challenge_state.get("cooldown"), dict) else {}
            until_ts = _parse_timestamp_epoch(cd.get("cooldownUntil"))
            if until_ts is not None and until_ts > time.time():
                if defer_on_cooldown:
                    raise CooldownDeferredError(
                        f"Challenge #{challenge_id} in cooldown until {cd.get('cooldownUntil')}",
                        ready_at=until_ts + 2.0,
                    )
                if allow_cooldown:
                    challenge_state = await self._wait_for_cooldown_if_needed(game_id, challenge_id)
            ok, reason = self.platform.check_challenge_state_guards(challenge_state, level=1)
            if not ok:
                raise SubmissionGuardError(f"Aborted before audit: {reason}")
            tracks_list = challenge_state.get("tracks") or []
            had_unsolved_initially = _count_unsolved_tracks(challenge_state) > 0
            if tracks_list:
                # Cap L1 candidates conservatively relative to track count and per-vuln 10-attempt limit
                eff_max_l1 = min(max_l1_submissions, max(4, 3 * len(tracks_list)))

            # Resume any already-unlocked track (L1=Solved, L2 or L3 still Unsolved) BEFORE auditing more nodes!
            partial_submissions: list[dict[str, Any]] = []
            partial_hit_tracks: set[str] = set()
            all_repo_survived = self.db.list_findings(repo=target.name, falsify_verdict="SURVIVED")
            for tr in tracks_list:
                tr_id = str(tr.get("trackId") or "")
                if not tr_id:
                    continue
                lvls = _track_level_statuses(challenge_state, tr_id)
                if lvls.get(1) == "Solved" and (lvls.get(2) != "Solved" or lvls.get(3) != "Solved"):
                    matched = next((f for f in all_repo_survived if str(f.get("platform_track") or "") == tr_id), None)
                    if matched is None:
                        continue
                    logger.info(
                        "[RESUME-TRACK] Finishing partial track %s on #%d (L2=%s, L3=%s) using %s",
                        tr_id,
                        challenge_id,
                        lvls.get(2),
                        lvls.get(3),
                        matched["finding_id"],
                    )
                    tr_rep: dict[str, Any] = {
                        "finding_id": matched["finding_id"],
                        "track_id": tr_id,
                        "l1": _format_l1_path(target, str(matched["file_path"]), int(matched["trigger_line"])),
                        "l2": matched.get("intro_commit"),
                        "l3": matched.get("cwe_id"),
                        "resumed_partial_track": True,
                        "results": [],
                    }
                    try:
                        await self._complete_track_l2_l3(
                            game_id=game_id,
                            challenge_id=challenge_id,
                            finding=matched,
                            track_str=tr_id,
                            ch_state=challenge_state,
                            track_report=tr_rep,
                            allow_cooldown=allow_cooldown,
                            defer_on_cooldown=defer_on_cooldown,
                        )
                    except CooldownDeferredError:
                        raise
                    except SubmissionGuardError as p_exc:
                        tr_rep["blocked_reason"] = str(p_exc)
                    partial_submissions.append(tr_rep)
                    partial_hit_tracks.add(tr_id)
            if partial_submissions:
                challenge_state = await self.platform.get_challenge_status(game_id, challenge_id)
                if _count_unsolved_tracks(challenge_state) == 0 and len(challenge_state.get("tracks") or []) > 0:
                    return {
                        "game_id": game_id,
                        "challenge_id": challenge_id,
                        "repo": target.name,
                        "subdir": target.subdir,
                        "archetype": target.archetype,
                        "dry_run": dry_run,
                        "elapsed_seconds": round(time.perf_counter() - t_start, 2),
                        "mapped_nodes": 0,
                        "audit_summary": {"mode": "onsite", "processed_nodes": 0, "resumed_only": True},
                        "survived_total": len(all_repo_survived),
                        "submitted_candidates": len(partial_submissions),
                        "hit_tracks": sorted(partial_hit_tracks),
                        "submissions": partial_submissions,
                    }

        # On cooldown resume, drain already-survived unsubmitted findings first instead of re-mapping & re-auditing!
        eff_max_nodes = max_nodes
        if skip_audit_if_pending:
            existing_surv = self.db.list_findings(repo=target.name, falsify_verdict="SURVIVED")
            if target.subdir:
                pfx_sub = target.subdir.replace("\\", "/").strip("/") + "/"
                existing_surv = [f for f in existing_surv if str(f["file_path"]).startswith(pfx_sub)]
            if not dry_run:
                existing_surv = filter_unsubmitted_locations(existing_surv, line_tolerance=3)
            if existing_surv:
                logger.info(
                    "[COOLDOWN-RESUME] Draining %d already-survived unsubmitted finding(s) for #%d before auditing more.",
                    len(existing_surv),
                    challenge_id,
                )
                eff_max_nodes = 0

        existing_nodes = self.db.fetch_frontier_queue(status="UNVISITED", repo=target.name, limit=1)
        if eff_max_nodes == 0 and (existing_nodes or self.db.list_findings(repo=target.name)):
            mapped_nodes = []
        else:
            mapped_nodes = self.cartographer.map_repository(target)

        def _repo_coverage_counts() -> tuple[int, int]:
            for row in self.db.get_coverage_summary():
                if str(row.get("repo")) == target.name:
                    return int(row.get("total") or 0), int(row.get("covered") or 0)
            return 0, 0

        # Coverage-aware auto-sizing: small/medium repos (<=50 mapped nodes) get 100% full coverage in Wave 1
        # so multi-function files (e.g. NAPI/CAPI handlers) are never left half-scanned before submitting.
        if eff_max_nodes > 0:
            cov_total_init, cov_done_init = _repo_coverage_counts()
            unvisited_init = max(0, cov_total_init - cov_done_init)
            if 0 < cov_total_init <= 50 and eff_max_nodes < unvisited_init:
                logger.info(
                    "[ADAPTIVE-COVERAGE] Small repo %s (%d mapped nodes, %d unvisited): auto-expanding wave budget %d -> %d",
                    target.name,
                    cov_total_init,
                    unvisited_init,
                    eff_max_nodes,
                    unvisited_init,
                )
                eff_max_nodes = unvisited_init

        # Fast onsite mode with LAZY L2 bisect: skip expensive git bisect until a finding's L1 hits a real Track!
        if eff_max_nodes == 0:
            audit_summary = {
                "mode": "onsite",
                "processed_nodes": 0,
                "batch_screened_clean": 0,
                "confirmed_findings": 0,
                "variant_nodes_audited": 0,
                "variant_confirmed": 0,
                "total_spend_usd": round(self.db.get_total_spend_usd(), 4),
                "coverage": self.db.get_coverage_summary(),
            }
        else:
            audit_deadline = (
                (time.monotonic() + float(max_challenge_seconds))
                if (max_challenge_seconds is not None and max_challenge_seconds > 0)
                else None
            )
            audit_summary = await self.scheduler.run_audit_loop(
                repo_filter=target.name,
                max_nodes=eff_max_nodes,
                min_priority=min_priority,
                mode="onsite",
                run_bisect=False,
                check_upstream=False,
                generate_remediation=False,
                variant_hunt=variant_hunt,
                target_new_findings=target_new_findings,
                reexplore_covered=reexplore_covered,
                deadline_monotonic=audit_deadline,
            )

        def _refresh_ranked_candidates(exclude_fids: set[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
            raw_list = self.db.list_findings(repo=target.name, falsify_verdict="SURVIVED")
            if target.subdir:
                prefix = target.subdir.replace("\\", "/").strip("/") + "/"
                raw_list = [f for f in raw_list if str(f["file_path"]).startswith(prefix)]
            if not dry_run:
                raw_list = filter_unsubmitted_locations(raw_list, line_tolerance=3)
            filtered = [f for f in raw_list if str(f["finding_id"]) not in exclude_fids]
            return raw_list, rank_onsite_candidates(filtered, max_per_cluster=2, max_total=eff_max_l1)

        attempted_fids: set[str] = set()
        raw_survived, candidate_queue = _refresh_ranked_candidates(attempted_fids)
        submissions: list[dict[str, Any]] = []
        hit_tracks: set[str] = set()
        hit_locs: list[tuple[str, int]] = []
        consecutive_l1_wrongs = 0
        adaptive_expansions = 0
        max_adaptive_expansions = 2
        adaptive_actions: list[dict[str, Any]] = []
        l1_submitted_count = 0

        while candidate_queue and l1_submitted_count < eff_max_l1:
            finding = candidate_queue.pop(0)
            fid = str(finding["finding_id"])
            if fid in attempted_fids:
                continue
            attempted_fids.add(fid)
            f_path = str(finding["file_path"])
            f_line = int(finding["trigger_line"])
            if any(hf == f_path and abs(hl - f_line) <= 15 for hf, hl in hit_locs):
                continue
            l1_answer = _format_l1_path(target, f_path, f_line)
            track_report: dict[str, Any] = {
                "finding_id": fid,
                "onsite_score": finding.get("_onsite_score"),
                "l1": l1_answer,
                "l2": finding.get("intro_commit"),
                "l3": finding.get("cwe_id"),
                "results": [],
            }
            try:
                live_ch: dict[str, Any] | None = None
                if not dry_run:
                    live_ch = await self.platform.get_challenge_status(game_id, challenge_id)
                    cd = live_ch.get("cooldown") if isinstance(live_ch.get("cooldown"), dict) else {}
                    until_ts = _parse_timestamp_epoch(cd.get("cooldownUntil"))
                    if until_ts is not None and until_ts > time.time():
                        if defer_on_cooldown:
                            raise CooldownDeferredError(
                                f"Challenge #{challenge_id} entered cooldown until {cd.get('cooldownUntil')}",
                                ready_at=until_ts + 2.0,
                            )
                        if allow_cooldown:
                            live_ch = await self._wait_for_cooldown_if_needed(game_id, challenge_id)
                    if not allow_cooldown:
                        cd = live_ch.get("cooldown") or {}
                        wc = int(cd.get("wrongCount") or 0)
                        wl = int(cd.get("wrongAnswerLimit") or 10)
                        if wc >= max(1, wl - 1):
                            track_report["blocked_reason"] = f"Anti-cooldown stop: wrongCount={wc}/{wl}"
                            submissions.append(track_report)
                            break

                r1 = await self._submit_with_cooldown_retry(
                    game_id=game_id,
                    challenge_id=challenge_id,
                    finding_id=fid,
                    level=1,
                    answer=l1_answer,
                    dry_run=dry_run,
                    allow_cooldown=(allow_cooldown and not defer_on_cooldown),
                    prefetched_state=live_ch,
                )
                l1_submitted_count += 1
                track_report["results"].append({"level": 1, "response": r1})

                if not dry_run:
                    if r1.get("banDetected"):
                        track_report["blocked_reason"] = "Ban indicator detected on Level 1; halting challenge."
                        submissions.append(track_report)
                        break
                    st1 = _extract_status_label(r1)
                    active_track = _extract_track_id(r1)
                    if st1 not in {"Accepted", "FlagSubmitted"} or not active_track:
                        track_report["halted_after_l1"] = f"L1 status={st1!r}, trackId={active_track!r}"
                        submissions.append(track_report)
                        consecutive_l1_wrongs += 1
                        # Closed-loop Wrong-Answer -> Adaptive Coverage / Mode-Shift Controller:
                        # After 2 consecutive L1 misses, stop burning attempts on low-coverage Wave-1 findings;
                        # automatically expand uncovered nodes (or switch to deep 0day mode if coverage >= 85%)!
                        if max_nodes > 0 and consecutive_l1_wrongs >= 2 and adaptive_expansions < max_adaptive_expansions:
                            cov_total, cov_done = _repo_coverage_counts()
                            unvisited_cnt = max(0, cov_total - cov_done)
                            cov_ratio = (cov_done / cov_total) if cov_total > 0 else 1.0
                            adaptive_expansions += 1
                            consecutive_l1_wrongs = 0
                            if unvisited_cnt > 0 and cov_ratio < 0.85:
                                expand_n = min(unvisited_cnt, max(20, min(35, eff_max_nodes or 30)))
                                expand_prio = max(0.0, min_priority - 15.0 * adaptive_expansions)
                                logger.warning(
                                    "[ADAPTIVE-RECOVER] 2 consecutive L1 misses on #%d (%s, coverage=%d/%d=%.0f%%); "
                                    "pausing submits to expand coverage (+%d nodes, min_priority=%.1f, variant_hunt=True)",
                                    challenge_id,
                                    target.name,
                                    cov_done,
                                    cov_total,
                                    cov_ratio * 100.0,
                                    expand_n,
                                    expand_prio,
                                )
                                exp_res = await self.scheduler.run_audit_loop(
                                    repo_filter=target.name,
                                    max_nodes=expand_n,
                                    min_priority=expand_prio,
                                    mode="onsite",
                                    run_bisect=False,
                                    check_upstream=False,
                                    generate_remediation=False,
                                    variant_hunt=True,
                                    reexplore_covered=False,
                                )
                                adaptive_actions.append(
                                    {
                                        "trigger": "2_consecutive_l1_wrong",
                                        "action": "expand_coverage",
                                        "coverage_before": f"{cov_done}/{cov_total}",
                                        "added_nodes": exp_res.get("processed_nodes", 0),
                                        "new_confirmed": exp_res.get("confirmed_findings", 0),
                                    }
                                )
                            else:
                                logger.warning(
                                    "[ADAPTIVE-RECOVER] 2 consecutive L1 misses on #%d (%s, coverage=%d/%d=%.0f%%); "
                                    "switching detection mode to deep 0day re-exploration (excluding prior locations)",
                                    challenge_id,
                                    target.name,
                                    cov_done,
                                    cov_total,
                                    cov_ratio * 100.0,
                                )
                                exp_res = await self.scheduler.run_audit_loop(
                                    repo_filter=target.name,
                                    max_nodes=12,
                                    min_priority=0.0,
                                    mode="0day",
                                    run_bisect=False,
                                    check_upstream=False,
                                    generate_remediation=False,
                                    variant_hunt=True,
                                    reexplore_covered=True,
                                )
                                adaptive_actions.append(
                                    {
                                        "trigger": "2_consecutive_l1_wrong",
                                        "action": "mode_shift_deep_0day_reexplore",
                                        "coverage_before": f"{cov_done}/{cov_total}",
                                        "added_nodes": exp_res.get("processed_nodes", 0),
                                        "new_confirmed": exp_res.get("confirmed_findings", 0),
                                    }
                                )
                            raw_survived, candidate_queue = _refresh_ranked_candidates(attempted_fids)
                        continue

                    consecutive_l1_wrongs = 0
                    track_str = str(active_track)
                    hit_tracks.add(track_str)
                    hit_locs.append((f_path, f_line))
                    track_report["track_id"] = track_str
                    # Persist platform_track on finding so manual L2/L3 exploration can continue seamlessly
                    try:
                        self.db._conn.execute(
                            "UPDATE findings SET platform_track = ?, updated_at = ? WHERE finding_id = ?",
                            (track_str, time.time(), fid),
                        )
                        self.db._conn.commit()
                    except Exception:  # noqa: BLE001
                        pass

                    # Check live track levels so we never waste attempts on already-Solved L2/L3
                    ch_after_l1 = await self.platform.get_challenge_status(game_id, challenge_id)
                    await self._complete_track_l2_l3(
                        game_id=game_id,
                        challenge_id=challenge_id,
                        finding=finding,
                        track_str=track_str,
                        ch_state=ch_after_l1,
                        track_report=track_report,
                        allow_cooldown=allow_cooldown,
                        defer_on_cooldown=defer_on_cooldown,
                    )

                    # Stop early if this challenge started with unsolved tracks and all tracks are now solved!
                    if had_unsolved_initially:
                        ch_now = await self.platform.get_challenge_status(game_id, challenge_id)
                        if _count_unsolved_tracks(ch_now) == 0 and len(ch_now.get("tracks") or []) > 0:
                            submissions.append(track_report)
                            break
                else:
                    if finding.get("intro_commit"):
                        git_root = self.cfg.resolve_git_repo_path(str(finding["repo"]))
                        bref = self.cfg.resolve_baseline_ref(str(finding["repo"]))
                        track_report["results"].append(
                            {
                                "level": 2,
                                "response": {
                                    "dry_run": True,
                                    "validated_commit": self.platform.validate_level2(
                                        str(finding["intro_commit"]),
                                        git_repo_root=git_root if (git_root / ".git").exists() else None,
                                        baseline_ref=bref,
                                    ),
                                },
                            }
                        )
                    if finding.get("cwe_id"):
                        track_report["results"].append(
                            {
                                "level": 3,
                                "response": {
                                    "dry_run": True,
                                    "validated_cwe": self.platform.validate_level3(str(finding["cwe_id"])),
                                },
                            }
                        )
            except CooldownDeferredError:
                raise
            except SubmissionGuardError as exc:
                logger.warning("Submission guard halted track %s: %s", fid, exc)
                err_low = str(exc).lower()
                if not dry_run and defer_on_cooldown and "cooldown" in err_low:
                    live_cd = await self.platform.get_challenge_status(game_id, challenge_id)
                    cd_obj = live_cd.get("cooldown") if isinstance(live_cd.get("cooldown"), dict) else {}
                    until_ts = _parse_timestamp_epoch(cd_obj.get("cooldownUntil")) or (time.time() + 60.0)
                    raise CooldownDeferredError(str(exc), ready_at=until_ts + 2.0) from exc
                if not dry_run and allow_cooldown and "cooldown" in err_low and "exceeds safety cap" not in err_low:
                    await self._wait_for_cooldown_if_needed(game_id, challenge_id)
                    track_report["blocked_reason"] = f"Cooldown encountered (waited & continued): {exc}"
                    submissions.append(track_report)
                    continue
                track_report["blocked_reason"] = str(exc)
                submissions.append(track_report)
                if "cooldown" in err_low or "locked" in err_low:
                    break
                continue

            submissions.append(track_report)

        return {
            "game_id": game_id,
            "challenge_id": challenge_id,
            "repo": target.name,
            "subdir": target.subdir,
            "archetype": target.archetype,
            "dry_run": dry_run,
            "elapsed_seconds": round(time.perf_counter() - t_start, 2),
            "mapped_nodes": len(mapped_nodes),
            "audit_summary": audit_summary,
            "survived_total": len(raw_survived),
            "submitted_candidates": len(submissions),
            "hit_tracks": sorted(hit_tracks),
            "adaptive_actions": adaptive_actions,
            "submissions": submissions,
        }

    async def solve_all_challenges(
        self,
        *,
        game_id: int,
        max_nodes_per_challenge: int = 45,
        min_priority: float = 25.0,
        dry_run: bool = True,
        variant_hunt: bool = False,
        include_solved: bool = False,
        max_challenges: int | None = None,
        allow_cooldown: bool = False,
        max_waves: int = 1,
    ) -> dict[str, Any]:
        """Zero-human full-contest onsite runner: pulls all challenges, sorts fastest-first, requeues cooldowns."""
        t0 = time.perf_counter()
        results: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        total_waves = max(1, int(max_waves))

        for wave in range(1, total_waves + 1):
            details = await self.platform.get_game_details(game_id)
            raw_challenges = details.get("challenges") or []
            if isinstance(raw_challenges, dict):
                challenges = [
                    c for lst in raw_challenges.values() if isinstance(lst, list) for c in lst if isinstance(c, dict)
                ]
            else:
                challenges = [c for c in raw_challenges if isinstance(c, dict)]

            # (ready_at, -roi, size_est, cid, ch, target)
            pending: list[tuple[float, float, int, int, dict[str, Any], RepoTarget]] = []
            wave_skipped: list[dict[str, Any]] = []

            for ch in challenges:
                cid = int(ch.get("id") or 0)
                if not cid:
                    continue
                target = _infer_repo_target(self.cfg, ch)
                if target is None:
                    wave_skipped.append(
                        {"challenge_id": cid, "title": ch.get("title"), "reason": "Local source repo not found"}
                    )
                    continue

                ready_at = 0.0
                unsolved_tracks = max(1, int(ch.get("score") or 10) // 10)
                if not include_solved:
                    try:
                        st = await self.platform.get_challenge_status(game_id, cid)
                    except Exception as exc:  # noqa: BLE001
                        wave_skipped.append(
                            {"challenge_id": cid, "title": ch.get("title"), "reason": f"Status fetch failed: {exc}"}
                        )
                        continue
                    unsolved_tracks = _count_unsolved_tracks(st)
                    if unsolved_tracks == 0 and len(st.get("tracks") or []) > 0:
                        wave_skipped.append(
                            {"challenge_id": cid, "title": ch.get("title"), "reason": "All tracks already solved"}
                        )
                        continue
                    ok, reason = self.platform.check_challenge_state_guards(st, level=1)
                    if not ok:
                        if (
                            allow_cooldown
                            and "cooldown" in reason.lower()
                            and "locked" not in reason.lower()
                            and "ban" not in reason.lower()
                        ):
                            cd_obj = st.get("cooldown") if isinstance(st.get("cooldown"), dict) else {}
                            until_ts = _parse_timestamp_epoch(cd_obj.get("cooldownUntil"))
                            ready_at = (until_ts + 2.0) if until_ts else (time.time() + 60.0)
                        else:
                            wave_skipped.append({"challenge_id": cid, "title": ch.get("title"), "reason": reason})
                            continue

                size_est = _estimate_target_size(self.cfg, target)
                # Highest Unsolved-Tracks-Per-File ROI first -> maximizes points per minute!
                roi = unsolved_tracks / max(8.0, float(size_est))
                pending.append((ready_at, -roi, size_est, cid, ch, target))

            if wave == 1:
                skipped.extend(wave_skipped)

            pending.sort(key=lambda item: (item[0] > time.time(), item[1], item[2], item[3]))
            if max_challenges is not None and max_challenges > 0:
                pending = pending[:max_challenges]
            if not pending:
                break

            deferred_retries: dict[int, int] = {}
            wave_nodes = max_nodes_per_challenge if wave == 1 else max(25, max_nodes_per_challenge)
            wave_min_prio = min_priority if wave == 1 else max(5.0, min_priority - 10.0 * (wave - 1))

            while pending:
                now = time.time()
                ready_idx = next((i for i, item in enumerate(pending) if item[0] <= now), None)
                if ready_idx is None:
                    if not allow_cooldown:
                        for _, _, _, cid, ch, _ in pending:
                            skipped.append(
                                {"challenge_id": cid, "title": ch.get("title"), "reason": "Cooldown active"}
                            )
                        break
                    # Only sleep when ALL remaining challenges are cooling down; pick the earliest ready one
                    pending.sort(key=lambda item: item[0])
                    wait_s = max(1.0, pending[0][0] - now)
                    if wait_s > 1800.0:
                        for _, _, _, cid, ch, _ in pending:
                            skipped.append(
                                {
                                    "challenge_id": cid,
                                    "title": ch.get("title"),
                                    "reason": f"Cooldown {int(wait_s)}s exceeds safety cap (1800s)",
                                }
                            )
                        break
                    logger.info(
                        "[compete-all] All %d remaining challenge(s) cooling down; sleeping %.0fs for #%d...",
                        len(pending),
                        wait_s,
                        pending[0][3],
                    )
                    await asyncio.sleep(min(30.0, wait_s))
                    continue

                _, neg_roi, size_est, cid, ch, target = pending.pop(ready_idx)
                logger.info(
                    "[compete-all][wave %d/%d] Starting challenge #%d %s (%s, files=%d, roi=%.3f)",
                    wave,
                    total_waves,
                    cid,
                    ch.get("title"),
                    target.archetype,
                    size_est,
                    -neg_roi,
                )
                try:
                    res = await self.solve_challenge(
                        game_id=game_id,
                        challenge_id=cid,
                        target=target,
                        max_nodes=wave_nodes,
                        min_priority=wave_min_prio,
                        dry_run=dry_run,
                        variant_hunt=variant_hunt or (wave >= 2),
                        allow_cooldown=allow_cooldown,
                        defer_on_cooldown=allow_cooldown,
                        reexplore_covered=(wave >= 2),
                        skip_audit_if_pending=(deferred_retries.get(cid, 0) > 0),
                        max_challenge_seconds=900.0 if wave == 1 else 600.0,
                    )
                    res["wave"] = wave
                    results.append(res)
                except CooldownDeferredError as cde:
                    retries = deferred_retries.get(cid, 0) + 1
                    deferred_retries[cid] = retries
                    if allow_cooldown and retries <= 8:
                        logger.info(
                            "[compete-all] Requeuing cooling-down challenge #%d (retry %d/8, ready in %.0fs)",
                            cid,
                            retries,
                            max(0.0, cde.ready_at - time.time()),
                        )
                        pending.append((cde.ready_at, neg_roi, size_est, cid, ch, target))
                    else:
                        skipped.append({"challenge_id": cid, "title": ch.get("title"), "reason": str(cde)})
                except SubmissionGuardError as exc:
                    skipped.append({"challenge_id": cid, "title": ch.get("title"), "reason": str(exc)})
                except Exception as exc:  # noqa: BLE001
                    logger.error("[compete-all] Error on challenge #%d: %s", cid, exc)
                    skipped.append({"challenge_id": cid, "title": ch.get("title"), "reason": f"Runtime error: {exc}"})

        return {
            "game_id": game_id,
            "dry_run": dry_run,
            "waves_configured": total_waves,
            "total_elapsed_seconds": round(time.perf_counter() - t0, 2),
            "challenges_processed": len(results),
            "challenges_skipped": len(skipped),
            "total_spend_usd": round(self.db.get_total_spend_usd(), 4),
            "results": results,
            "skipped": skipped,
        }
