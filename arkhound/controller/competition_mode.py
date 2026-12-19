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
from arkhound.controller.observer import Observer, extract_json_payload, find_in_function_anchor_lines
from arkhound.controller.scheduler import CyberneticScheduler
from arkhound.controller.state_db import FindingRecord, StateDB
from arkhound.harness.model_router import VOIModelRouter
from arkhound.harness.patterns import build_cwe_prompt, build_presubmit_verify_task
from arkhound.harness.tools import clear_code_files_cache
from arkhound.infra.fs_walk import ALL_CODE_EXTS, ALWAYS_SKIP_DIRS, TEST_SKIP_DIRS, RepoFileIndex, walk_repo_files
from arkhound.infra.git_archaeology.advisory_mirror import (
    AdvisoryMirror,
    AdvisoryRecord,
    calibrate_finding_with_advisories,
)
from arkhound.infra.git_archaeology.sem_bisect import SemBisectEngine
from arkhound.infra.l2_l3_explorer import EXPANDED_CWE_ADJACENT, _git_merge_pair_commits
from arkhound.infra.trust_slam import TrustSlamCartographer

logger = logging.getLogger(__name__)


def _adaptive_verification_policy(wrong_l1_count: int, base_min_conf: float) -> dict[str, Any]:
    """Escalating pre-submit verification policy as wrong L1 attempts accumulate on a challenge.

    - 0..2 wrong L1s (`normal`): fast lane, base confidence threshold, 0 extra LLM passes.
    - 3..4 wrong L1s (`alert`): raise min confidence to 0.78 + 1 Tier-3 pre-submit gate pass.
    - >= 5 wrong L1s (`endgame`): raise min confidence to 0.85 + 2-pass cross-model consensus
      (Tier-2 devil's-advocate + Tier-3 final gate) requiring 0 broken code refs.
    """
    wc = max(0, int(wrong_l1_count))
    if wc >= 5:
        return {
            "tier": "endgame",
            "wrong_l1": wc,
            "min_confidence": max(float(base_min_conf), 0.85),
            "verify_passes": 2,
            "require_zero_broken_refs": True,
        }
    if wc >= 3:
        return {
            "tier": "alert",
            "wrong_l1": wc,
            "min_confidence": max(float(base_min_conf), 0.78),
            "verify_passes": 1,
            "require_zero_broken_refs": False,
        }
    return {
        "tier": "normal",
        "wrong_l1": wc,
        "min_confidence": float(base_min_conf),
        "verify_passes": 0,
        "require_zero_broken_refs": False,
    }


def _count_challenge_l1_wrongs(
    db: StateDB,
    *,
    game_id: int,
    challenge_id: int,
    challenge_state: dict[str, Any] | None = None,
) -> int:
    """Estimate cumulative rejected L1 attempts on this challenge from local ledger + live status."""
    db_rejected = len(db.list_rejected_l1_answers(game_id=game_id, challenge_id=challenge_id))
    if not isinstance(challenge_state, dict):
        return db_rejected
    cd = challenge_state.get("cooldown") if isinstance(challenge_state.get("cooldown"), dict) else {}
    cd_wrong = int(cd.get("wrongCount") or 0)
    # If zero tracks have L1 solved yet, every counted attempt in challengeTotalTeam was an unsuccessful L1
    tracks = challenge_state.get("tracks") or []
    any_l1_solved = any(
        _track_level_statuses(challenge_state, str(tr.get("trackId") or "")).get(1) == "Solved"
        for tr in tracks
        if isinstance(tr, dict) and tr.get("trackId")
    )
    extra_used = 0
    if not any_l1_solved:
        sc = challenge_state.get("submissionControl") if isinstance(challenge_state.get("submissionControl"), dict) else {}
        ct = sc.get("challengeTotalTeam") if isinstance(sc.get("challengeTotalTeam"), dict) else {}
        extra_used = int(ct.get("used") or 0)
    return max(db_rejected, cd_wrong, extra_used)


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
        "CWE-22",
        "CWE-284",
        "CWE-362",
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
        "CWE-908",
    }
)

LOW_SIGNAL_SMELL_CWES: frozenset[str] = frozenset(
    {
        "CWE-248",
        "CWE-401",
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
        # Generic missing-auth claims are slightly more context-dependent than concrete memory/race bugs
        score += 0.04
        if "daemon" in fp_lower:
            score -= 0.16
    elif cwe in HIGH_SIGNAL_NDAY_CWES:
        score += 0.16
    elif cwe in LOW_SIGNAL_SMELL_CWES:
        score -= 0.25

    # General trust-boundary prior: privileged server/service code slightly ahead of client-side or mini/debug paths
    if (
        (
            fp_lower.startswith("services/")
            or "/services/" in fp_lower
            or "/server/" in fp_lower
            or fp_lower.endswith(("_service.cpp", "_server.cpp"))
        )
        and "/client/" not in fp_lower
    ):
        score += 0.08
    if any(tok in fp_lower for tok in ("/liteos/", "/liteos_m/", "/liteos_a/", "/mini/", "/lite/")):
        score -= 0.08
    if "_debug." in fp_lower:
        score -= 0.22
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
    repo_advisories: list[AdvisoryRecord] | None = None,
) -> list[dict[str, Any]]:
    """Deduplicate, cluster-cap, advisory-calibrate, and precision-rank SURVIVED findings for timed onsite submission."""
    adv_list = repo_advisories or []
    scored: list[tuple[float, float, int, dict[str, Any], float, str | None, str | None]] = []
    for f in findings:
        p_score = _onsite_precision_score(f)
        adv_boost, adv_cve, cal_cwe = calibrate_finding_with_advisories(f, adv_list)
        total_score = round(p_score + adv_boost, 4)
        conf = float(f.get("confidence") or 0.0)
        s_rank = SEV_TIE_RANK.get(str(f.get("severity_est") or "").upper(), 0)
        scored.append((total_score, conf, s_rank, f, adv_boost, adv_cve, cal_cwe))
    scored.sort(key=lambda t: (t[0], t[1], t[2]), reverse=True)

    pool: list[dict[str, Any]] = []
    seen_locs: list[tuple[str, int]] = []
    cluster_cnt: dict[tuple[str, str], int] = {}
    file_cnt: dict[str, int] = {}

    for total_score, _, _, f, adv_boost, adv_cve, cal_cwe in scored:
        fp = str(f["file_path"])
        ln = int(f["trigger_line"])
        if any(sfp == fp and abs(sln - ln) <= 8 for sfp, sln in seen_locs):
            continue
        seen_locs.append((fp, ln))
        ck = (fp, str(f.get("cwe_id") or "").upper())
        if cluster_cnt.get(ck, 0) >= max_per_cluster:
            continue
        cluster_cnt[ck] = cluster_cnt.get(ck, 0) + 1
        # Gentle capped File-Repeat Decay (-0.015 per extra finding in same file, max -0.06):
        # preserves cross-file diversity without burying genuine 4th hits in core files (e.g. medical_native_impl.cpp).
        rep = file_cnt.get(fp, 0)
        file_cnt[fp] = rep + 1
        item = dict(f)
        item["_onsite_score"] = round(total_score - 0.015 * min(rep, 4), 4)
        if adv_cve:
            item["_advisory_cve"] = adv_cve
            item["_advisory_boost"] = round(adv_boost, 4)
        if cal_cwe and cal_cwe != str(item.get("cwe_id") or "").strip().upper():
            item["_orig_cwe_id"] = item.get("cwe_id")
            item["cwe_id"] = cal_cwe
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
    if isinstance(polled, str):
        return polled
    if isinstance(polled, dict):
        for k in ("status", "message"):
            if polled.get(k):
                return str(polled[k])
    return str(resp.get("message") or "")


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


def clear_repo_index_cache() -> None:
    """Clear cached source directory discovery index (e.g. after onsite archive decryption)."""
    _REPO_INDEX_CACHE.clear()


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


def _discover_candidate_dirs(oh_root: Path, *, max_depth: int = 6) -> list[tuple[str, bool]]:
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


VM_ENGINE_PATH_TOKENS: tuple[str, ...] = (
    "ets_runtime",
    "runtime_core",
    "ecmascript",
    "arkcompiler",
    "web_webview",
    "arkweb",
    "chromium",
    "quickjs",
    "jerryscript",
    "panda",
)
VM_ENGINE_CONTENT_RE = re.compile(r"\b(?:JSTaggedValue|JSHandle<|EcmaRuntimeCallInfo|panda::|v8::|blink::)\b")


def _detect_archetype_from_content(base_dir: Path, repo_lower: str, subdir: str | None) -> str:
    """Detect repo/subdir archetype primarily from actual directory/file signals rather than fixed names."""
    sub_low = (subdir or "").replace("\\", "/").lower()
    combined = f"{repo_lower}/{sub_low}" if sub_low else repo_lower
    if any(tok in combined for tok in VM_ENGINE_PATH_TOKENS):
        return "ENGINE_SUBDIR"

    idx = RepoFileIndex.build(base_dir, subdir=subdir)
    # Inspect a small sample of source/header files for VM/JS runtime markers before falling back to OS archetypes
    for sample_p in [*idx.cpp_files[:4], *idx.header_files[:4]]:
        try:
            head_txt = sample_p.read_text(encoding="utf-8", errors="replace")[:4096]
        except OSError:
            continue
        if VM_ENGINE_CONTENT_RE.search(head_txt):
            return "ENGINE_SUBDIR"

    if any(tok in combined for tok in ("dsoftbus", "netmanager", "wifi", "bluetooth", "dhcp")):
        return "DSOFTBUS_NET"
    if any(tok in combined for tok in ("player", "image", "media", "av_codec", "audio", "camera", "video")):
        return "MEDIA_PARSER"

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

        for rel, has_git in _discover_candidate_dirs(oh_root, max_depth=6):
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
                    env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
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
        max_l1_cap_override: int | None = None,
    ) -> dict[str, Any]:
        """Submit L1/L2/L3; when `allow_cooldown=True`, automatically wait out platform cooldown and retry."""
        if not dry_run and allow_cooldown:
            await self._wait_for_cooldown_if_needed(game_id, challenge_id)
        try:
            return await self.platform.submit_level(
                game_id=game_id,
                challenge_id=challenge_id,
                finding_id=finding_id,
                level=level,
                answer=answer,
                track_id_override=track_id_override,
                dry_run=dry_run,
                max_l1_cap_override=max_l1_cap_override,
            )
        except SubmissionGuardError as cd_exc:
            if not dry_run and allow_cooldown and "cooldown" in str(cd_exc).lower():
                await self._wait_for_cooldown_if_needed(game_id, challenge_id)
                return await self.platform.submit_level(
                    game_id=game_id,
                    challenge_id=challenge_id,
                    finding_id=finding_id,
                    level=level,
                    answer=answer,
                    track_id_override=track_id_override,
                    dry_run=dry_run,
                    max_l1_cap_override=max_l1_cap_override,
                )
            raise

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
        reuse_unsubmitted_first: bool = False,
        target_new_findings: int | None = None,
        reexplore_covered: bool = False,
        wave: int = 1,
        total_waves: int = 1,
        max_challenge_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Run end-to-end Preflight -> Map -> Audit/Falsify -> Ranked L1 -> Lazy L2/L3."""
        t_start = time.perf_counter()
        # Upsert target in cfg.repos by repo name so switching subdirs of the same repo never leaves stale subdir entries
        existing_idx = next((i for i, r in enumerate(self.cfg.repos) if r.name == target.name), None)
        if existing_idx is not None:
            prev = self.cfg.repos[existing_idx]
            if not target.git_repo_path and prev.git_repo_path:
                target.git_repo_path = prev.git_repo_path
            if not target.baseline_ref and prev.baseline_ref:
                target.baseline_ref = prev.baseline_ref
            self.cfg.repos[existing_idx] = target
        else:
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
                reuse_unsubmitted_first=reuse_unsubmitted_first,
                target_new_findings=target_new_findings,
                reexplore_covered=reexplore_covered,
                wave=wave,
                total_waves=total_waves,
                max_challenge_seconds=max_challenge_seconds,
            )
        finally:
            clear_code_files_cache()

    async def _reclassify_cwe_excluding(
        self,
        finding: dict[str, Any],
        rejected_cwes: list[str],
    ) -> list[str]:
        """1-turn fallback CWE classifier when initial L3 CWE was rejected."""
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
            submit_attempts=int(finding.get("submit_attempts") or 0),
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
                "integer overflow = CWE-190, null deref = CWE-476, uninitialized use = CWE-457/CWE-908) "
                "and output the single most accurate root-cause CWE.\n"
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

    def _collect_alt_l1_lines(
        self,
        target: RepoTarget,
        finding: dict[str, Any],
        primary_line: int,
    ) -> list[int]:
        """Return validated in-function alternative L1 anchor lines (>5 lines from primary_line)."""
        f_path = str(finding.get("file_path") or "")
        repo_root = self.cfg.resolve_repo_path(target.name)
        observer = Observer(self.db, repo_root, required_subdir=target.subdir)
        candidates: list[int] = []

        cap_edge = finding.get("capability_edge")
        if isinstance(cap_edge, dict):
            raw_alts = cap_edge.get("_alt_l1_lines")
            if isinstance(raw_alts, list):
                for item in raw_alts:
                    try:
                        ln = int(item)
                    except (TypeError, ValueError):
                        continue
                    if 6 <= abs(ln - primary_line) <= 35 and ln not in candidates:
                        ok, cal_ln, _ = observer.verify_trigger_line(f_path, ln, cwe_id=finding.get("cwe_id"))
                        if ok and 6 <= abs(cal_ln - primary_line) <= 35 and cal_ln not in candidates:
                            candidates.append(cal_ln)

        for static_ln in find_in_function_anchor_lines(repo_root, f_path, primary_line):
            if 6 <= abs(static_ln - primary_line) <= 35 and all(abs(static_ln - prev) > 5 for prev in candidates):
                candidates.append(static_ln)

        return candidates[:2]

    async def _presubmit_verify_l1_candidate(
        self,
        *,
        target: RepoTarget,
        finding: dict[str, Any],
        candidate_line: int,
        game_id: int,
        challenge_id: int,
        policy: dict[str, Any],
        is_alt_anchor: bool = False,
    ) -> dict[str, Any]:
        """Run 1-pass (alert) or 2-pass cross-model consensus (endgame) pre-submit verification."""
        passes_required = int(policy.get("verify_passes") or 0)
        if passes_required <= 0:
            return {
                "approved": True,
                "verified_line": candidate_line,
                "verified_confidence": float(finding.get("confidence") or 0.0),
                "passes": [],
                "reason": "normal_lane_skip",
            }

        repo_root = self.cfg.resolve_repo_path(target.name)
        f_path = str(finding.get("file_path") or "")
        cwe_id = str(finding.get("cwe_id") or "")
        fid = str(finding.get("finding_id") or "")
        observer = Observer(self.db, repo_root, required_subdir=target.subdir)
        numbered_source = self.scheduler._read_source_slice(
            repo_root, f_path, candidate_line, candidate_line, pad_before=38, pad_after=22
        )
        rejected_l1 = self.db.list_rejected_l1_answers(game_id=game_id, challenge_id=challenge_id)
        min_conf = float(policy.get("min_confidence") or 0.78)
        require_zero_broken = bool(policy.get("require_zero_broken_refs"))
        wrong_l1 = int(policy.get("wrong_l1") or 0)

        pass_plan: list[tuple[int, str]] = (
            [(2, "devils_advocate"), (3, "final_gate")] if passes_required >= 2 else [(3, "final_gate")]
        )
        pass_reports: list[dict[str, Any]] = []
        current_line = candidate_line
        min_verified_conf = float(finding.get("confidence") or 0.0)

        for pass_idx, (tier, role) in enumerate(pass_plan, start=1):
            prompt = build_presubmit_verify_task(
                file_path=f_path,
                candidate_line=current_line,
                cwe_id=cwe_id,
                title=str(finding.get("title") or ""),
                root_cause=str(finding.get("root_cause") or ""),
                numbered_source=numbered_source,
                rejected_l1_answers=rejected_l1,
                wrong_l1_count=wrong_l1,
                pass_role=role,
                is_alt_anchor=is_alt_anchor,
            )
            try:
                resp = await self.router.complete(
                    tier=tier,
                    system_prompt="You are a strict OpenHarmony C/C++ pre-submit security verifier. Reply ONLY in strict JSON.",
                    cached_prefix="",
                    messages=[{"role": "user", "content": prompt}],
                    worker_session=f"presubmit-{role}-{fid}-{pass_idx}",
                    pattern=f"presubmit_{role}",
                    repo=target.name,
                )
                parsed = extract_json_payload(resp.text) or {}
            except Exception as exc:  # noqa: BLE001
                logger.warning("[PRESUBMIT-GATE] Verification pass %s failed on %s: %s", role, fid, exc)
                # In endgame, fail closed on verifier error to protect last attempts; in alert mode, fall back cleanly
                if passes_required >= 2:
                    return {
                        "approved": False,
                        "verified_line": current_line,
                        "verified_confidence": 0.0,
                        "passes": pass_reports,
                        "reason": f"endgame_verifier_error: {exc}",
                    }
                return {
                    "approved": True,
                    "verified_line": current_line,
                    "verified_confidence": min_verified_conf,
                    "passes": pass_reports,
                    "reason": f"alert_verifier_error_bypass: {exc}",
                }

            approved = bool(parsed.get("approve"))
            try:
                v_conf = float(parsed.get("verified_confidence", min_verified_conf))
            except (TypeError, ValueError):
                v_conf = 0.0
            ev_refs = parsed.get("evidence_refs") if isinstance(parsed.get("evidence_refs"), list) else []
            verified_refs, broken_refs = observer.verify_evidence_refs(ev_refs, default_file=f_path)
            reason = str(parsed.get("reason") or "")

            # Optional sharper line refinement (bounded within ±35 lines and validated on disk)
            raw_vline = parsed.get("verified_line")
            if raw_vline is not None:
                try:
                    vl_int = int(raw_vline)
                except (TypeError, ValueError):
                    vl_int = current_line
                if vl_int != current_line and abs(vl_int - candidate_line) <= 35:
                    ok_vl, cal_vl, _ = observer.verify_trigger_line(f_path, vl_int, cwe_id=cwe_id)
                    if ok_vl:
                        current_line = cal_vl

            pass_reports.append(
                {
                    "pass": pass_idx,
                    "tier": tier,
                    "role": role,
                    "approve": approved,
                    "verified_line": current_line,
                    "verified_confidence": round(v_conf, 3),
                    "verified_refs": verified_refs,
                    "broken_refs": broken_refs,
                    "reason": reason[:200],
                }
            )

            if not approved:
                return {
                    "approved": False,
                    "verified_line": current_line,
                    "verified_confidence": v_conf,
                    "passes": pass_reports,
                    "reason": f"rejected_by_{role}: {reason}",
                }
            if v_conf < min_conf:
                return {
                    "approved": False,
                    "verified_line": current_line,
                    "verified_confidence": v_conf,
                    "passes": pass_reports,
                    "reason": f"confidence_below_{policy['tier']}_threshold ({v_conf:.2f} < {min_conf:.2f})",
                }
            if require_zero_broken and (broken_refs or verified_refs == 0):
                return {
                    "approved": False,
                    "verified_line": current_line,
                    "verified_confidence": v_conf,
                    "passes": pass_reports,
                    "reason": f"endgame_grounding_failed (verified_refs={verified_refs}, broken={broken_refs})",
                }
            min_verified_conf = min(min_verified_conf, v_conf) if pass_idx > 1 else v_conf

        return {
            "approved": True,
            "verified_line": current_line,
            "verified_confidence": round(min_verified_conf, 3),
            "passes": pass_reports,
            "reason": "approved",
        }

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
        """Complete unfinished L2 and/or L3 on an unlocked trackId (after L1 hit OR on partial-track resume)."""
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
            # Expand with paired PR Merge <-> Author (^2) commits, then fallback to evaluated_trace & semantic history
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

        l2_attempts_made = 0
        fresh_l2 = [
            sha
            for sha in l2_candidates
            if not self.db.has_submitted_answer(
                game_id=game_id,
                challenge_id=challenge_id,
                level=2,
                answer=sha,
                track_id=track_str,
            )
        ]
        if not l2_solved and fresh_l2:
            # L3 is strictly locked behind L2: never hold back the final attempt on an un-unlocked L3!
            l2_cap = self.cfg.platform.max_attempts_per_vuln
            used_live = _track_attempts_used(ch_state, track_str)
            used_local = self.db.count_challenge_submissions(
                game_id=game_id,
                challenge_id=challenge_id,
                track_id=track_str,
            )
            remaining_for_track = max(0, l2_cap - max(used_live, used_local))
            l2_budget = min(5, remaining_for_track)
            for sha_cand in fresh_l2[:l2_budget]:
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
                    )
                except SubmissionGuardError as l2_exc:
                    if "duplicate" in str(l2_exc).lower():
                        logger.info("Skipping already-submitted L2 candidate %s on %s", sha_cand[:12], track_str)
                        continue
                    raise
                l2_attempts_made += 1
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
            hard_cap_l3 = self.cfg.platform.max_attempts_per_vuln
            used_live_l3 = _track_attempts_used(ch_state, track_str) + l2_attempts_made
            used_local = self.db.count_challenge_submissions(
                game_id=game_id,
                challenge_id=challenge_id,
                track_id=track_str,
            )
            l3_budget = min(4, max(0, hard_cap_l3 - max(used_live_l3, used_local)))
            primary_cwe = str(finding.get("cwe_id") or "").strip().upper()
            orig_cwe = str(finding.get("_orig_cwe_id") or "").strip().upper()
            # Harvest CWE consensus from any sibling SURVIVED findings within ±6 lines in the same file
            sibling_cwes: list[str] = []
            f_path = str(finding["file_path"])
            f_line = int(finding["trigger_line"])
            for sib in self.db.list_findings(repo=str(finding["repo"]), falsify_verdict="SURVIVED"):
                if str(sib["file_path"]) == f_path and abs(int(sib["trigger_line"]) - f_line) <= 6:
                    sc = str(sib.get("cwe_id") or "").strip().upper()
                    if sc.startswith("CWE-") and sc not in sibling_cwes:
                        sibling_cwes.append(sc)

            raw_l3 = [c for c in [primary_cwe, orig_cwe, *sibling_cwes] if c]
            for base_c in list(raw_l3):
                raw_l3.extend(CWE_ADJACENT_FALLBACK.get(base_c, ()))
            dedup_l3: list[str] = []
            rejected_l3: list[str] = []
            for c in raw_l3:
                if not c or c in dedup_l3:
                    continue
                if self.db.has_submitted_answer(
                    game_id=game_id,
                    challenge_id=challenge_id,
                    level=3,
                    answer=c,
                    track_id=track_str,
                ):
                    if c not in rejected_l3:
                        rejected_l3.append(c)
                    continue
                dedup_l3.append(c)

            tried_l3 = 0
            idx = 0
            reclassified = False
            while tried_l3 < l3_budget:
                if idx >= len(dedup_l3):
                    if reclassified:
                        break
                    reclassified = True
                    extra_cwes = await self._reclassify_cwe_excluding(finding, rejected_l3)
                    for ec in extra_cwes:
                        if ec not in dedup_l3 and not self.db.has_submitted_answer(
                            game_id=game_id,
                            challenge_id=challenge_id,
                            level=3,
                            answer=ec,
                            track_id=track_str,
                        ):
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
                        if cwe_cand not in rejected_l3:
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
                if cwe_cand not in rejected_l3:
                    rejected_l3.append(cwe_cand)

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
        reuse_unsubmitted_first: bool,
        target_new_findings: int | None,
        reexplore_covered: bool,
        wave: int,
        total_waves: int,
        max_challenge_seconds: float | None = None,
    ) -> dict[str, Any]:
        challenge_state: dict[str, Any] | None = None
        had_unsolved_initially = True
        eff_max_l1 = max_l1_submissions
        wave_l1_cumulative_cap: int | None = None
        partial_submissions: list[dict[str, Any]] = []
        partial_hit_tracks: set[str] = set()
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
            tracks_list = [
                t for t in (challenge_state.get("tracks") or []) if isinstance(t, dict) and t.get("isEnabled", True) is not False
            ]
            had_unsolved_initially = _count_unsolved_tracks(challenge_state) > 0
            hard_cap = self.cfg.platform.max_attempts_per_vuln
            num_tracks = max(1, len(tracks_list))
            sc = challenge_state.get("submissionControl") if isinstance(challenge_state.get("submissionControl"), dict) else {}
            sc_total = sc.get("challengeTotalTeam") if isinstance(sc.get("challengeTotalTeam"), dict) else {}
            live_challenge_limit = (
                int(sc_total["limit"])
                if (sc_total.get("limit") is not None and not sc_total.get("unlimited"))
                else (hard_cap * num_tracks)
            )
            # Progressive multi-wave L1 pacing: reserve ammo across waves (e.g. 5 -> 8 -> 10 on 3-wave single-track),
            # while ALWAYS unlocking the full challenge limit on the final wave (or single-wave run) so 0 attempts go wasted!
            if num_tracks == 1:
                if total_waves >= 3 and wave == 1:
                    wave_l1_cumulative_cap = min(live_challenge_limit, max(1, round(live_challenge_limit * 0.5)))
                elif total_waves >= 3 and wave == 2:
                    wave_l1_cumulative_cap = min(live_challenge_limit, max(1, round(live_challenge_limit * 0.8)))
                elif total_waves == 2 and wave == 1:
                    wave_l1_cumulative_cap = min(live_challenge_limit, max(1, round(live_challenge_limit * 0.6)))
                else:
                    wave_l1_cumulative_cap = live_challenge_limit
                already_l1 = self.db.count_challenge_submissions(game_id=game_id, challenge_id=challenge_id, level=1)
                eff_max_l1 = min(max_l1_submissions, max(0, wave_l1_cumulative_cap - already_l1))
            else:
                if total_waves >= 3 and wave == 1:
                    wave_l1_cumulative_cap = min(live_challenge_limit, max(4, round(live_challenge_limit * 0.4)))
                elif total_waves >= 3 and wave == 2:
                    wave_l1_cumulative_cap = min(live_challenge_limit, max(7, round(live_challenge_limit * 0.7)))
                else:
                    wave_l1_cumulative_cap = live_challenge_limit
                already_l1 = self.db.count_challenge_submissions(game_id=game_id, challenge_id=challenge_id, level=1)
                eff_max_l1 = max(0, wave_l1_cumulative_cap - already_l1)

            # Resume any already-unlocked track (L1=Solved, L2 or L3 still Unsolved) BEFORE auditing more nodes!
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
                        "advisory_cves": [],
                        "submitted_candidates": len(partial_submissions),
                        "hit_tracks": sorted(partial_hit_tracks),
                        "submissions": partial_submissions,
                    }

        def _load_unsubmitted_survived() -> list[dict[str, Any]]:
            rows = self.db.list_findings(repo=target.name, falsify_verdict="SURVIVED")
            if target.subdir:
                prefix = target.subdir.replace("\\", "/").strip("/") + "/"
                rows = [f for f in rows if str(f["file_path"]).startswith(prefix)]
            if not dry_run:
                min_conf = float(self.cfg.platform.min_submit_confidence or 0.0)
                if min_conf > 0.0:
                    rows = [f for f in rows if float(f.get("confidence") or 0.0) >= min_conf]
                rows = [
                    f
                    for f in rows
                    if not (isinstance(f.get("capability_edge"), dict) and f["capability_edge"].get("_presubmit_rejected"))
                ]
                rows = filter_unsubmitted_locations(rows, line_tolerance=5)
                filtered: list[dict[str, Any]] = []
                for f in rows:
                    ans = _format_l1_path(target, str(f["file_path"]), int(f["trigger_line"]))
                    if self.db.has_submitted_answer(
                        game_id=game_id,
                        challenge_id=challenge_id,
                        level=1,
                        answer=ans,
                    ):
                        continue
                    if self.db.has_nearby_l1_submission(
                        game_id=game_id,
                        challenge_id=challenge_id,
                        answer=ans,
                        reject_tolerance=5,
                        accepted_tolerance=15,
                    ):
                        continue
                    filtered.append(f)
                rows = filtered
            return rows

        # Load local OpenHarmony public security bulletins strictly for POST-AUDIT ranking & CWE calibration
        # (A/B proved injecting bulletin cues into LLM prompts causes confirmation-bias FP floods; post-audit calibration hits #1/#1/#3!)
        repo_advisories: list[AdvisoryRecord] = []
        adv_mirror = AdvisoryMirror.from_env_or_path(self.cfg.resolve_advisory_mirror_root())
        if adv_mirror is not None:
            repo_advisories = adv_mirror.for_repo_and_baseline(
                target.name,
                release_tag=self.cfg.release_tag,
                limit=8,
            )

        # On cooldown-requeued retries, drain already-audited unsubmitted candidates before burning LLM budget again
        preexisting_unsubmitted = _load_unsubmitted_survived() if (reuse_unsubmitted_first and not dry_run) else []
        skip_reaudit = bool(preexisting_unsubmitted)
        mapped_nodes = [] if skip_reaudit else self.cartographer.map_repository(target)

        # Fast onsite mode with LAZY L2 bisect: skip expensive git bisect until a finding's L1 hits a real Track!
        if max_nodes == 0 or skip_reaudit:
            audit_summary = {
                "mode": "onsite",
                "processed_nodes": 0,
                "batch_screened_clean": 0,
                "confirmed_findings": 0,
                "variant_nodes_audited": 0,
                "variant_confirmed": 0,
                "reused_unsubmitted": len(preexisting_unsubmitted),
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
                subdir_filter=target.subdir,
                max_nodes=max_nodes,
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

        raw_survived = preexisting_unsubmitted if skip_reaudit else _load_unsubmitted_survived()

        survived = (
            rank_onsite_candidates(
                raw_survived,
                max_per_cluster=2,
                max_total=eff_max_l1,
                repo_advisories=repo_advisories,
            )
            if eff_max_l1 > 0
            else []
        )
        submissions: list[dict[str, Any]] = list(partial_submissions)
        hit_tracks: set[str] = set(partial_hit_tracks)
        hit_locs: list[tuple[str, int]] = []
        tried_locs: list[tuple[str, int]] = []

        base_min_conf = float(self.cfg.platform.min_submit_confidence or 0.0)
        for rank_idx, finding in enumerate(survived):
            fid = finding["finding_id"]
            f_path = str(finding["file_path"])
            f_line = int(finding["trigger_line"])
            f_conf = float(finding.get("confidence") or 0.0)
            if any(hf == f_path and abs(hl - f_line) <= 15 for hf, hl in hit_locs):
                continue
            if not dry_run and any(tf == f_path and abs(tl - f_line) <= 5 for tf, tl in tried_locs):
                continue
            alt_lines = self._collect_alt_l1_lines(target, finding, f_line)
            l1_answer = _format_l1_path(target, f_path, f_line)
            track_report: dict[str, Any] = {
                "finding_id": fid,
                "onsite_score": finding.get("_onsite_score"),
                "l1": l1_answer,
                "alt_l1_candidates": [_format_l1_path(target, f_path, aln) for aln in alt_lines],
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

                # Adaptive Wrong-Attempt Verification Gate: escalate strictness as wrong L1s accumulate
                wrong_l1 = _count_challenge_l1_wrongs(
                    self.db,
                    game_id=game_id,
                    challenge_id=challenge_id,
                    challenge_state=live_ch,
                )
                gate_policy = _adaptive_verification_policy(wrong_l1, base_min_conf)
                track_report["adaptive_gate"] = {
                    "tier": gate_policy["tier"],
                    "wrong_l1": gate_policy["wrong_l1"],
                    "min_confidence": gate_policy["min_confidence"],
                    "verify_passes": gate_policy["verify_passes"],
                }

                if not dry_run:
                    if f_conf < float(gate_policy["min_confidence"]):
                        track_report["skipped_by_adaptive_gate"] = (
                            f"{gate_policy['tier']} gate: conf={f_conf:.2f} < {gate_policy['min_confidence']:.2f} "
                            f"(wrong_l1={wrong_l1})"
                        )
                        submissions.append(track_report)
                        continue
                    if int(gate_policy["verify_passes"]) > 0:
                        v_res = await self._presubmit_verify_l1_candidate(
                            target=target,
                            finding=finding,
                            candidate_line=f_line,
                            game_id=game_id,
                            challenge_id=challenge_id,
                            policy=gate_policy,
                            is_alt_anchor=False,
                        )
                        track_report["presubmit_verification"] = v_res
                        if not v_res.get("approved"):
                            self.db.mark_finding_presubmit_rejected(fid, str(v_res.get("reason") or "rejected"))
                            track_report["skipped_by_adaptive_gate"] = str(v_res.get("reason") or "presubmit_rejected")
                            logger.info(
                                "[ADAPTIVE-GATE][%s] Blocked %s (%s): %s",
                                gate_policy["tier"],
                                fid,
                                l1_answer,
                                v_res.get("reason"),
                            )
                            submissions.append(track_report)
                            continue
                        refined_ln = int(v_res.get("verified_line") or f_line)
                        if refined_ln != f_line:
                            refined_ans = _format_l1_path(target, f_path, refined_ln)
                            already_near = any(tf == f_path and abs(tl - refined_ln) <= 5 for tf, tl in tried_locs) or (
                                self.db.has_nearby_l1_submission(
                                    game_id=game_id,
                                    challenge_id=challenge_id,
                                    answer=refined_ans,
                                    reject_tolerance=5,
                                    accepted_tolerance=15,
                                )
                            )
                            if not already_near:
                                logger.info(
                                    "[ADAPTIVE-GATE] Refined L1 line for %s: %d -> %d",
                                    fid,
                                    f_line,
                                    refined_ln,
                                )
                                f_line = refined_ln
                                l1_answer = refined_ans
                                track_report["l1"] = l1_answer

                r1 = await self._submit_with_cooldown_retry(
                    game_id=game_id,
                    challenge_id=challenge_id,
                    finding_id=fid,
                    level=1,
                    answer=l1_answer,
                    dry_run=dry_run,
                    allow_cooldown=(allow_cooldown and not defer_on_cooldown),
                    max_l1_cap_override=wave_l1_cumulative_cap,
                )
                tried_locs.append((f_path, f_line))
                track_report["results"].append({"level": 1, "answer": l1_answer, "response": r1})

                if not dry_run:
                    if r1.get("banDetected"):
                        track_report["blocked_reason"] = "Ban indicator detected on Level 1; halting challenge."
                        submissions.append(track_report)
                        break
                    st1 = _extract_status_label(r1)
                    active_track = r1.get("trackId") or r1.get("activeTrackId") or r1.get("resolvedTrackId")

                    # Top-2 High-Confidence Anchor Dual-Shot: if primary sink line was rejected, try at most 1
                    # distinct in-function semantic origin/patch anchor (e.g. path concat line 593 vs open() line 608).
                    if (
                        (st1 not in {"Accepted", "FlagSubmitted"} or not active_track)
                        and rank_idx < 2
                        and f_conf >= 0.80
                        and alt_lines
                    ):
                        chosen_alt: int | None = None
                        for cand_ln in alt_lines:
                            if abs(cand_ln - f_line) <= 5:
                                continue
                            if any(tf == f_path and abs(tl - cand_ln) <= 5 for tf, tl in tried_locs):
                                continue
                            cand_ans = _format_l1_path(target, f_path, cand_ln)
                            if self.db.has_submitted_answer(
                                game_id=game_id, challenge_id=challenge_id, level=1, answer=cand_ans
                            ):
                                continue
                            if self.db.has_nearby_l1_submission(
                                game_id=game_id,
                                challenge_id=challenge_id,
                                answer=cand_ans,
                                reject_tolerance=5,
                                accepted_tolerance=15,
                            ):
                                continue
                            chosen_alt = cand_ln
                            break

                        if chosen_alt is not None:
                            live_after = await self.platform.get_challenge_status(game_id, challenge_id)
                            wrong_after = _count_challenge_l1_wrongs(
                                self.db,
                                game_id=game_id,
                                challenge_id=challenge_id,
                                challenge_state=live_after,
                            )
                            alt_policy = _adaptive_verification_policy(wrong_after, base_min_conf)
                            alt_approved = True
                            if int(alt_policy["verify_passes"]) > 0:
                                alt_vres = await self._presubmit_verify_l1_candidate(
                                    target=target,
                                    finding=finding,
                                    candidate_line=chosen_alt,
                                    game_id=game_id,
                                    challenge_id=challenge_id,
                                    policy=alt_policy,
                                    is_alt_anchor=True,
                                )
                                track_report["alt_l1_verification"] = alt_vres
                                alt_approved = bool(alt_vres.get("approved"))
                                if alt_approved and alt_vres.get("verified_line"):
                                    chosen_alt = int(alt_vres["verified_line"])

                            if alt_approved and abs(chosen_alt - f_line) > 5:
                                alt_answer = _format_l1_path(target, f_path, chosen_alt)
                                logger.info(
                                    "[DUAL-SHOT] Primary L1 %s rejected on #%d (rank #%d, conf=%.2f); "
                                    "retrying same-function anchor %s",
                                    l1_answer,
                                    challenge_id,
                                    rank_idx + 1,
                                    f_conf,
                                    alt_answer,
                                )
                                r1_alt = await self._submit_with_cooldown_retry(
                                    game_id=game_id,
                                    challenge_id=challenge_id,
                                    finding_id=fid,
                                    level=1,
                                    answer=alt_answer,
                                    dry_run=dry_run,
                                    allow_cooldown=(allow_cooldown and not defer_on_cooldown),
                                    max_l1_cap_override=wave_l1_cumulative_cap,
                                )
                                tried_locs.append((f_path, chosen_alt))
                                track_report["results"].append(
                                    {"level": 1, "answer": alt_answer, "dual_shot_anchor": True, "response": r1_alt}
                                )
                                if r1_alt.get("banDetected"):
                                    track_report["blocked_reason"] = (
                                        "Ban indicator detected on Level 1 dual-shot anchor; halting challenge."
                                    )
                                    submissions.append(track_report)
                                    break
                                st_alt = _extract_status_label(r1_alt)
                                tr_alt = (
                                    r1_alt.get("trackId")
                                    or r1_alt.get("activeTrackId")
                                    or r1_alt.get("resolvedTrackId")
                                )
                                if st_alt in {"Accepted", "FlagSubmitted"} and tr_alt:
                                    r1 = r1_alt
                                    st1 = st_alt
                                    active_track = tr_alt
                                    f_line = chosen_alt
                                    l1_answer = alt_answer
                                    track_report["l1"] = alt_answer
                                    finding = dict(finding)
                                    finding["trigger_line"] = chosen_alt

                    if st1 not in {"Accepted", "FlagSubmitted"} or not active_track:
                        track_report["halted_after_l1"] = f"L1 status={st1!r}, trackId={active_track!r}"
                        submissions.append(track_report)
                        continue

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
                        track_report["results"].append(
                            {
                                "level": 2,
                                "response": {
                                    "dry_run": True,
                                    "validated_commit": self.platform.validate_level2(str(finding["intro_commit"])),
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
                err_scope = str(getattr(exc, "scope", "") or "").lower()
                is_cooldown = (err_scope == "cooldown") or ("cooldown" in err_low)
                if not dry_run and defer_on_cooldown and is_cooldown:
                    until_ts = getattr(exc, "resets_at", None)
                    if until_ts is None:
                        live_cd = await self.platform.get_challenge_status(game_id, challenge_id)
                        cd_obj = live_cd.get("cooldown") if isinstance(live_cd.get("cooldown"), dict) else {}
                        until_ts = _parse_timestamp_epoch(cd_obj.get("cooldownUntil")) or (time.time() + 60.0)
                    raise CooldownDeferredError(str(exc), ready_at=float(until_ts) + 2.0) from exc
                if not dry_run and allow_cooldown and is_cooldown and "exceeds safety cap" not in err_low:
                    await self._wait_for_cooldown_if_needed(game_id, challenge_id)
                    track_report["blocked_reason"] = f"Cooldown encountered (waited & continued): {exc}"
                    submissions.append(track_report)
                    continue
                track_report["blocked_reason"] = str(exc)
                submissions.append(track_report)
                if (
                    is_cooldown
                    or "locked" in err_low
                    or "quota exceeded" in err_low
                    or err_scope in {"challengetotalteam", "challengedailyteam", "gamedailyteam"}
                ):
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
            "advisory_cves": [r.cve_id for r in repo_advisories],
            "submitted_candidates": len(submissions),
            "hit_tracks": sorted(hit_tracks),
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
        parallel_challenges: int = 1,
    ) -> dict[str, Any]:
        """Zero-human full-contest onsite runner: pulls all challenges, sorts fastest-first, requeues cooldowns."""
        t0 = time.perf_counter()
        results: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        total_waves = max(1, int(max_waves))
        max_par = max(1, int(parallel_challenges))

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

            # Repo-exclusive parallel challenge workers sharing the global VOIModelRouter semaphore
            in_flight_repos: set[str] = set()
            active_workers = 0
            wake_event = asyncio.Event()
            worker_slots = min(max_par, len(pending))

            async def _challenge_worker() -> None:
                nonlocal active_workers
                while True:
                    if not pending:
                        return
                    now = time.time()
                    ready_idx = next(
                        (
                            i
                            for i, item in enumerate(pending)
                            if item[0] <= now and item[5].name not in in_flight_repos
                        ),
                        None,
                    )
                    if ready_idx is None:
                        # Check whether another worker is running a challenge (repo collision or waiting on cooldown)
                        if active_workers > 0:
                            wake_event.clear()
                            next_ready = min(item[0] for item in pending)
                            timeout_s = max(0.5, min(15.0, next_ready - now)) if next_ready > now else 5.0
                            try:
                                await asyncio.wait_for(wake_event.wait(), timeout=timeout_s)
                            except asyncio.TimeoutError:
                                pass
                            continue

                        # No challenge is active; any remaining item with item[0] <= now should be runnable immediately
                        if any(item[0] <= now for item in pending):
                            continue

                        if not allow_cooldown:
                            for _, _, _, cid_s, ch_s, _ in pending:
                                skipped.append(
                                    {"challenge_id": cid_s, "title": ch_s.get("title"), "reason": "Cooldown active"}
                                )
                            pending.clear()
                            wake_event.set()
                            return

                        pending.sort(key=lambda item: item[0])
                        wait_s = max(1.0, pending[0][0] - now)
                        if wait_s > 1800.0:
                            for _, _, _, cid_s, ch_s, _ in pending:
                                skipped.append(
                                    {
                                        "challenge_id": cid_s,
                                        "title": ch_s.get("title"),
                                        "reason": f"Cooldown {int(wait_s)}s exceeds safety cap (1800s)",
                                    }
                                )
                            pending.clear()
                            wake_event.set()
                            return
                        logger.info(
                            "[compete-all] All %d remaining challenge(s) cooling down; sleeping %.0fs for #%d...",
                            len(pending),
                            wait_s,
                            pending[0][3],
                        )
                        await asyncio.sleep(min(30.0, wait_s))
                        continue

                    _, neg_roi, size_est, cid, ch, target = pending.pop(ready_idx)
                    in_flight_repos.add(target.name)
                    active_workers += 1
                    logger.info(
                        "[compete-all][wave %d/%d] Starting challenge #%d %s (%s, files=%d, roi=%.3f, active=%d/%d)",
                        wave,
                        total_waves,
                        cid,
                        ch.get("title"),
                        target.archetype,
                        size_est,
                        -neg_roi,
                        active_workers,
                        worker_slots,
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
                            reuse_unsubmitted_first=(deferred_retries.get(cid, 0) > 0),
                            reexplore_covered=(wave >= 2),
                            wave=wave,
                            total_waves=total_waves,
                            max_challenge_seconds=600.0 if wave == 1 else 480.0,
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
                    finally:
                        in_flight_repos.discard(target.name)
                        active_workers -= 1
                        wake_event.set()

            await asyncio.gather(*(_challenge_worker() for _ in range(worker_slots)))

        return {
            "game_id": game_id,
            "dry_run": dry_run,
            "waves_configured": total_waves,
            "parallel_challenges": max_par,
            "total_elapsed_seconds": round(time.perf_counter() - t0, 2),
            "challenges_processed": len(results),
            "challenges_skipped": len(skipped),
            "total_spend_usd": round(self.db.get_total_spend_usd(), 4),
            "results": results,
            "skipped": skipped,
        }
