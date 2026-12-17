"""Local OpenHarmony security advisory mirror parser for 0day dedup & Nday calibration.

Parses a local clone of `https://gitcode.com/openharmony/security.git` (Chinese and English
Markdown security bulletins, plus optional JSON advisory feeds):
1. **0day deduplication gate** (post-audit): checks whether a candidate overlaps an already-disclosed
   OpenHarmony CVE/advisory before consuming a scarce Finals 0day submission slot.
2. **Nday soft-prior ranking & CWE calibration**: matches public bulletins affecting `(repo, release_tag)`
   to boost aligned defect classes in `rank_onsite_candidates` and calibrate sibling CWE labels
   (e.g., `CWE-121` -> canonical `CWE-787` for an out-of-bounds write bulletin) with zero degradation
   when no public bulletin exists for a repo.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CWE_RE = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)
PR_URL_RE = re.compile(
    r"https?://(?:gitcode|gitee|github)\.com/openharmony(?:-tpc)?/([A-Za-z0-9_.-]+)/(?:pulls?|merge_requests|commit)/([A-Za-z0-9_-]+)",
    re.IGNORECASE,
)
REPO_TOKEN_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+){1,5})\b")
MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
VERSION_NUM_RE = re.compile(r"(?:OpenHarmony[-_\s]*[vV]?)?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)

# Maps bilingual OpenHarmony security bulletin description phrases -> (primary canonical CWE, CWE family)
DEFECT_PHRASE_TO_CWE: tuple[tuple[re.Pattern[str], tuple[str, ...]], ...] = (
    (
        re.compile(
            r"越界写|堆溢出|缓冲区溢出|out[- ]of[- ]bounds\s+write|heap[- ]buffer[- ]overflow|buffer\s+overflow",
            re.I,
        ),
        ("CWE-787", "CWE-119", "CWE-120", "CWE-121", "CWE-122"),
    ),
    (
        re.compile(r"栈缓冲区溢出|栈溢出|stack[- ]buffer[- ]overflow", re.I),
        ("CWE-121", "CWE-787", "CWE-119", "CWE-120"),
    ),
    (
        re.compile(r"越界读|越界访问|out[- ]of[- ]bounds\s+read", re.I),
        ("CWE-125", "CWE-119"),
    ),
    (
        re.compile(r"空指针|null\s+pointer|nullptr", re.I),
        ("CWE-476",),
    ),
    (
        re.compile(r"TOCTOU|检查时间与使用时间|time[- ]of[- ]check", re.I),
        ("CWE-367", "CWE-362"),
    ),
    (
        re.compile(r"条件竞争|竞态|race\s+condition|并发", re.I),
        ("CWE-362", "CWE-367", "CWE-667"),
    ),
    (
        re.compile(r"释放后使用|释放后重用|悬空指针|use[- ]after[- ]free|\buaf\b", re.I),
        ("CWE-416",),
    ),
    (
        re.compile(r"双重释放|重复释放|double[- ]free", re.I),
        ("CWE-415",),
    ),
    (
        re.compile(r"整数下溢|无符号下溢|integer\s+underflow", re.I),
        ("CWE-191", "CWE-190"),
    ),
    (
        re.compile(r"整数溢出|截断|integer\s+(?:overflow|truncation)", re.I),
        ("CWE-190", "CWE-191", "CWE-197", "CWE-681"),
    ),
    (
        re.compile(r"类型混淆|type\s+confusion", re.I),
        ("CWE-843", "CWE-704"),
    ),
    (
        re.compile(r"无限递归|栈耗尽|uncontrolled\s+recursion|stack\s+exhaustion", re.I),
        ("CWE-674", "CWE-835"),
    ),
    (
        re.compile(r"无限循环|死循环|infinite\s+loop", re.I),
        ("CWE-835", "CWE-674"),
    ),
    (
        re.compile(r"未初始化|uninitialized", re.I),
        ("CWE-457", "CWE-908"),
    ),
    (
        re.compile(
            r"权限绕过|越权|鉴权缺失|权限校验|访问控制|权限管控|不正确的权限|missing\s+(?:authorization|permission)|privilege\s+escalation|improper\s+access\s+control",
            re.I,
        ),
        ("CWE-862", "CWE-863", "CWE-284", "CWE-285", "CWE-269", "CWE-276"),
    ),
    (
        re.compile(r"不安全默认权限|默认权限|insecure\s+default\s+permissions", re.I),
        ("CWE-276", "CWE-732"),
    ),
    (
        re.compile(r"不当输入验证|输入校验|参数校验|输入验证|improper\s+input\s+validation", re.I),
        ("CWE-20",),
    ),
    (
        re.compile(r"路径遍历|路径穿越|目录穿越|path\s+traversal", re.I),
        ("CWE-22",),
    ),
    (
        re.compile(r"除零|divide\s+by\s+zero", re.I),
        ("CWE-369",),
    ),
    (
        re.compile(r"信息泄露|敏感信息|information\s+(?:disclosure|exposure)", re.I),
        ("CWE-200",),
    ),
    (
        re.compile(r"内存泄漏|内存泄露|资源泄漏|资源泄露|文件描述符泄漏|memory\s+leak|resource\s+leak", re.I),
        ("CWE-401", "CWE-775", "CWE-772"),
    ),
    (
        re.compile(r"命令注入|代码注入|command\s+injection", re.I),
        ("CWE-78", "CWE-77"),
    ),
)

NON_REPO_TOKENS: frozenset[str] = frozenset(
    {
        "openharmony_security",
        "security_bulletin",
        "release_notes",
        "pull_request",
        "merge_requests",
        "null_pointer",
        "buffer_overflow",
        "use_after",
        "out_of",
        "third_party",
    }
)


@dataclass(slots=True)
class AdvisoryRecord:
    cve_id: str
    title: str
    repos: tuple[str, ...]
    cwe_ids: tuple[str, ...]
    pr_urls: tuple[str, ...]
    affected_versions: str
    source_file: str
    raw_excerpt: str = ""
    primary_cwe: str | None = None
    impact: str = ""
    cvss: float | None = None
    versions: tuple[str, ...] = ()


@dataclass(slots=True)
class AdvisoryMatch:
    record: AdvisoryRecord
    score: float
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.record.cve_id,
            "title": self.record.title,
            "repos": list(self.record.repos),
            "primary_cwe": self.record.primary_cwe,
            "cwe_ids": list(self.record.cwe_ids),
            "affected_versions": self.record.affected_versions,
            "pr_urls": list(self.record.pr_urls),
            "source_file": self.record.source_file,
            "score": round(self.score, 3),
            "reasons": self.reasons,
        }


def _infer_cwes_with_primary(text: str) -> tuple[str | None, tuple[str, ...]]:
    """Infer `(primary_cwe, all_family_cwes)` strictly from defect description/title text."""
    explicit = [f"CWE-{m.group(1)}" for m in CWE_RE.finditer(text)]
    primary: str | None = explicit[0] if explicit else None
    found: set[str] = set(explicit)
    for pat, cwes in DEFECT_PHRASE_TO_CWE:
        if pat.search(text):
            if primary is None:
                primary = cwes[0]
            found.update(cwes)
    return primary, tuple(sorted(found))


def _infer_cwes(text: str) -> tuple[str, ...]:
    _, all_cwes = _infer_cwes_with_primary(text)
    return all_cwes


def _infer_repos(text: str) -> tuple[str, ...]:
    repos: set[str] = set()
    for m in PR_URL_RE.finditer(text):
        repos.add(m.group(1).lower())
    for m in REPO_TOKEN_RE.finditer(text):
        tok = m.group(1).lower()
        if tok in NON_REPO_TOKENS or len(tok) < 5:
            continue
        if "_" in tok and not tok.startswith(("cve_", "cwe_", "http_", "https_", "cvss_")):
            repos.add(tok)
    return tuple(sorted(repos))


def _extract_pr_urls(text: str) -> tuple[str, ...]:
    urls: set[str] = set()
    for m in PR_URL_RE.finditer(text):
        urls.add(m.group(0))
    for _, url in MD_LINK_RE.findall(text):
        if any(seg in url for seg in ("/pulls/", "/pull/", "/merge_requests/", "/commit/")):
            urls.add(url.strip())
    return tuple(sorted(urls))


def _extract_version_tokens(text: str) -> tuple[str, ...]:
    """Normalize release strings like `OpenHarmony-v6.0-Release<br/>OpenHarmony-v5.0.3-Release` -> `('5.0.3', '6.0')`."""
    if not text:
        return ()
    cleaned = re.sub(r"<br\s*/?>", " ", text, flags=re.I)
    found: set[str] = set()
    for m in re.finditer(r"OpenHarmony[-_\s]*[vV]?(\d+\.\d+(?:\.\d+)?)", cleaned, re.I):
        found.add(m.group(1))
    if not found:
        for m in re.finditer(r"\b[vV]?(\d+\.\d+(?:\.\d+)?)(?:[-_\s]*Release)?\b", cleaned, re.I):
            # Ignore CVSS scores like `5.5` when parsing standalone release_tag strings
            val = m.group(1)
            if val.startswith(("3.", "4.", "5.", "6.", "7.", "8.", "9.")):
                found.add(val)
    return tuple(sorted(found))


def _version_matches(record_versions: tuple[str, ...], target_version: str) -> bool:
    """Return True if `target_version` (e.g. '6.0' or '6.0.0') overlaps `record_versions`."""
    if not record_versions or not target_version:
        return False
    t_parts = target_version.split(".")
    t_mm = ".".join(t_parts[:2])
    for rv in record_versions:
        r_parts = rv.split(".")
        r_mm = ".".join(r_parts[:2])
        if rv == target_version or r_mm == t_mm:
            return True
    return False


def _classify_header_cols(header_cells: list[str]) -> dict[str, int]:
    """Map Markdown security bulletin table header names -> column indices."""
    col_map: dict[str, int] = {}
    for idx, raw in enumerate(header_cells):
        h = raw.strip().lower()
        if "cve" in h:
            col_map["cve"] = idx
        elif any(k in h for k in ("漏洞描述", "漏洞名称", "description", "summary", "title")):
            col_map["desc"] = idx
        elif any(k in h for k in ("漏洞影响", "impact")):
            col_map["impact"] = idx
        elif any(k in h for k in ("cvss", "基础得分", "得分", "score")):
            col_map["cvss"] = idx
        elif any(k in h for k in ("受影响的版本", "受影响的openharmony版本", "affected version", "affected openharmony")):
            col_map["versions"] = idx
        elif any(k in h for k in ("受影响的仓库", "受影响仓库", "repository", "repo", "component")):
            col_map["repo"] = idx
        elif any(k in h for k in ("修复链接", "修复", "patch", "link", "pr")):
            col_map["pr"] = idx
    return col_map


def _parse_markdown_bulletin(md_path: Path, root: Path) -> list[AdvisoryRecord]:
    text = md_path.read_text(encoding="utf-8", errors="replace")
    rel = md_path.relative_to(root).as_posix()
    records: list[AdvisoryRecord] = []
    seen_keys: set[tuple[str, str]] = set()

    # Pattern 1: Header-aware Markdown table rows containing CVE-YYYY-NNNN
    current_col_map: dict[str, int] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if "|" not in stripped:
            if stripped.startswith("#"):
                current_col_map = {}
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if all(re.fullmatch(r":?-{2,}:?", c.replace(" ", "")) or not c for c in cells):
            continue
        # Detect table header row
        if any("cve" in c.lower() for c in cells) and not CVE_RE.search(stripped):
            current_col_map = _classify_header_cols(cells)
            continue

        if "CVE-" not in stripped.upper():
            continue
        cves = [c.upper() for c in CVE_RE.findall(stripped)]
        if not cves:
            continue

        def _cell(key: str) -> str:
            idx = current_col_map.get(key)
            if idx is not None and 0 <= idx < len(cells):
                return cells[idx]
            return ""

        desc_cell = _cell("desc")
        impact_cell = _cell("impact")
        ver_cell = _cell("versions")
        repo_cell = _cell("repo")
        pr_cell = _cell("pr")
        cvss_cell = _cell("cvss")
        joined = " | ".join(cells)

        # Fallback heuristics when table has no recognized header row
        if not desc_cell:
            desc_cands = [
                c
                for c in cells
                if len(c) >= 6
                and not CVE_RE.fullmatch(c)
                and "http://" not in c.lower()
                and "https://" not in c.lower()
                and not c.lower().startswith("openharmony")
            ]
            desc_cell = desc_cands[0] if desc_cands else joined[:220]
        if not ver_cell:
            for c in cells:
                if "openharmony" in c.lower():
                    ver_cell = c
                    break
        if not pr_cell:
            pr_cell = joined

        # Extract repos from explicit repo column + PR URLs + description
        repos_set: set[str] = set()
        if repo_cell:
            for tok in re.split(r"[\s,;/<>]+", re.sub(r"<br\s*/?>", " ", repo_cell, flags=re.I)):
                clean_tok = tok.strip("`*'\"()[]").lower()
                if clean_tok and "_" in clean_tok and clean_tok not in NON_REPO_TOKENS:
                    repos_set.add(clean_tok)
        repos_set.update(_infer_repos(f"{desc_cell} {pr_cell}"))
        repos = tuple(sorted(repos_set))

        # Infer CWE strictly from defect description (NOT impact column, avoiding false CWE-200 on race/OOB bugs)
        primary_cwe, cwes = _infer_cwes_with_primary(desc_cell)
        prs = _extract_pr_urls(pr_cell)
        affected_clean = re.sub(r"<br\s*/?>", ", ", ver_cell, flags=re.I).strip()
        versions = _extract_version_tokens(ver_cell)
        cvss_val: float | None = None
        if cvss_cell:
            m_cvss = re.search(r"\d+(?:\.\d+)?", cvss_cell)
            if m_cvss:
                try:
                    cvss_val = float(m_cvss.group(0))
                except ValueError:
                    cvss_val = None

        for cve in cves:
            key = (cve, rel)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            records.append(
                AdvisoryRecord(
                    cve_id=cve,
                    title=desc_cell[:220],
                    repos=repos,
                    cwe_ids=cwes,
                    pr_urls=prs,
                    affected_versions=affected_clean[:220],
                    source_file=rel,
                    raw_excerpt=joined[:360],
                    primary_cwe=primary_cwe,
                    impact=impact_cell[:220],
                    cvss=cvss_val,
                    versions=versions,
                )
            )

    # Pattern 2: Heading-delimited CVE sections (`### CVE-2026-xxxxx ...`)
    sec_splits = re.split(r"(?m)^(#{2,5}\s+[^\n]*CVE-\d{4}-\d{4,7}[^\n]*)$", text, flags=re.IGNORECASE)
    if len(sec_splits) >= 3:
        for i in range(1, len(sec_splits), 2):
            header = sec_splits[i].strip()
            body = sec_splits[i + 1][:1600] if i + 1 < len(sec_splits) else ""
            block = f"{header}\n{body}"
            cves = [c.upper() for c in CVE_RE.findall(header)]
            if not cves:
                continue
            repos = _infer_repos(block)
            primary_cwe, cwes = _infer_cwes_with_primary(block)
            prs = _extract_pr_urls(block)
            title = re.sub(r"^#+\s*", "", header).strip()[:220]
            ver_match = re.search(r"OpenHarmony[-_\s]*[vV]?\d+\.\d+[^\n]*", block)
            affected = ver_match.group(0).strip() if ver_match else ""
            versions = _extract_version_tokens(affected)
            for cve in cves:
                key = (cve, rel)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                records.append(
                    AdvisoryRecord(
                        cve_id=cve,
                        title=title,
                        repos=repos,
                        cwe_ids=cwes,
                        pr_urls=prs,
                        affected_versions=affected[:220],
                        source_file=rel,
                        raw_excerpt=block[:360],
                        primary_cwe=primary_cwe,
                        versions=versions,
                    )
                )

    return records


def _parse_json_advisories(json_path: Path, root: Path) -> list[AdvisoryRecord]:
    try:
        raw = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    items = raw if isinstance(raw, list) else (raw.get("advisories") if isinstance(raw, dict) else [])
    if not isinstance(items, list):
        return []
    rel = json_path.relative_to(root).as_posix()
    out: list[AdvisoryRecord] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cve_id") or item.get("cve") or "").upper().strip()
        if not cve:
            continue
        title = str(item.get("title") or item.get("summary") or "")
        repos = tuple(sorted({str(r).lower() for r in (item.get("repos") or [item.get("repo")]) if r}))
        inferred_primary, inferred_all = _infer_cwes_with_primary(title)
        explicit_cwes = [str(c).upper() for c in (item.get("cwe_ids") or [item.get("cwe_id")]) if c]
        primary_cwe = explicit_cwes[0] if explicit_cwes else inferred_primary
        cwes = tuple(sorted(set(explicit_cwes) | set(inferred_all)))
        prs = tuple(str(u) for u in (item.get("pr_urls") or []) if u)
        aff = str(item.get("affected_versions") or "")
        out.append(
            AdvisoryRecord(
                cve_id=cve,
                title=title[:220],
                repos=repos,
                cwe_ids=cwes,
                pr_urls=prs,
                affected_versions=aff,
                source_file=rel,
                raw_excerpt=title[:360],
                primary_cwe=primary_cwe,
                impact=str(item.get("impact") or ""),
                versions=_extract_version_tokens(aff),
            )
        )
    return out


def calibrate_finding_with_advisories(
    finding: dict[str, Any],
    repo_advisories: list[AdvisoryRecord],
) -> tuple[float, str | None, str | None]:
    """Compute soft Nday ranking boost & CWE calibration against public repo bulletins.

    Matches strictly on the finding's verified `cwe_id` (falling back to `title` only when `cwe_id` is empty)
    so incidental phrases inside `root_cause` prose (e.g. "未置空指针" in a CWE-415 double-free) never
    corrupt CWE classification or inflate unrelated findings.
    Returns `(score_boost, matched_cve_id, calibrated_primary_cwe)`.
    """
    if not repo_advisories:
        return 0.0, None, None

    f_cwe = str(finding.get("cwe_id") or "").strip().upper()
    title_cwes = set(_infer_cwes(str(finding.get("title") or ""))) if (not f_cwe or f_cwe == "CWE-0") else set()

    best_boost = 0.0
    best_cve: str | None = None
    best_calibrated_cwe: str | None = None

    for rec in repo_advisories:
        if not rec.cwe_ids and not rec.primary_cwe:
            continue
        # 1. Exact match on bulletin primary CWE
        if rec.primary_cwe and f_cwe == rec.primary_cwe:
            boost = 0.28
            if boost > best_boost:
                best_boost = boost
                best_cve = rec.cve_id
                best_calibrated_cwe = rec.primary_cwe
        # 2. Same-family CWE match (e.g., CWE-121 within OOB-write family -> calibrate to canonical CWE-787)
        elif f_cwe and f_cwe in rec.cwe_ids:
            boost = 0.24
            if boost > best_boost:
                best_boost = boost
                best_cve = rec.cve_id
                best_calibrated_cwe = rec.primary_cwe or f_cwe
        # 3. Only if finding had no CWE ID at all, allow title-only fallback
        elif title_cwes and (title_cwes & set(rec.cwe_ids)):
            boost = 0.16
            if boost > best_boost:
                best_boost = boost
                best_cve = rec.cve_id
                best_calibrated_cwe = rec.primary_cwe

    return best_boost, best_cve, best_calibrated_cwe


class AdvisoryMirror:
    """In-memory index over a local OpenHarmony security advisory clone (`openharmony/security`)."""

    def __init__(self, mirror_root: str | Path) -> None:
        self.mirror_root = Path(mirror_root)
        self._records: list[AdvisoryRecord] = []
        self._loaded = False

    @classmethod
    def from_env_or_path(cls, configured_root: str | Path | None = None) -> AdvisoryMirror | None:
        raw = str(configured_root) if configured_root else os.environ.get("ARKHOUND_ADVISORY_DIR", "").strip()
        if not raw:
            return None
        path = Path(raw).expanduser()
        if not path.exists():
            return None
        return cls(path)

    def load(self) -> int:
        if self._loaded:
            return len(self._records)
        if not self.mirror_root.exists():
            self._loaded = True
            return 0
        records: list[AdvisoryRecord] = []
        if self.mirror_root.is_file():
            if self.mirror_root.suffix.lower() == ".json":
                records.extend(_parse_json_advisories(self.mirror_root, self.mirror_root.parent))
            elif self.mirror_root.suffix.lower() == ".md":
                records.extend(_parse_markdown_bulletin(self.mirror_root, self.mirror_root.parent))
        else:
            for p in sorted(self.mirror_root.rglob("*")):
                if not p.is_file() or ".git" in p.parts:
                    continue
                suf = p.suffix.lower()
                if suf == ".md":
                    records.extend(_parse_markdown_bulletin(p, self.mirror_root))
                elif suf == ".json":
                    records.extend(_parse_json_advisories(p, self.mirror_root))
        self._records = records
        self._loaded = True
        return len(self._records)

    @property
    def records(self) -> list[AdvisoryRecord]:
        self.load()
        return self._records

    def for_repo_and_baseline(
        self,
        repo: str,
        *,
        release_tag: str | None = None,
        limit: int = 20,
    ) -> list[AdvisoryRecord]:
        """Return deduplicated public bulletins matching `repo` and optional concrete `release_tag` version (e.g. `6.0`/`6.1`).

        When a non-empty `release_tag` carries no concrete OpenHarmony version (such as `HEAD` or a raw commit SHA
        used on newer baselines like OpenHarmony 6.1), return `[]` so stale already-patched historical CVEs never
        bias post-audit ranking.
        """
        self.load()
        if not self._records or not repo:
            return []
        repo_norm = repo.strip().lower()
        target_ver = ""
        if release_tag is not None and str(release_tag).strip():
            target_vers = _extract_version_tokens(str(release_tag))
            if not target_vers:
                return []
            target_ver = target_vers[0]

        by_cve: dict[str, AdvisoryRecord] = {}
        for rec in self._records:
            if repo_norm not in rec.repos:
                continue
            if target_ver and (not rec.versions or not _version_matches(rec.versions, target_ver)):
                continue
            prev = by_cve.get(rec.cve_id)
            # Prefer Chinese / richer bulletin record (with primary_cwe and PR links) when zh + en both exist
            if prev is None or (
                (rec.primary_cwe is not None and prev.primary_cwe is None)
                or ("zh/" in rec.source_file and "zh/" not in prev.source_file)
            ):
                by_cve[rec.cve_id] = rec

        out = sorted(
            by_cve.values(),
            key=lambda r: (r.cve_id, r.cvss or 0.0),
            reverse=True,
        )
        return out[:limit]

    def search(
        self,
        *,
        repo: str,
        file_path: str | None = None,
        symbol: str | None = None,
        cwe_id: str | None = None,
        title: str = "",
        limit: int = 5,
    ) -> list[AdvisoryMatch]:
        """Score advisory overlap for a candidate finding (repo + file/symbol + CWE + title cues)."""
        self.load()
        if not self._records:
            return []

        repo_norm = repo.strip().lower()
        repo_short = repo_norm.split("_", 1)[1] if "_" in repo_norm else repo_norm
        file_stem = Path(file_path).stem.lower() if file_path else ""
        sym_short = symbol.split("::")[-1].lower() if symbol else ""
        cwe_norm = cwe_id.strip().upper() if cwe_id else ""
        title_cwes = set(_infer_cwes(title))
        if cwe_norm and cwe_norm != "CWE-0":
            title_cwes.add(cwe_norm)

        matches: list[AdvisoryMatch] = []
        for rec in self._records:
            score = 0.0
            reasons: list[str] = []
            haystack = f"{rec.title} {rec.raw_excerpt} {' '.join(rec.repos)}".lower()

            repo_hit = False
            if repo_norm and (repo_norm in rec.repos or repo_norm in haystack):
                score += 0.45
                reasons.append(f"repo:{repo_norm}")
                repo_hit = True
            elif repo_short and len(repo_short) >= 6 and repo_short in haystack:
                score += 0.30
                reasons.append(f"module:{repo_short}")
                repo_hit = True

            if not repo_hit:
                continue

            if file_stem and len(file_stem) >= 5 and file_stem in haystack:
                score += 0.35
                reasons.append(f"file:{file_stem}")
            if sym_short and len(sym_short) >= 5 and sym_short in haystack:
                score += 0.35
                reasons.append(f"symbol:{sym_short}")

            cwe_overlap = sorted(title_cwes & set(rec.cwe_ids))
            if cwe_overlap:
                score += 0.25
                reasons.append(f"cwe:{','.join(cwe_overlap)}")

            if score >= 0.45:
                matches.append(AdvisoryMatch(record=rec, score=min(1.0, score), reasons=reasons))

        matches.sort(key=lambda m: (m.score, m.record.cve_id), reverse=True)
        return matches[:limit]
