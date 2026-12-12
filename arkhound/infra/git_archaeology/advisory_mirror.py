"""Local OpenHarmony security advisory mirror parser for 0day pre-submission deduplication.

Designed strictly as a **post-audit 0day deduplication gate** (zero LLM intrusion):
parses a local clone of `https://gitcode.com/openharmony/security.git` (Chinese and English
Markdown security bulletins, plus optional JSON advisory feeds) to detect whether a candidate
finding overlaps an already-disclosed OpenHarmony CVE/advisory before consuming a scarce
non-withdrawable Finals 0day submission slot (3 reports/repo cap).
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
PR_URL_RE = re.compile(r"https?://(?:gitcode|gitee|github)\.com/openharmony/([A-Za-z0-9_.-]+)/(?:pulls?|commit)/([A-Za-z0-9_-]+)", re.IGNORECASE)
REPO_TOKEN_RE = re.compile(
    r"\b([a-z][a-z0-9]*(?:_[a-z0-9]+){1,4})\b"
)
MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")

# Maps bilingual OpenHarmony security bulletin phrases -> canonical CWE families
DEFECT_PHRASE_TO_CWE: tuple[tuple[re.Pattern[str], tuple[str, ...]], ...] = (
    (re.compile(r"越界写|堆溢出|栈溢出|缓冲区溢出|out[- ]of[- ]bounds\s+write|heap[- ]buffer[- ]overflow|stack[- ]buffer[- ]overflow", re.I), ("CWE-787", "CWE-119", "CWE-120", "CWE-121", "CWE-122")),
    (re.compile(r"越界读|越界访问|out[- ]of[- ]bounds\s+read", re.I), ("CWE-125", "CWE-119")),
    (re.compile(r"空指针|null\s+pointer|nullptr", re.I), ("CWE-476",)),
    (re.compile(r"条件竞争|竞态|race\s+condition|并发", re.I), ("CWE-362", "CWE-667")),
    (re.compile(r"释放后使用|释放后重用|悬空指针|use[- ]after[- ]free|uaf", re.I), ("CWE-416",)),
    (re.compile(r"双重释放|重复释放|double[- ]free", re.I), ("CWE-415",)),
    (re.compile(r"整数溢出|整数下溢|截断|integer\s+(?:overflow|underflow|truncation)", re.I), ("CWE-190", "CWE-191", "CWE-197", "CWE-681")),
    (re.compile(r"权限绕过|越权|鉴权缺失|权限校验|missing\s+(?:authorization|permission)|privilege\s+escalation|improper\s+access\s+control", re.I), ("CWE-862", "CWE-863", "CWE-285", "CWE-269")),
    (re.compile(r"路径遍历|目录穿越|path\s+traversal", re.I), ("CWE-22",)),
    (re.compile(r"类型混淆|type\s+confusion", re.I), ("CWE-843", "CWE-704")),
    (re.compile(r"除零|divide\s+by\s+zero", re.I), ("CWE-369",)),
    (re.compile(r"无限递归|栈耗尽|无限循环|uncontrolled\s+recursion|infinite\s+loop", re.I), ("CWE-674", "CWE-835")),
    (re.compile(r"内存泄漏|资源泄漏|文件描述符泄漏|memory\s+leak|resource\s+leak", re.I), ("CWE-401", "CWE-775")),
    (re.compile(r"命令注入|代码注入|command\s+injection", re.I), ("CWE-78", "CWE-77")),
)

NON_REPO_TOKENS: frozenset[str] = frozenset(
    {
        "openharmony_security",
        "security_bulletin",
        "release_notes",
        "pull_request",
        "null_pointer",
        "buffer_overflow",
        "use_after",
        "out_of",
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
            "cwe_ids": list(self.record.cwe_ids),
            "pr_urls": list(self.record.pr_urls),
            "source_file": self.record.source_file,
            "score": round(self.score, 3),
            "reasons": self.reasons,
        }


def _infer_cwes(text: str) -> tuple[str, ...]:
    found: set[str] = {f"CWE-{m.group(1)}" for m in CWE_RE.finditer(text)}
    for pat, cwes in DEFECT_PHRASE_TO_CWE:
        if pat.search(text):
            found.update(cwes)
    return tuple(sorted(found))


def _infer_repos(text: str) -> tuple[str, ...]:
    repos: set[str] = set()
    for m in PR_URL_RE.finditer(text):
        repos.add(m.group(1).lower())
    for m in REPO_TOKEN_RE.finditer(text):
        tok = m.group(1).lower()
        if tok in NON_REPO_TOKENS or len(tok) < 7:
            continue
        # Typical OpenHarmony repo naming pattern: subsystem_component (e.g. multimedia_audio_framework)
        if "_" in tok and not tok.startswith(("cve_", "cwe_", "http_", "https_")):
            repos.add(tok)
    return tuple(sorted(repos))


def _extract_pr_urls(text: str) -> tuple[str, ...]:
    urls: set[str] = set()
    for m in PR_URL_RE.finditer(text):
        urls.add(m.group(0))
    for _, url in MD_LINK_RE.findall(text):
        if "/pulls/" in url or "/pull/" in url or "/commit/" in url:
            urls.add(url.strip())
    return tuple(sorted(urls))


def _parse_markdown_bulletin(md_path: Path, root: Path) -> list[AdvisoryRecord]:
    text = md_path.read_text(encoding="utf-8", errors="replace")
    rel = md_path.relative_to(root).as_posix()
    records: list[AdvisoryRecord] = []
    seen_keys: set[tuple[str, str]] = set()

    # Pattern 1: Markdown table rows containing CVE-YYYY-NNNN
    for line in text.splitlines():
        if "|" not in line or "CVE-" not in line.upper():
            continue
        cves = [c.upper() for c in CVE_RE.findall(line)]
        if not cves:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        joined = " ".join(cells)
        repos = _infer_repos(joined)
        cwes = _infer_cwes(joined)
        prs = _extract_pr_urls(joined)
        # Heuristic: pick the longest descriptive cell that isn't purely links/CVEs
        desc_cells = [c for c in cells if len(c) >= 6 and not CVE_RE.fullmatch(c)]
        title = desc_cells[0][:220] if desc_cells else joined[:220]
        ver_match = re.search(r"OpenHarmony\s*[vV]?\d+\.\d+[^|;]*", joined)
        affected = ver_match.group(0).strip() if ver_match else ""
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
                    affected_versions=affected,
                    source_file=rel,
                    raw_excerpt=joined[:360],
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
            cwes = _infer_cwes(block)
            prs = _extract_pr_urls(block)
            title = re.sub(r"^#+\s*", "", header).strip()[:220]
            ver_match = re.search(r"OpenHarmony\s*[vV]?\d+\.\d+[^\n]*", block)
            affected = ver_match.group(0).strip() if ver_match else ""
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
                        affected_versions=affected,
                        source_file=rel,
                        raw_excerpt=block[:360],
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
        cwes = tuple(sorted({str(c).upper() for c in (item.get("cwe_ids") or [item.get("cwe_id")]) if c} | set(_infer_cwes(title))))
        prs = tuple(str(u) for u in (item.get("pr_urls") or []) if u)
        out.append(
            AdvisoryRecord(
                cve_id=cve,
                title=title[:220],
                repos=repos,
                cwe_ids=cwes,
                pr_urls=prs,
                affected_versions=str(item.get("affected_versions") or ""),
                source_file=rel,
                raw_excerpt=title[:360],
            )
        )
    return out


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
