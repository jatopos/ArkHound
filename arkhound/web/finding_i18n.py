"""Persistent Simplified Chinese translation & localization helpers for ArkHound findings.

Ensures historical English findings stored in `arkhound.db` are seamlessly translated
into concise, professional Chinese security terminology and cached per-workspace in
`<ws_dir>/findings_zh_cache.json`, while preserving original source text and exact
code identifiers (file paths, C/C++ symbols, line numbers, CWE IDs, commit SHAs).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from pathlib import Path
from typing import Any

from arkhound.config import AppConfig
from arkhound.controller.observer import extract_json_payload
from arkhound.controller.state_db import StateDB
from arkhound.harness.model_router import VOIModelRouter

logger = logging.getLogger(__name__)

ZH_CACHE_FILENAME = "findings_zh_cache.json"
CJK_RE = re.compile(r"[\u4e00-\u9fff]")
ASCII_WORD_RE = re.compile(r"[A-Za-z]{2,}")


def _parse_capability_edge(raw: Any) -> dict[str, str]:
    if isinstance(raw, dict):
        out: dict[str, str] = {}
        if raw.get("requires"):
            out["requires"] = str(raw["requires"])
        if raw.get("grants"):
            out["grants"] = str(raw["grants"])
        return out
    if isinstance(raw, str) and raw.strip():
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return _parse_capability_edge(obj)
        except Exception:
            return {"grants": raw.strip()}
    return {}


def text_needs_zh(text: str | None) -> bool:
    """Return True if prose text is predominantly English and should be localized to Chinese."""
    s = (text or "").strip()
    if not s:
        return False
    cjk_count = len(CJK_RE.findall(s))
    ascii_words = len(ASCII_WORD_RE.findall(s))
    if ascii_words < 3:
        return False
    if cjk_count >= 4 and cjk_count * 3 >= ascii_words:
        return False
    if cjk_count < 4:
        return True
    return cjk_count < max(4, ascii_words // 4)


def finding_needs_zh_translation(finding: dict[str, Any]) -> bool:
    """Check whether any human-readable descriptive field of a finding is still in English."""
    cap = _parse_capability_edge(finding.get("capability_edge"))
    candidates = [
        str(finding.get("title") or ""),
        str(finding.get("root_cause") or ""),
        str(finding.get("falsify_reason") or ""),
        str(finding.get("remediation") or ""),
        cap.get("requires", ""),
        cap.get("grants", ""),
    ]
    return any(text_needs_zh(val) for val in candidates)


def finding_source_hash(finding: dict[str, Any]) -> str:
    """Content fingerprint over descriptive fields so edits/re-falsification invalidate stale cache."""
    cap = _parse_capability_edge(finding.get("capability_edge"))
    payload = {
        "title": str(finding.get("title") or ""),
        "root_cause": str(finding.get("root_cause") or ""),
        "falsify_reason": str(finding.get("falsify_reason") or ""),
        "remediation": str(finding.get("remediation") or ""),
        "requires": cap.get("requires", ""),
        "grants": cap.get("grants", ""),
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def load_zh_cache(ws_dir: Path) -> dict[str, dict[str, Any]]:
    """Read `<ws_dir>/findings_zh_cache.json` safely."""
    path = ws_dir / ZH_CACHE_FILENAME
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): v for k, v in data.items() if isinstance(v, dict)}
    except Exception:
        pass
    return {}


def save_zh_cache(ws_dir: Path, cache: dict[str, dict[str, Any]]) -> None:
    """Persist `<ws_dir>/findings_zh_cache.json` atomically."""
    ws_dir.mkdir(parents=True, exist_ok=True)
    path = ws_dir / ZH_CACHE_FILENAME
    tmp = ws_dir / f"{ZH_CACHE_FILENAME}.tmp"
    tmp.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def _extract_public_translation(entry: dict[str, Any]) -> dict[str, Any]:
    cap = entry.get("capability_edge")
    return {
        "title": str(entry.get("title") or ""),
        "root_cause": str(entry.get("root_cause") or ""),
        "falsify_reason": str(entry.get("falsify_reason") or ""),
        "capability_edge": cap if isinstance(cap, dict) else {},
        "remediation": str(entry.get("remediation") or ""),
    }


def overlay_zh_cache(finding: dict[str, Any], cache: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Attach `zh_translation` and `needs_zh_translation` metadata without mutating original fields."""
    fid = str(finding.get("finding_id") or "")
    src_hash = finding_source_hash(finding)
    cached = cache.get(fid)
    if cached and cached.get("src_hash") == src_hash:
        finding["zh_translation"] = _extract_public_translation(cached)
        finding["needs_zh_translation"] = False
    else:
        finding["zh_translation"] = None
        finding["needs_zh_translation"] = finding_needs_zh_translation(finding)
    return finding


def resolve_localized_finding(finding: dict[str, Any], ws_dir: Path) -> dict[str, Any]:
    """Return a copy of `finding` with cached Chinese descriptive fields applied when available."""
    out = dict(finding)
    cache = load_zh_cache(ws_dir)
    fid = str(out.get("finding_id") or "")
    cached = cache.get(fid)
    if cached and cached.get("src_hash") == finding_source_hash(out):
        pub = _extract_public_translation(cached)
        for key in ("title", "root_cause", "falsify_reason", "remediation"):
            if pub.get(key):
                out[key] = pub[key]
        if pub.get("capability_edge"):
            out["capability_edge"] = pub["capability_edge"]
    return out


async def _translate_chunk(
    router: VOIModelRouter,
    chunk: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Translate a small batch (1-5) of findings via a single Tier-2 JSON call."""
    items_payload = []
    for f in chunk:
        cap = _parse_capability_edge(f.get("capability_edge"))
        items_payload.append(
            {
                "finding_id": str(f["finding_id"]),
                "title": str(f.get("title") or ""),
                "root_cause": str(f.get("root_cause") or ""),
                "falsify_reason": str(f.get("falsify_reason") or ""),
                "capability_edge": cap,
                "remediation": str(f.get("remediation") or ""),
            }
        )

    system_prompt = (
        "你是资深 OpenHarmony / C++ 系统安全专家与技术翻译。"
        "请将输入的漏洞记录翻译为简洁、准确、地道的简体中文安全报告表述，严格输出单个 JSON 代码块。"
        "要求：\n"
        "1. 保留所有代码符号、类名、函数名、变量名、文件路径、行号、宏名、CWE 编号（如 CWE-843）和 Commit SHA 原样不翻译。\n"
        "2. 译文需符合中文安全审计习惯（如越界读写、类型混淆、空指针解引用、释放后使用 UAF、整数下溢/截断、权限校验缺失）。\n"
        "3. 保持每条记录的 `finding_id` 与字段结构完全一致，空字符串字段保持为空。"
    )
    user_prompt = (
        "请将以下漏洞条目翻译为简体中文，并返回仅包含一个 ```json``` 代码块的 JSON 对象：\n"
        "```json\n"
        f"{json.dumps({'items': items_payload}, ensure_ascii=False, indent=2)}\n"
        "```\n\n"
        "输出格式：\n"
        "```json\n"
        "{\n"
        '  "items": [\n'
        "    {\n"
        '      "finding_id": "FND-...",\n'
        '      "title": "简体中文标题",\n'
        '      "root_cause": "简体中文根因分析",\n'
        '      "falsify_reason": "简体中文反证结论",\n'
        '      "capability_edge": {"requires": "简体中文触发条件", "grants": "简体中文危害后果"},\n'
        '      "remediation": "简体中文修复建议"\n'
        "    }\n"
        "  ]\n"
        "}\n"
        "```"
    )
    repo_label = str(chunk[0].get("repo") or "findings_i18n") if chunk else "findings_i18n"
    resp = await router.complete(
        tier=2,
        system_prompt=system_prompt,
        cached_prefix="",
        messages=[{"role": "user", "content": user_prompt}],
        worker_session=f"zh-translate-{int(time.time())}",
        pattern="translate_zh",
        repo=repo_label,
    )
    parsed = extract_json_payload(resp.text) or {}
    raw_items = parsed.get("items") if isinstance(parsed, dict) else None
    if not isinstance(raw_items, list):
        return {}

    result: dict[str, dict[str, Any]] = {}
    for row in raw_items:
        if not isinstance(row, dict):
            continue
        fid = str(row.get("finding_id") or "").strip()
        if not fid:
            continue
        cap_raw = row.get("capability_edge")
        cap_clean: dict[str, str] = {}
        if isinstance(cap_raw, dict):
            if cap_raw.get("requires"):
                cap_clean["requires"] = str(cap_raw["requires"]).strip()
            if cap_raw.get("grants"):
                cap_clean["grants"] = str(cap_raw["grants"]).strip()
        result[fid] = {
            "title": str(row.get("title") or "").strip(),
            "root_cause": str(row.get("root_cause") or "").strip(),
            "falsify_reason": str(row.get("falsify_reason") or "").strip(),
            "capability_edge": cap_clean,
            "remediation": str(row.get("remediation") or "").strip(),
        }
    return result


async def translate_findings_to_zh(
    ws_dir: Path,
    findings: list[dict[str, Any]],
    cfg: AppConfig,
    db: StateDB,
    *,
    force: bool = False,
    max_items: int = 25,
    chunk_size: int = 4,
) -> dict[str, Any]:
    """Translate untranslated English findings in `findings` to Simplified Chinese with disk caching."""
    cache = load_zh_cache(ws_dir)
    to_translate: list[dict[str, Any]] = []
    cached_count = 0
    skipped_chinese = 0

    for f in findings:
        fid = str(f.get("finding_id") or "")
        if not fid:
            continue
        src_hash = finding_source_hash(f)
        existing = cache.get(fid)
        if not force and existing and existing.get("src_hash") == src_hash:
            cached_count += 1
            continue
        if not force and not finding_needs_zh_translation(f):
            skipped_chinese += 1
            continue
        to_translate.append(f)
        if len(to_translate) >= max_items:
            break

    translated_count = 0
    if to_translate:
        router = VOIModelRouter(cfg, db)
        try:
            chunks = [to_translate[i : i + chunk_size] for i in range(0, len(to_translate), chunk_size)]
            sem = asyncio.Semaphore(2)

            async def _run_chunk(ch: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
                async with sem:
                    try:
                        return await _translate_chunk(router, ch)
                    except Exception as exc:
                        logger.warning("Chinese translation chunk failed: %s", exc)
                        return {}

            chunk_results = await asyncio.gather(*(_run_chunk(ch) for ch in chunks))
            merged: dict[str, dict[str, Any]] = {}
            for res in chunk_results:
                merged.update(res)

            now = time.time()
            for f in to_translate:
                fid = str(f["finding_id"])
                tr = merged.get(fid)
                if not tr or not (tr.get("title") or tr.get("root_cause")):
                    continue
                cache[fid] = {
                    "src_hash": finding_source_hash(f),
                    "title": tr.get("title") or str(f.get("title") or ""),
                    "root_cause": tr.get("root_cause") or str(f.get("root_cause") or ""),
                    "falsify_reason": tr.get("falsify_reason") or str(f.get("falsify_reason") or ""),
                    "capability_edge": tr.get("capability_edge") or _parse_capability_edge(f.get("capability_edge")),
                    "remediation": tr.get("remediation") or str(f.get("remediation") or ""),
                    "updated_at": now,
                }
                translated_count += 1
            if translated_count > 0:
                save_zh_cache(ws_dir, cache)
        finally:
            await router.aclose()

    translations: dict[str, dict[str, Any]] = {}
    for f in findings:
        fid = str(f.get("finding_id") or "")
        entry = cache.get(fid)
        if entry and entry.get("src_hash") == finding_source_hash(f):
            translations[fid] = _extract_public_translation(entry)

    return {
        "ok": True,
        "translated_count": translated_count,
        "cached_count": cached_count,
        "skipped_chinese_count": skipped_chinese,
        "translations": translations,
    }
