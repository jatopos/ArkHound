"""Unit tests for Chinese finding localization, caching, and prompt language rules."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from arkhound.controller.state_db import FindingRecord, SurfaceNode
from arkhound.harness.patterns.audit_patterns import (
    ZH_OUTPUT_RULE,
    build_deep_audit_task,
    build_falsifier_task,
    build_triage_task,
)
from arkhound.web.finding_i18n import (
    finding_needs_zh_translation,
    finding_source_hash,
    load_zh_cache,
    overlay_zh_cache,
    resolve_localized_finding,
    save_zh_cache,
    text_needs_zh,
)


class FindingI18nTest(unittest.TestCase):
    def test_text_needs_zh_detection(self) -> None:
        self.assertTrue(
            text_needs_zh(
                "Type confusion in ContainersBuffer::Compare: unchecked JSTypedArray cast of arbitrary argument"
            )
        )
        self.assertFalse(
            text_needs_zh(
                "ContainersBuffer::Compare 存在类型混淆：未校验类型即强转为 JSTypedArray"
            )
        )
        self.assertFalse(text_needs_zh("CWE-843"))
        self.assertFalse(text_needs_zh(""))

    def test_cache_overlay_and_invalidation(self) -> None:
        finding = {
            "finding_id": "FND-test01",
            "title": "Out-of-bounds write in CopyToArray without capacity check",
            "root_cause": "CopyToArray writes vectorLength elements without checking backing store length.",
            "falsify_reason": "Verified reachable from untrusted JS callers.",
            "capability_edge": {
                "requires": "any ArkTS code",
                "grants": "heap OOB write",
            },
            "remediation": "Validate target backing store capacity before writing.",
        }
        self.assertTrue(finding_needs_zh_translation(finding))

        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp)
            cache = {
                "FND-test01": {
                    "src_hash": finding_source_hash(finding),
                    "title": "CopyToArray 缺少容量校验导致堆越界写",
                    "root_cause": "CopyToArray 未校验目标数组底层存储容量即写入 vectorLength 个元素。",
                    "falsify_reason": "已验证可由不可信 ArkTS 代码直接触发。",
                    "capability_edge": {"requires": "任意 ArkTS 代码", "grants": "堆越界写"},
                    "remediation": "在写入前校验目标底层存储容量是否足够。",
                }
            }
            save_zh_cache(ws_dir, cache)
            loaded = load_zh_cache(ws_dir)

            f1 = dict(finding)
            overlay_zh_cache(f1, loaded)
            self.assertFalse(f1["needs_zh_translation"])
            self.assertEqual(f1["zh_translation"]["title"], "CopyToArray 缺少容量校验导致堆越界写")

            localized = resolve_localized_finding(finding, ws_dir)
            self.assertEqual(localized["title"], "CopyToArray 缺少容量校验导致堆越界写")

            # Mutating source text invalidates cache entry via src_hash
            mutated = dict(finding)
            mutated["falsify_reason"] = "Updated falsification analysis in English."
            overlay_zh_cache(mutated, loaded)
            self.assertIsNone(mutated["zh_translation"])
            self.assertTrue(mutated["needs_zh_translation"])

    def test_audit_prompts_enforce_chinese(self) -> None:
        node = SurfaceNode(
            node_id="n1",
            repo="arkcompiler_ets_runtime",
            module_group="containers",
            archetype="ENGINE_SUBDIR",
            file_path="ecmascript/containers/containers_buffer.cpp",
            start_line=200,
            end_line=250,
            symbol="ContainersBuffer::Compare",
        )
        triage = build_triage_task(node, "200: void Compare() {}")
        deep = build_deep_audit_task(node, "200: void Compare() {}", [])
        rec = FindingRecord(
            finding_id="FND-1",
            node_id="n1",
            repo="arkcompiler_ets_runtime",
            file_path="ecmascript/containers/containers_buffer.cpp",
            trigger_line=211,
            title="test",
            root_cause="test",
            root_predicate="test",
        )
        falsify = build_falsifier_task(rec, node, "211: Cast(value);")
        for prompt in (triage, deep, falsify):
            self.assertIn(ZH_OUTPUT_RULE, prompt)


if __name__ == "__main__":
    unittest.main()
