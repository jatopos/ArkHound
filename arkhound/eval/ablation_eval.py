"""Nday benchmark scorer and Roadshow ablation telemetry exporter.

Evaluates ArkHound findings stored in SQLite against a ground-truth OpenHarmony Nday
JSON dataset (scoring L1=5, L2=4, L3=1 strictly per competition rules) and computes
coverage, falsifier precision lift, KV prefix cache hit rate, and tiered cost metrics.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arkhound.controller.state_db import StateDB


def evaluate_nday_benchmark(db: StateDB, ground_truth_path: str | Path) -> dict[str, Any]:
    """Score StateDB findings against historical OpenHarmony Nday ground truth."""
    gt_items: list[dict[str, Any]] = json.loads(Path(ground_truth_path).read_text(encoding="utf-8"))
    findings = db.list_findings()
    survived = [f for f in findings if f["falsify_verdict"] == "SURVIVED"]
    killed_fp = [f for f in findings if f["falsify_verdict"] == "KILLED_FP"]

    l1_hits = 0
    l2_hits = 0
    l3_hits = 0
    total_score = 0
    max_score = len(gt_items) * 10
    per_track: list[dict[str, Any]] = []

    for gt in gt_items:
        gt_path = str(gt["file_path"]).replace("\\", "/").lstrip("/")
        gt_lo = int(gt["line_start"])
        gt_hi = int(gt.get("line_end", gt_lo))
        gt_commit = str(gt.get("intro_commit", "")).strip().lower()
        gt_cwe = str(gt.get("cwe_id", "")).strip().upper()

        matched = [
            f
            for f in survived
            if f["file_path"].replace("\\", "/").lstrip("/") == gt_path
            and gt_lo <= int(f["trigger_line"]) <= gt_hi
        ]
        if not matched:
            per_track.append({"gt": gt_path, "score": 0, "l1": False, "l2": False, "l3": False})
            continue

        def _score_candidate(cand: dict[str, Any]) -> tuple[int, bool, bool]:
            sc = 5
            h2 = bool(gt_commit and (cand.get("intro_commit") or "").strip().lower() == gt_commit)
            if h2:
                sc += 4
            h3 = bool(gt_cwe and (cand.get("cwe_id") or "").strip().upper() == gt_cwe)
            if h3:
                sc += 1
            return sc, h2, h3

        best = max(matched, key=lambda c: (_score_candidate(c)[0], float(c.get("confidence", 0.0))))
        score, hit_l2, hit_l3 = _score_candidate(best)
        l1_hits += 1
        if hit_l2:
            l2_hits += 1
        if hit_l3:
            l3_hits += 1
        total_score += score
        per_track.append(
            {
                "gt": f"{gt_path}:{gt_lo}-{gt_hi}",
                "matched_finding": best["finding_id"],
                "score": score,
                "l1": True,
                "l2": hit_l2,
                "l3": hit_l3,
            }
        )

    total_candidates = len(survived) + len(killed_fp)
    telemetry = db.get_telemetry_summary()
    return {
        "benchmark_tracks": len(gt_items),
        "total_score": total_score,
        "max_score": max_score,
        "score_ratio": round(total_score / max(1, max_score), 4),
        "l1_hits": l1_hits,
        "l2_hits": l2_hits,
        "l3_hits": l3_hits,
        "survived_findings": len(survived),
        "falsifier_killed_fp": len(killed_fp),
        "falsifier_kill_rate": round(len(killed_fp) / max(1, total_candidates), 4),
        "telemetry": telemetry,
        "per_track": per_track,
    }


def render_stats_markdown(db: StateDB, benchmark_result: dict[str, Any] | None = None) -> str:
    """Render concise Markdown summary of Active SLAM coverage, VOI-Router costs, and ablation scores."""
    cov = db.get_coverage_summary()
    tel = db.get_telemetry_summary()

    lines = [
        "# ArkHound Telemetry & Coverage Report",
        "",
        "## 1. Active SLAM Coverage Frontier",
        "",
        "| Repository | Total Entry Nodes | Covered | Coverage % | Pre-Auth Nodes | Confirmed | Falsified FP |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in cov:
        total = max(1, int(row["total"]))
        pct = 100.0 * int(row["covered"]) / total
        lines.append(
            f"| `{row['repo']}` | {row['total']} | {row['covered']} | {pct:.1f}% | "
            f"{row['pre_auth_nodes']} | {row['confirmed']} | {row['falsified']} |"
        )

    lines.extend(
        [
            "",
            "## 2. VOI-Router Cost & KV Cache Telemetry",
            "",
            f"- **Total LLM Calls**: `{tel['total_calls']}`",
            f"- **Input Tokens**: `{tel['input_tokens']:,}` (Cached: `{tel['cached_tokens']:,}`, Hit Rate: **{tel['cache_hit_rate'] * 100:.1f}%**)",
            f"- **Output Tokens**: `{tel['output_tokens']:,}`",
            f"- **Total Spend**: `${tel['total_cost_usd']:.4f}`",
            f"- **Average Latency**: `{tel['avg_latency_ms']:.0f} ms`",
            "",
            "| Tier | Model | Calls | Input Tokens | Cached Tokens | Output Tokens | Spend (USD) |",
            "| :---: | :--- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for t in tel["by_tier"]:
        lines.append(
            f"| Tier {t['model_tier']} | `{t['model_name']}` | {t['calls']} | "
            f"{t['input_tokens']:,} | {t['cached_tokens']:,} | {t['output_tokens']:,} | ${t['cost_usd']:.4f} |"
        )

    if benchmark_result:
        lines.extend(
            [
                "",
                "## 3. Historical Nday Benchmark Ablation",
                "",
                f"- **Score**: `{benchmark_result['total_score']} / {benchmark_result['max_score']}` ({benchmark_result['score_ratio'] * 100:.1f}%)",
                f"- **L1 Location Hits (5pt)**: `{benchmark_result['l1_hits']} / {benchmark_result['benchmark_tracks']}`",
                f"- **L2 Intro Commit Hits (4pt)**: `{benchmark_result['l2_hits']} / {benchmark_result['benchmark_tracks']}`",
                f"- **L3 Root-Cause CWE Hits (1pt)**: `{benchmark_result['l3_hits']} / {benchmark_result['benchmark_tracks']}`",
                f"- **Independent Falsifier FP Kill Rate**: `{benchmark_result['falsifier_kill_rate'] * 100:.1f}%` "
                f"({benchmark_result['falsifier_killed_fp']} FP killed)",
            ]
        )

    return "\n".join(lines) + "\n"
