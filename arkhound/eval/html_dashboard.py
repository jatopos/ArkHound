"""Zero-dependency single-file HTML telemetry & coverage dashboard for ArkHound.

Generates a crisp dark-mode Roadshow / debrief HTML report directly from SQLite StateDB
with zero frontend build tooling or external CDN dependencies.
"""

from __future__ import annotations

import html
from typing import Any

from arkhound.controller.impact_graph import PortfolioOptimizer, TrustChainAnalyzer
from arkhound.controller.state_db import StateDB


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def render_stats_html(
    db: StateDB,
    *,
    benchmark_result: dict[str, Any] | None = None,
    target_repos: set[str] | None = None,
) -> str:
    cov = db.get_coverage_summary()
    tel = db.get_telemetry_summary()
    chains = TrustChainAnalyzer(db, target_repos=target_repos).find_chains()
    portfolios = PortfolioOptimizer(db).build_portfolios(max_per_repo=3)

    total_nodes = sum(int(r["total"]) for r in cov)
    total_covered = sum(int(r["covered"]) for r in cov)
    overall_cov_pct = (100.0 * total_covered / max(1, total_nodes))
    total_confirmed = sum(int(r["confirmed"]) for r in cov)
    total_falsified = sum(int(r["falsified"]) for r in cov)

    cov_rows = []
    for r in cov:
        tot = max(1, int(r["total"]))
        pct = 100.0 * int(r["covered"]) / tot
        cov_rows.append(
            f"""<tr>
              <td><code>{_esc(r['repo'])}</code></td>
              <td>{r['total']}</td>
              <td>{r['covered']}</td>
              <td>
                <div class="bar-wrap"><div class="bar-fill" style="width:{pct:.1f}%"></div></div>
                <span class="pct">{pct:.1f}%</span>
              </td>
              <td>{r['pre_auth_nodes']}</td>
              <td class="ok">{r['confirmed']}</td>
              <td class="muted">{r['falsified']}</td>
            </tr>"""
        )

    tier_rows = []
    for t in tel["by_tier"]:
        in_tok = max(1, int(t["input_tokens"]))
        c_rate = 100.0 * int(t["cached_tokens"]) / in_tok
        tier_rows.append(
            f"""<tr>
              <td><span class="badge tier-{t['model_tier']}">Tier {t['model_tier']}</span></td>
              <td><code>{_esc(t['model_name'])}</code></td>
              <td>{t['calls']}</td>
              <td>{t['input_tokens']:,}</td>
              <td>{t['cached_tokens']:,} ({c_rate:.1f}%)</td>
              <td>{t['output_tokens']:,}</td>
              <td>${t['cost_usd']:.4f}</td>
            </tr>"""
        )

    finding_rows = []
    for port in portfolios:
        for f in port.selected_findings:
            finding_rows.append(
                f"""<tr>
                  <td><code>{_esc(f['repo'])}</code></td>
                  <td><span class="badge sev-{_esc(f['severity_est']).lower()}">{_esc(f['severity_est'])}</span></td>
                  <td><code>{_esc(f['file_path'])}:{f['trigger_line']}</code></td>
                  <td><code>{_esc((f.get('intro_commit') or 'N/A')[:12])}</code></td>
                  <td><code>{_esc(f.get('cwe_id') or 'N/A')}</code></td>
                  <td>{_esc(f['title'])}</td>
                  <td><code>{_esc(f['upstream_status'])}</code></td>
                </tr>"""
            )

    chain_cards = []
    for c in chains[:10]:
        chain_cards.append(
            f"""<div class="chain-card">
              <div class="chain-head">
                <strong>{_esc(c.chain_id)}</strong>
                <span class="badge sev-{c.combined_severity.lower()}">{_esc(c.combined_severity)} (score={c.combined_score})</span>
                <span class="muted">Repos: {_esc(', '.join(c.repos))}</span>
              </div>
              <div class="chain-path">{_esc(c.summary)}</div>
            </div>"""
        )

    bench_section = ""
    if benchmark_result:
        bench_section = f"""
        <section class="panel">
          <h2>Historical Nday Ablation Benchmark</h2>
          <div class="kpi-grid">
            <div class="kpi"><div class="kpi-label">Total Score</div><div class="kpi-val">{benchmark_result['total_score']} / {benchmark_result['max_score']}</div></div>
            <div class="kpi"><div class="kpi-label">L1 Location (5pt)</div><div class="kpi-val">{benchmark_result['l1_hits']} / {benchmark_result['benchmark_tracks']}</div></div>
            <div class="kpi"><div class="kpi-label">L2 Intro Commit (4pt)</div><div class="kpi-val">{benchmark_result['l2_hits']} / {benchmark_result['benchmark_tracks']}</div></div>
            <div class="kpi"><div class="kpi-label">Falsifier FP Kill Rate</div><div class="kpi-val">{benchmark_result['falsifier_kill_rate'] * 100:.1f}%</div></div>
          </div>
        </section>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>ArkHound v1.0.0 · OpenHarmony Audit Telemetry</title>
<style>
  :root {{
    --bg: #f2f5f4; --panel: #ffffff; --inset: #e9efed; --border: #d5dfdc; --text: #121b1a;
    --muted: #5f726e; --accent: #0f665d; --accent-soft: #e2f2f0; --ok: #147a57; --warn: #a36114; --crit: #c23b2b;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 28px; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
  header {{ display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 24px; }}
  h1 {{ margin: 0; font-size: 26px; letter-spacing: 0.3px; color: var(--accent); }}
  h2 {{ margin: 0 0 14px; font-size: 16px; color: var(--text); }}
  .subtitle {{ color: var(--muted); font-size: 13px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 22px; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .kpi-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.6px; }}
  .kpi-val {{ font-size: 24px; font-weight: 700; margin-top: 6px; color: var(--text); }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 18px; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; background: #f8fafa; }}
  code {{ background: var(--inset); color: var(--text); padding: 2px 6px; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
  .bar-wrap {{ display: inline-block; width: 110px; height: 8px; background: var(--inset); border-radius: 99px; overflow: hidden; vertical-align: middle; margin-right: 8px; }}
  .bar-fill {{ height: 100%; background: linear-gradient(90deg, #0f665d, #147a57); }}
  .pct {{ font-size: 12px; color: var(--muted); }}
  .ok {{ color: var(--ok); font-weight: 600; }}
  .muted {{ color: var(--muted); }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 11px; font-weight: 600; }}
  .tier-1 {{ background: #e2f2f0; color: #0f665d; }}
  .tier-2 {{ background: #e6eff9; color: #1d4f8a; }}
  .tier-3 {{ background: #fbf1e1; color: #a36114; }}
  .sev-critical {{ background: #c23b2b; color: #ffffff; }}
  .sev-high {{ background: #fceae8; color: #a42f22; }}
  .sev-medium {{ background: #fbf1e1; color: #925510; }}
  .sev-low {{ background: #e2f4ec; color: #0f664b; }}
  .chain-card {{ border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin-bottom: 10px; background: #f8fafa; }}
  .chain-head {{ display: flex; gap: 10px; align-items: center; margin-bottom: 6px; flex-wrap: wrap; }}
  .chain-path {{ font-family: ui-monospace, monospace; font-size: 12px; color: #495b58; }}
</style>
</head>
<body>
  <header>
    <div>
      <h1>ArkHound v1.0.0 &mdash; OpenHarmony Audit Telemetry</h1>
      <div class="subtitle">OHOS Surface Dissection &bull; Baseline Compute Funnel &bull; Isolated Guard Verification &bull; Semantic Git Bisect</div>
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Active SLAM Coverage</div><div class="kpi-val">{overall_cov_pct:.1f}%</div><div class="subtitle">{total_covered} / {total_nodes} entry nodes</div></div>
    <div class="kpi"><div class="kpi-label">Confirmed Findings</div><div class="kpi-val ok">{total_confirmed}</div><div class="subtitle">{total_falsified} false positives killed</div></div>
    <div class="kpi"><div class="kpi-label">KV Cache Hit Rate</div><div class="kpi-val">{tel['cache_hit_rate'] * 100:.1f}%</div><div class="subtitle">{tel['cached_tokens']:,} / {tel['input_tokens']:,} input tokens</div></div>
    <div class="kpi"><div class="kpi-label">Total LLM Spend</div><div class="kpi-val">${tel['total_cost_usd']:.4f}</div><div class="subtitle">{tel['total_calls']} API calls</div></div>
  </section>

  {bench_section}

  <section class="panel">
    <h2>1. Active SLAM Trust-Boundary Coverage by Repository</h2>
    <table>
      <thead><tr><th>Repository</th><th>Total Nodes</th><th>Covered</th><th>Progress</th><th>Pre-Auth Reads</th><th>Confirmed</th><th>Falsified FP</th></tr></thead>
      <tbody>{"".join(cov_rows) or '<tr><td colspan="7" class="muted">No mapped surface nodes yet. Run `arkhound map` first.</td></tr>'}</tbody>
    </table>
  </section>

  <section class="panel">
    <h2>2. VOI-Router Tiered Cost &amp; Prefix Cache Breakdown</h2>
    <table>
      <thead><tr><th>Tier</th><th>Model</th><th>Calls</th><th>Input Tokens</th><th>Cached Tokens</th><th>Output Tokens</th><th>Spend (USD)</th></tr></thead>
      <tbody>{"".join(tier_rows) or '<tr><td colspan="7" class="muted">No LLM calls recorded yet.</td></tr>'}</tbody>
    </table>
  </section>

  <section class="panel">
    <h2>3. Top-3 Per-Repo Confirmed Portfolio (Quota-Optimized)</h2>
    <table>
      <thead><tr><th>Repository</th><th>Severity</th><th>L1 Location</th><th>L2 Intro Commit</th><th>L3 CWE</th><th>Title</th><th>Upstream</th></tr></thead>
      <tbody>{"".join(finding_rows) or '<tr><td colspan="7" class="muted">No SURVIVED findings yet.</td></tr>'}</tbody>
    </table>
  </section>

  <section class="panel">
    <h2>4. Cross-Repo Trust-Boundary Capability Chains</h2>
    {"".join(chain_cards) or '<div class="muted">No multi-hop trust-boundary chains discovered yet.</div>'}
  </section>
</body>
</html>
"""
