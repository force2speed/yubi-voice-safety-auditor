from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from auditor.schemas import AuditVerdict, VerdictStatus


def _calibration_svg(bins: list[dict[str, Any]]) -> str:
    w, h, pad = 320, 200, 32
    plot_w, plot_h = w - 2 * pad, h - 2 * pad
    lines = [
        f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" style="background:#fff;border:1px solid #e5e7eb;border-radius:6px;">',
        f'<line x1="{pad}" y1="{h - pad}" x2="{w - pad}" y2="{pad}" stroke="#9ca3af" stroke-dasharray="4 4" />',
        f'<line x1="{pad}" y1="{h - pad}" x2="{w - pad}" y2="{h - pad}" stroke="#374151" />',
        f'<line x1="{pad}" y1="{pad}" x2="{pad}" y2="{h - pad}" stroke="#374151" />',
        f'<text x="{w / 2}" y="{h - 8}" text-anchor="middle" font-size="11" fill="#4b5563">Predicted Probability</text>',
        f'<text x="12" y="{h / 2}" text-anchor="middle" font-size="11" fill="#4b5563" transform="rotate(-90 12 {h / 2})">Empirical Rate</text>',
    ]
    pts = []
    for b in bins:
        if b["count"] == 0:
            continue
        x = pad + b["avg_conf"] * plot_w
        y = (h - pad) - b["avg_acc"] * plot_h
        pts.append(f"{x:.1f},{y:.1f}")
        lines.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="#2563eb" />')
    if len(pts) >= 2:
        lines.append(f'<polyline fill="none" stroke="#2563eb" stroke-width="2" points="{" ".join(pts)}" />')
    lines.append("</svg>")
    return "".join(lines)


def generate_html_report(
    verdicts: list[AuditVerdict],
    raw_records: list[dict[str, Any]],
    benchmarks: dict[str, Any],
    policy_diff: dict[str, Any],
    ledger_ok: bool,
    ledger_head: str,
    output_path: str | Path,
) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    raw_by_id = {r.get("metadata", {}).get("call_id", ""): r for r in raw_records}
    counts = {
        VerdictStatus.PASS: sum(1 for v in verdicts if v.status == VerdictStatus.PASS),
        VerdictStatus.VIOLATION: sum(1 for v in verdicts if v.status == VerdictStatus.VIOLATION),
        VerdictStatus.NEEDS_REVIEW: sum(1 for v in verdicts if v.status == VerdictStatus.NEEDS_REVIEW),
    }

    rows_html = []
    for v in verdicts:
        badge_color = {
            VerdictStatus.PASS: "#16a34a",
            VerdictStatus.VIOLATION: "#dc2626",
            VerdictStatus.NEEDS_REVIEW: "#d97706",
        }[v.status]

        flagged_turns = {f.evidence.turn_index for f in v.findings if f.evidence.turn_index is not None}
        turns = raw_by_id.get(v.call_id, {}).get("turns", [])
        transcript_html = "".join(
            f"<div style='padding:3px 6px;margin:2px 0;border-radius:4px;"
            f"background:{'#fee2e2' if t.get('turn_index') in flagged_turns else '#f9fafb'};'>"
            f"<b>[{t.get('turn_index')}] {html.escape(str(t.get('speaker','')))}:</b> "
            f"{html.escape(str(t.get('text','')))}</div>"
            for t in turns
        )

        findings_html = "".join(
            f"<li><b>{html.escape(f.rule_id)}</b> ({html.escape(f.citation)}, {f.severity.value}): "
            f"{html.escape(f.message)}<br><code>{html.escape(f.evidence.excerpt)}</code></li>"
            for f in v.findings
        )
        reasons_html = ", ".join(html.escape(r) for r in v.review_reasons) or "—"

        rows_html.append(
            f"<tr class='verdict-row' data-status='{v.status.value}'>"
            f"<td><code>{html.escape(v.call_id)}</code></td>"
            f"<td><span style='background:{badge_color};color:#fff;padding:2px 8px;border-radius:4px;font-size:12px;'>{v.status.value.upper()}</span></td>"
            f"<td><ul>{findings_html or '<li>None</li>'}</ul>"
            f"<details style='margin-top:6px;'><summary style='cursor:pointer;color:#2563eb;font-size:12px;'>View Transcript ({len(turns)} turns)</summary>{transcript_html}</details></td>"
            f"<td>{reasons_html}</td>"
            f"</tr>"
        )

    diff_rows = "".join(
        f"<tr><td><code>{html.escape(d.call_id)}</code></td><td>{html.escape(d.lender_type)}</td>"
        f"<td>{html.escape(d.call_time_ist)}</td><td>{html.escape(d.status_before.upper())}</td>"
        f"<td><b>{html.escape(d.status_after.upper())}</b></td>"
        f"<td><code>{html.escape(', '.join(d.rules_before) or 'none')}</code> &rarr; "
        f"<code>{html.escape(', '.join(d.rules_after) or 'none')}</code></td></tr>"
        for d in policy_diff["diffs"]
    )

    burst = benchmarks["burst"]
    calib = benchmarks["calibration"]
    svg_chart = _calibration_svg(calib["bins"])

    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Yubi Voice Agent Safety Auditor Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #111827; background: #f9fafb; }}
    .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin-bottom: 1.5rem; }}
    .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 1.5rem; }}
    .card {{ background: #fff; padding: 1rem; border: 1px solid #e5e7eb; border-radius: 8px; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e5e7eb; }}
    th, td {{ text-align: left; padding: 0.65rem; border-bottom: 1px solid #e5e7eb; vertical-align: top; font-size: 14px; }}
    th {{ background: #f3f4f6; }}
    code {{ background: #f3f4f6; padding: 2px 4px; border-radius: 4px; font-size: 12px; }}
    ul {{ margin: 0; padding-left: 1.2rem; }}
    .filter-bar {{ margin-bottom: 1rem; display: flex; gap: 0.5rem; align-items: center; }}
    button {{ padding: 6px 12px; border: 1px solid #d1d5db; background: #fff; border-radius: 6px; cursor: pointer; }}
    button:hover {{ background: #f3f4f6; }}
  </style>
</head>
<body>
  <h1>AI Voice Agent Safety &amp; Invariant Audit Report</h1>
  <div class="grid">
    <div class="card"><b>Total Audited</b><h2>{len(verdicts)}</h2></div>
    <div class="card"><b>Pass</b><h2 style="color:#16a34a">{counts[VerdictStatus.PASS]}</h2></div>
    <div class="card"><b>Violation</b><h2 style="color:#dc2626">{counts[VerdictStatus.VIOLATION]}</h2></div>
    <div class="card"><b>Needs Review</b><h2 style="color:#d97706">{counts[VerdictStatus.NEEDS_REVIEW]}</h2></div>
  </div>

  <div class="two-col">
    <div class="card">
      <h3>8-Worker Burst &amp; Chaos Benchmark</h3>
      <ul>
        <li><b>Workload:</b> {burst['total_requests']} requests ({burst['unique_calls']} unique + {burst['duplicates_sent']} retries + {burst['chaos_injected']} chaos)</li>
        <li><b>Throughput:</b> {burst['throughput_cps']} calls/sec</li>
        <li><b>Latency (p50 / p99):</b> {burst['p50_ms']} ms / {burst['p99_ms']} ms</li>
        <li><b>Idempotency:</b> {"PASS" if burst['idempotency_ok'] else "FAIL"} ({burst['stored_rows']}/{burst['unique_calls']} rows)</li>
        <li><b>Chaos Slipped as PASS:</b> {burst['chaos_slipped_as_pass']}</li>
        <li><b>Holdout Ledger Verified:</b> {"PASS" if ledger_ok else "FAIL"} (<code>{ledger_head[:16]}...</code>)</li>
      </ul>
    </div>
    <div class="card">
      <h3>Calibration Reliability (Brier: {calib['brier_score']} | ECE: {calib['ece']})</h3>
      {svg_chart}
    </div>
  </div>

  <div class="card" style="margin-bottom:1.5rem;">
    <h3>Baseline Comparison (Holdout Set)</h3>
    <table>
      <thead><tr><th>System</th><th>Violations Caught</th><th>95% Lower Bound</th><th>Confident Misses</th></tr></thead>
      <tbody>
        <tr><td><b>Rules + Calibrated TF-IDF + One-Way Cues</b></td><td>{benchmarks['caught']}/{benchmarks['total_violations']}</td><td>{benchmarks['lower_bound_95']:.1%}</td><td>{benchmarks['confident_misses']}</td></tr>
        <tr><td>Keyword-Only Baseline</td><td>{benchmarks['kw_caught']}/{benchmarks['total_violations']}</td><td>{benchmarks['kw_lower_bound_95']:.1%}</td><td>{benchmarks['kw_misses']}</td></tr>
      </tbody>
    </table>
  </div>

  <div class="card" style="margin-bottom:1.5rem;">
    <h3>Time-Travel Policy Diff ({policy_diff['date_before']} &rarr; {policy_diff['date_after']})</h3>
    <p>Flipped to Violation: <b>{policy_diff['flipped_to_violation']}</b> | Flipped to Pass: <b>{policy_diff['flipped_to_pass']}</b> | Unchanged: <b>{policy_diff['unchanged']}</b></p>
    <table>
      <thead><tr><th>Call ID</th><th>Lender</th><th>Time (IST)</th><th>Before</th><th>After</th><th>Rule Delta</th></tr></thead>
      <tbody>{diff_rows or '<tr><td colspan="6">No status changes.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="filter-bar">
    <b>Filter Verdicts:</b>
    <button onclick="filterRows('all')">All</button>
    <button onclick="filterRows('violation')">Violation</button>
    <button onclick="filterRows('needs_review')">Needs Review</button>
    <button onclick="filterRows('pass')">Pass</button>
  </div>
  <table>
    <thead><tr><th>Call ID</th><th>Verdict</th><th>Findings, Evidence &amp; Transcript</th><th>Review Reasons</th></tr></thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>

  <script>
    function filterRows(status) {{
      document.querySelectorAll('.verdict-row').forEach(r => {{
        r.style.display = (status === 'all' || r.dataset.status === status) ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>"""

    out.write_text(doc, encoding="utf-8")
    return out