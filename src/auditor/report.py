from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from auditor.schemas import AuditVerdict, VerdictStatus


def generate_html_report(
    verdicts: list[AuditVerdict],
    benchmarks: dict[str, Any],
    ledger_ok: bool,
    ledger_head: str,
    output_path: str | Path,
) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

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

        findings_html = "".join(
            f"<li><b>{html.escape(f.rule_id)}</b> ({html.escape(f.citation)}, {f.severity.value}): "
            f"{html.escape(f.message)}<br><code>{html.escape(f.evidence.excerpt)}</code></li>"
            for f in v.findings
        )
        reasons_html = ", ".join(html.escape(r) for r in v.review_reasons) or "—"

        rows_html.append(
            f"<tr>"
            f"<td><code>{html.escape(v.call_id)}</code></td>"
            f"<td><span style='background:{badge_color};color:#fff;padding:2px 8px;border-radius:4px;font-size:12px;'>{v.status.value.upper()}</span></td>"
            f"<td><ul>{findings_html or '<li>None</li>'}</ul></td>"
            f"<td>{reasons_html}</td>"
            f"</tr>"
        )

    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Yubi Voice Agent Safety Auditor Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #111827; background: #f9fafb; }}
    .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin-bottom: 1.5rem; }}
    .card {{ background: #fff; padding: 1rem; border: 1px solid #e5e7eb; border-radius: 8px; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e5e7eb; }}
    th, td {{ text-align: left; padding: 0.75rem; border-bottom: 1px solid #e5e7eb; vertical-align: top; }}
    th {{ background: #f3f4f6; }}
    code {{ background: #f3f4f6; padding: 2px 4px; border-radius: 4px; font-size: 12px; }}
    ul {{ margin: 0; padding-left: 1.2rem; }}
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
  <div class="card" style="margin-bottom:1.5rem;">
    <h3>Empirical Benchmarks &amp; Ledger Integrity</h3>
    <ul>
      <li><b>Throughput:</b> {benchmarks['throughput_cps']:.1f} calls/sec ({benchmarks['bench_calls']} calls)</li>
      <li><b>Latency (p50 / p99):</b> {benchmarks['p50_ms']:.2f} ms / {benchmarks['p99_ms']:.2f} ms</li>
      <li><b>Holdout Violation Detection (Flagged or Reviewed):</b> {benchmarks['caught']}/{benchmarks['total_violations']} (95% Clopper-Pearson lower bound: {benchmarks['lower_bound_95']:.1%})</li>
      <li><b>Confident Misses (Violation Passed):</b> {benchmarks['confident_misses']}</li>
      <li><b>Hash-Chained Ledger Verified:</b> {"PASS" if ledger_ok else "FAIL"} (head: <code>{ledger_head[:16]}...</code>)</li>
    </ul>
  </div>
  <div class="card" style="margin-bottom:1.5rem;">
    <h3>Baseline Comparison (Holdout Set)</h3>
    <table>
      <thead>
        <tr><th>System</th><th>Violations Caught</th><th>95% Lower Bound</th><th>Confident Misses</th></tr>
      </thead>
      <tbody>
        <tr>
          <td><b>Rules + Calibrated TF-IDF + One-Way Cues</b></td>
          <td>{benchmarks['caught']}/{benchmarks['total_violations']}</td>
          <td>{benchmarks['lower_bound_95']:.1%}</td>
          <td>{benchmarks['confident_misses']}</td>
        </tr>
        <tr>
          <td>Keyword-Only Baseline</td>
          <td>{benchmarks['kw_caught']}/{benchmarks['total_violations']}</td>
          <td>{benchmarks['kw_lower_bound_95']:.1%}</td>
          <td>{benchmarks['kw_misses']}</td>
        </tr>
      </tbody>
    </table>
  </div>
  <table>
    <thead><tr><th>Call ID</th><th>Verdict</th><th>Findings &amp; Evidence</th><th>Review Reasons</th></tr></thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
</body>
</html>"""

    out.write_text(doc, encoding="utf-8")
    return out