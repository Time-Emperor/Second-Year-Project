import html
import json
from datetime import datetime


def _group_by_severity(results: list) -> dict:
    groups = {"High": [], "Medium": [], "Low": [], "None": []}
    for item in results:
        sev = (item.get("severity") or "None").capitalize()
        if sev == "Mid":
            sev = "Medium"
        if sev not in groups:
            sev = "None"
        groups[sev].append(item)
    return groups


def export_html_report(results: list, score_data: dict, output_path: str):
    groups = _group_by_severity(results)
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    score_pct = score_data.get("score_percentage", 0.0)
    passed_checks = score_data.get("passed_checks", 0)
    total_checks = score_data.get("total_checks", len(results))
    exec_time = score_data.get("execution_time_seconds", 0.0)

    section_meta = [
        ("High", "HIGH SEVERITY FINDINGS"),
        ("Medium", "MEDIUM SEVERITY FINDINGS"),
        ("Low", "LOW SEVERITY FINDINGS"),
        ("None", "GENERAL / UNCLASSIFIED FINDINGS"),
    ]

    sections_html = []
    for sev_key, heading in section_meta:
        items = groups[sev_key]
        cards = []
        for r in items:
            rid = html.escape(str(r.get("rule_id", "RULE")))
            cat = html.escape(str(r.get("category", "general")).upper())
            desc = html.escape(str(r.get("description", "")))
            expected = html.escape(str(r.get("expected", "")))
            actual = html.escape(str(r.get("actual", "")))
            err = r.get("error")
            impact = html.escape(str(r.get("impact", "No impact description provided.")))
            remediation = html.escape(str(r.get("remediation", "No remediation steps provided.")))

            passed = bool(r.get("passed"))
            badge_class = "badge-pass" if passed else "badge-fail"
            badge_text = "PASS" if passed else "FAIL"
            notice_html = f'<div class="rule-notice">Notice: {html.escape(str(err))}</div>' if err else ""

            cards.append(f"""
            <details class="rule-card">
                <summary class="rule-summary">
                    <div class="rule-title-row">
                        <span class="rule-id">[{rid}]</span>
                        <span class="rule-desc">{desc}</span>
                        <span class="badge {badge_class}">{badge_text}</span>
                    </div>
                    <div class="rule-meta">
                        <span>Category: <strong>{cat}</strong></span>
                        <span>Expected: <strong>{expected}</strong></span>
                        <span>Actual: <strong>{actual}</strong></span>
                        <span class="click-hint">(click for details)</span>
                    </div>
                </summary>
                {notice_html}
                <div class="rule-details">
                    <div class="detail-block">
                        <strong>What It Does / Security Impact:</strong>
                        <p>{impact}</p>
                    </div>
                    <div class="detail-block">
                        <strong>How to Solve / Remediation:</strong>
                        <p>{remediation}</p>
                    </div>
                </div>
            </details>
            """)

        cards_joined = "\n".join(cards) if cards else '<p class="empty-note">No rules in this severity level.</p>'
        sections_html.append(f"""
        <section class="severity-section" data-section-sev="{sev_key.upper()}">
            <h2>{heading} ({len(items)})</h2>
            {cards_joined}
        </section>
        """)

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>AHHCS Host Hardening Audit Report</title>
<style>
    body {{
        font-family: monospace;
        background: #ffffff;
        color: #000000;
        margin: 0;
        padding: 20px;
    }}
    .report-container {{
        max-width: 1060px;
        margin: 0 auto;
    }}
    .header-box {{
        border: 1px solid #000000;
        padding: 16px 20px;
        margin-bottom: 16px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 16px;
        flex-wrap: wrap;
    }}
    .score-box {{
        text-align: right;
    }}
    .score-value {{
        font-size: 28px;
        font-weight: bold;
    }}
    .severity-section {{
        margin-top: 22px;
    }}
    .rule-card {{
        border: 1px solid #000000;
        margin-bottom: 10px;
        padding: 12px 14px;
        background: #ffffff;
    }}
    .rule-summary {{
        cursor: pointer;
        list-style: none;
    }}
    .rule-summary::-webkit-details-marker {{
        display: none;
    }}
    .rule-title-row {{
        display: flex;
        align-items: center;
        gap: 10px;
        flex-wrap: wrap;
    }}
    .rule-id {{
        font-weight: bold;
    }}
    .rule-desc {{
        flex: 1;
    }}
    .badge {{
        padding: 2px 8px;
        font-weight: bold;
        border: 1px solid #000000;
    }}
    .badge-pass {{
        background: #dcfce7;
        color: #166534;
        border-color: #166534;
    }}
    .badge-fail {{
        background: #fee2e2;
        color: #991b1b;
        border-color: #991b1b;
    }}
    .rule-meta {{
        margin-top: 8px;
        display: flex;
        flex-wrap: wrap;
        gap: 14px;
        font-size: 13px;
    }}
    .click-hint {{
        margin-left: auto;
        color: #4b5563;
        font-size: 12px;
    }}
    .rule-notice {{
        margin-top: 8px;
        color: #991b1b;
        font-size: 13px;
    }}
    .rule-details {{
        margin-top: 12px;
        padding-top: 10px;
        border-top: 1px dashed #000000;
        background: #f9fafb;
        padding: 10px 12px;
    }}
    .detail-block {{
        margin-bottom: 8px;
    }}
    .detail-block:last-child {{
        margin-bottom: 0;
    }}
    .detail-block p {{
        margin: 4px 0 0 0;
        line-height: 1.45;
    }}
    @media print {{
        #ahhcs-top-bar, #ahhcs-severity-bar, .click-hint {{
            display: none !important;
        }}
        details.rule-card[open] .rule-details {{
            display: block;
        }}
    }}
</style>
</head>
<body>
<div class="report-container">
    <div class="header-box">
        <div>
            <h1>AHHCS Host Hardening Audit</h1>
            <div>Automated Compliance and Security Benchmark Report</div>
            <div>Generated: {html.escape(generated_at)} | Checks Passed: {passed_checks}/{total_checks} | Time: {exec_time}s</div>
        </div>
        <div class="score-box">
            <div class="score-value">{score_pct}%</div>
            <div>COMPLIANCE SCORE</div>
        </div>
    </div>
    {"".join(sections_html)}
</div>
</body>
</html>
"""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_doc)


def export_json_output(results: list, score_data: dict):
    payload = {
        "summary": score_data,
        "results": results,
    }
    print(json.dumps(payload, indent=2))