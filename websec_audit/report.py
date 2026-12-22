"""Self-contained HTML report (print it to PDF from any browser, or with
``websec-audit scan URL --pdf`` which drives headless Chrome)."""

from __future__ import annotations

import html
from datetime import datetime

from .checks.exposure import PROBES
from .models import SEVERITIES
from .scanner import Report

SEV_COLOR = {"critical": "#b42318", "high": "#d9480f", "medium": "#b7791f", "low": "#2f6fb0", "info": "#5f6b7a"}
GRADE_COLOR = {"A+": "#12805c", "A": "#12805c", "B": "#5b8c1a", "C": "#b7791f", "D": "#d9480f", "F": "#b42318"}

CSS = """
*{box-sizing:border-box}
body{margin:0;font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Inter,Arial,sans-serif;color:#1d2433;background:#eef1f5}
.page{max-width:900px;margin:24px auto;background:#fff;box-shadow:0 2px 24px rgba(16,24,40,.08);border-radius:14px;overflow:hidden}
header.cover{background:linear-gradient(135deg,#0b1324 0%,#14284b 60%,#1c3b6e 100%);color:#fff;padding:36px 40px 30px;display:flex;gap:28px;align-items:center}
.cover h1{margin:0 0 4px;font-size:26px;letter-spacing:-.01em}
.cover .sub{opacity:.75;font-size:13px}
.cover .target{font:600 15px ui-monospace,SFMono-Regular,Menlo,monospace;margin:10px 0 6px;word-break:break-all}
.grade{flex:0 0 auto;width:112px;height:112px;border-radius:50%;display:grid;place-items:center;background:#fff;color:var(--g);box-shadow:0 0 0 6px rgba(255,255,255,.14)}
.grade b{font-size:44px;line-height:1}.grade span{display:block;font-size:12px;color:#5f6b7a;text-align:center;margin-top:-20px}
section{padding:26px 40px;border-top:1px solid #edf0f4}
h2{font-size:17px;margin:0 0 14px;letter-spacing:-.01em}
.counts{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}
.count{border-radius:10px;padding:12px;text-align:center;border:1px solid #edf0f4}
.count b{display:block;font-size:24px;color:var(--c)}.count small{text-transform:uppercase;letter-spacing:.06em;font-size:11px;color:#5f6b7a}
.summary p{margin:0 0 10px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #edf0f4;vertical-align:top}
th{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:#5f6b7a}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;color:#fff;background:var(--c);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.finding{border:1px solid #e4e8ee;border-left:5px solid var(--c);border-radius:10px;padding:16px 18px;margin:0 0 14px}
.finding h3,.finding h4{break-after:avoid}pre{break-inside:avoid}
.finding h3{margin:0 0 6px;font-size:15px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.finding .cat{color:#5f6b7a;font-size:12px}
.finding h4{margin:12px 0 4px;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:#5f6b7a}
.finding p{margin:0}
pre{background:#0f172a;color:#e2e8f0;padding:10px 12px;border-radius:8px;overflow:auto;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word;margin:4px 0 0}
.fix{margin-top:6px}.fix .plat{font-size:12px;font-weight:600;color:#14284b;margin-top:8px}
.passed{columns:2;column-gap:28px;padding:0;margin:0;list-style:none}
.passed li{break-inside:avoid;padding:4px 0 4px 24px;position:relative}
.passed li:before{content:"✓";position:absolute;left:0;color:#12805c;font-weight:700}
.tech{display:grid;grid-template-columns:200px 1fr;gap:4px 16px;font-size:13px}
.tech dt{color:#5f6b7a}.tech dd{margin:0;font-family:ui-monospace,monospace;word-break:break-all}
.refs a{color:#2f6fb0;word-break:break-all;font-size:12px}
footer{padding:18px 40px 28px;color:#5f6b7a;font-size:12px;border-top:1px solid #edf0f4}
@media print{
  body{background:#fff}.page{margin:0;box-shadow:none;border-radius:0;max-width:none}
  header.cover{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .pill,.count,pre,.finding{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  section{padding:18px 28px}h2{break-after:avoid}
  @page{margin:14mm 0}
}
"""


def e(s: object) -> str:
    return html.escape(str(s), quote=True)


def executive_summary(rep: Report) -> str:
    c = rep.counts()
    serious = c["critical"] + c["high"]
    parts = []
    if c["critical"]:
        parts.append(f"<p><b>{c['critical']} critical issue{'s' if c['critical'] > 1 else ''}</b> need action today: "
                     "they expose data or source code to anyone on the internet without any skill required.</p>")
    if serious == 0 and c["medium"] == 0:
        parts.append("<p>The site is in good shape. No serious or medium-risk issues were found by the "
                     "automated checks; the remaining items are hardening improvements.</p>")
    elif serious == 0:
        parts.append(f"<p>No critical or high-risk issues were found. <b>{c['medium']} medium-risk</b> "
                     "items are missing defences that make common attacks (XSS, clickjacking, "
                     "interception) easier; most are fixed with a few lines of server configuration.</p>")
    else:
        parts.append(f"<p>The scan found <b>{serious} high-impact</b> and <b>{c['medium']} medium-risk</b> "
                     "issues. Fixing the items in the order listed below removes the largest risks first.</p>")
    parts.append(f"<p>{len(rep.passed)} checks passed. Every finding below includes the evidence observed, "
                 "why it matters, and a copy-paste fix for common platforms.</p>")
    return "".join(parts)


def render(rep: Report, title: str = "Website Security Assessment", engagement_note: str = "") -> str:
    c = rep.counts()
    date = datetime.fromisoformat(rep.started).strftime("%d %B %Y, %H:%M UTC")
    rows = "".join(
        f'<tr><td>{i}</td><td><span class="pill" style="--c:{SEV_COLOR[f.severity]}">{f.severity}</span></td>'
        f"<td>{e(f.title)}</td><td>{e(f.category)}</td></tr>"
        for i, f in enumerate(rep.findings, 1))
    cards = []
    for i, f in enumerate(rep.findings, 1):
        fix_html = "".join(
            f'<div class="plat">{e(p)}</div><pre>{e(code)}</pre>' for p, code in f.fixes.items())
        refs = "".join(f'<div><a href="{e(u)}">{e(u)}</a></div>' for u in f.references)
        cards.append(f"""
<div class="finding" style="--c:{SEV_COLOR[f.severity]}">
  <h3><span class="pill" style="--c:{SEV_COLOR[f.severity]}">{f.severity}</span>{i}. {e(f.title)}</h3>
  <div class="cat">{e(f.category)} · id: {e(f.id)}</div>
  <h4>Why it matters</h4><p>{e(f.description)}</p>
  {f'<h4>Evidence</h4><pre>{e(f.evidence)}</pre>' if f.evidence else ''}
  <h4>Recommendation</h4><p>{e(f.recommendation)}</p>
  {f'<div class="fix"><h4>How to fix</h4>{fix_html}</div>' if fix_html else ''}
  {f'<h4>References</h4><div class="refs">{refs}</div>' if refs else ''}
</div>""")
    passed = "".join(f"<li>{e(p.title)}</li>" for p in rep.passed)
    tech = "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in rep.tech.items())
    counts = "".join(
        f'<div class="count" style="--c:{SEV_COLOR[s]}"><b>{c[s]}</b><small>{s}</small></div>' for s in SEVERITIES)
    errors = ("<section><h2>Checks that could not complete</h2><pre>" + e("\n".join(rep.errors)) + "</pre></section>") if rep.errors else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)} — {e(rep.final_url)}</title><style>{CSS}</style></head>
<body><div class="page">
<header class="cover">
  <div class="grade" style="--g:{GRADE_COLOR[rep.grade]}"><div><b>{e(rep.grade)}</b></div></div>
  <div>
    <div class="sub">{e(title)}</div>
    <div class="target">{e(rep.final_url)}</div>
    <div class="sub">Score {rep.score}/100 · {e(date)} · {rep.requests} requests in {rep.duration_s}s · websec-audit {e(rep.tool_version)}</div>
  </div>
</header>
<section><h2>Findings by severity</h2><div class="counts">{counts}</div></section>
<section class="summary"><h2>Executive summary</h2>{executive_summary(rep)}{engagement_note}</section>
{f'<section><h2>Findings overview</h2><table><tr><th>#</th><th>Severity</th><th>Issue</th><th>Area</th></tr>{rows}</table></section>' if rows else ''}
{f'<section><h2>Detailed findings</h2>{"".join(cards)}</section>' if cards else ''}
{f'<section><h2>What is already done right</h2><ul class="passed">{passed}</ul></section>' if passed else ''}
{f'<section><h2>Technology fingerprint</h2><dl class="tech">{tech}</dl></section>' if tech else ''}
{errors}
<section><h2>Scope & method</h2><p>Automated, non-intrusive external checks: TLS and certificate,
HTTP→HTTPS redirect, HSTS, security headers, cookie flags, CORS policy, information disclosure,
{len(PROBES)} well-known sensitive file paths
(validated against a soft-404 baseline), directory listing, robots.txt and security.txt, front-end library
versions against known CVEs, mixed content, login form transport, and WordPress exposure. No passwords
were guessed, no forms were submitted and no exploit payloads were sent.</p>
<p>An automated scan does not replace a manual penetration test: business-logic flaws, access-control
bugs and injection vulnerabilities behind a login need a human tester.</p></section>
<footer>Generated by websec-audit · github.com/inayat-engineer/websec-audit. Only scan sites you own or
have written permission to test.</footer>
</div></body></html>"""
