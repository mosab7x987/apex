import html,json
from collections import Counter
from .models import score,grade
def summary(target,findings,chains,tech=None):
    s=score(findings); counts=Counter(f.severity for f in findings)
    return {"target":target,"score":s,"grade":grade(s),"tech":tech or [],"counts":dict(counts),
            "findings":[f.to_dict() for f in findings],"chains":chains}
def terminal(data):
    lines=[f"APEX  target={data['target']}  score={data['score']}/100 grade={data['grade']}",
           f"tech={', '.join(data['tech']) or '-'}  findings={len(data['findings'])}  chains={len(data['chains'])}"]
    for f in data["findings"]: lines.append(f"[{f['severity'].upper():8}] {f['module']:16} {f['title']} — {f['evidence']}")
    for c in data["chains"]: lines.append(f"[CHAIN {c['priority']}] {c['name']}")
    return "\n".join(lines)
def to_json(data): return json.dumps(data,indent=2)
def to_html(data):
    counts=Counter(f["severity"] for f in data["findings"]); mx=max(counts.values(),default=1)
    bars="".join(f'<div>{s} <span class="bar" style="width:{int(300*counts.get(s,0)/mx)}px"></span> {counts.get(s,0)}</div>' for s in ("critical","high","medium","low","info"))
    rows="".join(f"<tr><td>{html.escape(f['severity'])}</td><td>{html.escape(f['module'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'])}</td><td>{html.escape(f['recommendation'])}</td></tr>" for f in data["findings"])
    chains="".join(f"<li><b>{html.escape(c['name'])}</b> ({c['priority']}/100) — {html.escape(c['impact'])}</li>" for c in data["chains"])
    return f"""<!doctype html><html><head><meta charset=utf-8><title>APEX report</title><style>
body{{background:#0b1020;color:#e5e7eb;font-family:Arial;margin:40px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #334155;padding:8px}}
.bar{{display:inline-block;height:14px;background:#f43f5e;vertical-align:middle}}h1{{color:#5eead4}}</style></head><body>
<h1>🛡️ APEX Report</h1><p>Target: {html.escape(data['target'])} · Score: {data['score']}/100 · Grade: {data['grade']} · Tech: {html.escape(', '.join(data['tech']))}</p>
<h2>Severity</h2>{bars}<h2>Attack chains</h2><ul>{chains or '<li>None</li>'}</ul>
<h2>Findings</h2><table><tr><th>Severity</th><th>Module</th><th>Title</th><th>Evidence</th><th>Recommendation</th></tr>{rows}</table>
<p>Authorized testing only.</p></body></html>"""
