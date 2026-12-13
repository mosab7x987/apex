import html,json
from collections import Counter
from .models import score,grade
SEV_ORDER=("critical","high","medium","low","info")
DEFAULT_FIX="Review manually and remediate per vendor guidance."
def _groups(findings):
    return {s:[f for f in findings if f.get("severity")==s] for s in SEV_ORDER}
def summary(target,findings,chains,tech=None,tech_details=None,pages=None,endpoints=None,crawl=None):
    s=score(findings)
    ordered=sorted(findings,key=lambda f:SEV_ORDER.index(f.severity) if f.severity in SEV_ORDER else len(SEV_ORDER))
    dicts=[]
    for f in ordered:
        d=f.to_dict(); d["recommendation"]=d.get("recommendation") or DEFAULT_FIX; dicts.append(d)
    groups=_groups(dicts)
    return {"target":target,"score":s,"grade":grade(s),"tech":tech or [],
            "tech_details":tech_details or [],"pages":pages or [],
            "endpoints":endpoints or [],"crawl":crawl or {},
            "counts":{k:len(v) for k,v in groups.items() if v},
            "by_severity":groups,"findings":dicts,"chains":chains}
def gate_failed(data,fail_on):
    """True when any finding is at or above the --fail-on severity."""
    if not fail_on: return False
    threshold=SEV_ORDER.index(fail_on)
    return any(f.get("severity") in SEV_ORDER and SEV_ORDER.index(f["severity"])<=threshold
               for f in data.get("findings",[]))
import re as _re
_SENSITIVE_Q=_re.compile(r"(?i)([?&](?:token|key|secret|password|passwd|session|auth|api[_-]?key)=)[^&\s\"']+")
_CRED_RE=_re.compile(r"(?i)\b(cookie|authorization|set-cookie)\s*:\s*[^\s,;]+(?:[^\n]*)?")
_TOKEN_RE=_re.compile(r"\b(?:sk_live_|sk-|gh[pousr]_|AKIA|AIza|xox[baprs]-)[A-Za-z0-9_\-]{8,}")
def _sanitize(text):
    text=_SENSITIVE_Q.sub(r"\1[redacted]",str(text or ""))
    text=_CRED_RE.sub(lambda m:m.group(1)+": [redacted]",text)
    text=_TOKEN_RE.sub("[redacted]",text)
    return text[:500]
def to_sarif(data):
    """SARIF 2.1.0 export. Messages are sanitized so cookies/secrets and
    sensitive query values never reach CI logs."""
    from . import __version__
    level={"critical":"error","high":"error","medium":"warning","low":"note","info":"note"}
    rules={}; results=[]
    target=_sanitize(data.get("target",""))
    for f in data.get("findings",[]):
        rid=f.get("id") or "apex-finding"
        if rid not in rules:
            rules[rid]={"id":rid,"name":_re.sub(r"[^A-Za-z0-9]","",rid.title()) or "ApexFinding",
                        "shortDescription":{"text":_sanitize(f.get("title",rid))},
                        "fullDescription":{"text":_sanitize(f.get("recommendation") or DEFAULT_FIX)},
                        "defaultConfiguration":{"level":level.get(f.get("severity"),"warning")},
                        "properties":{"module":f.get("module",""),"severity":f.get("severity","")}}
        results.append({"ruleId":rid,"level":level.get(f.get("severity"),"warning"),
            "message":{"text":_sanitize(f"{f.get('title','')}: {f.get('evidence','')}")},
            "locations":[{"physicalLocation":{"artifactLocation":{"uri":target},
                          "region":{"startLine":1}}}],
            "properties":{"severity":f.get("severity",""),"module":f.get("module","")}})
    doc={"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0",
         "runs":[{"tool":{"driver":{"name":"APEX","version":__version__,
                  "informationUri":"https://github.com/mosab7x987/apex",
                  "rules":list(rules.values())}},"results":results}]}
    return json.dumps(doc,indent=2)
def terminal(data):
    tech=", ".join(f"{d['name']}({d.get('confidence','?')})" for d in data.get("tech_details") or []) \
        or ", ".join(data.get("tech") or []) or "-"
    crawl=data.get("crawl") or {}
    crawl_note=f"  pages={len(data.get('pages') or [])} endpoints={len(data.get('endpoints') or [])}" if crawl else ""
    lines=[f"APEX  target={data['target']}  score={data['score']}/100 grade={data['grade']}",
           f"tech={tech}  findings={len(data['findings'])}  chains={len(data['chains'])}{crawl_note}"]
    groups=data.get("by_severity") or _groups(data.get("findings",[]))
    for sev in SEV_ORDER:
        group=groups.get(sev) or []
        if not group: continue
        lines.append(f"== {sev.upper()} ({len(group)}) ==")
        for f in group:
            lines.append(f"[{sev.upper():8}] {f['module']:16} {f['title']} — {f['evidence']}")
            lines.append(f"{'':11}fix: {f.get('recommendation') or DEFAULT_FIX}")
    for c in data["chains"]: lines.append(f"[CHAIN {c['priority']}] {c['name']}")
    return "\n".join(lines)
def to_json(data): return json.dumps(data,indent=2)
def to_html(data):
    counts=Counter(f["severity"] for f in data["findings"]); mx=max(counts.values(),default=1)
    bars="".join(f'<div>{s} <span class="bar" style="width:{int(300*counts.get(s,0)/mx)}px"></span> {counts.get(s,0)}</div>' for s in SEV_ORDER)
    groups=data.get("by_severity") or _groups(data.get("findings",[]))
    sections=""
    for sev in SEV_ORDER:
        group=groups.get(sev) or []
        if not group: continue
        rows="".join(f"<tr><td>{html.escape(f['module'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['evidence'])}</td><td>{html.escape(f.get('recommendation') or DEFAULT_FIX)}</td></tr>" for f in group)
        sections+=f"<h3>{sev.upper()} ({len(group)})</h3><table><tr><th>Module</th><th>Title</th><th>Evidence</th><th>Recommendation</th></tr>{rows}</table>"
    chains="".join(f"<li><b>{html.escape(c['name'])}</b> ({c['priority']}/100) — {html.escape(c['impact'])}</li>" for c in data["chains"])
    return f"""<!doctype html><html><head><meta charset=utf-8><title>APEX report</title><style>
body{{background:#0b1020;color:#e5e7eb;font-family:Arial;margin:40px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #334155;padding:8px}}
.bar{{display:inline-block;height:14px;background:#f43f5e;vertical-align:middle}}h1{{color:#5eead4}}</style></head><body>
<h1>🛡️ APEX Report</h1><p>Target: {html.escape(data['target'])} · Score: {data['score']}/100 · Grade: {data['grade']} · Tech: {html.escape(', '.join(data['tech']))}</p>
<h2>Severity</h2>{bars}<h2>Attack chains</h2><ul>{chains or '<li>None</li>'}</ul>
<h2>Findings by severity</h2>{sections or '<p>None</p>'}
<p>Authorized testing only.</p></body></html>"""
