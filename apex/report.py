import html,json
from collections import Counter
from .models import score,grade,SCHEMA_VERSION,CONFIDENCE_LEVELS,classify_confidence
SEV_ORDER=("critical","high","medium","low","info")
DEFAULT_FIX="Review manually and remediate per vendor guidance."
def _groups(findings):
    return {s:[f for f in findings if f.get("severity")==s] for s in SEV_ORDER}
def ensure_confidence(f):
    """Copy of a finding dict with confidence fields filled in. Reports
    written before v1.6.0 lack them; classify from the id so JSON/HTML/
    SARIF/terminal re-emission of an old report still shows confidence.
    Existing valid values are kept untouched."""
    f=dict(f)
    level,reason,verification=classify_confidence(f.get("id",""),f.get("module",""),
                                                  f.get("title",""),f.get("evidence",""))
    if f.get("confidence") not in CONFIDENCE_LEVELS: f["confidence"]=level
    if not f.get("confidence_reason"): f["confidence_reason"]=reason
    if not f.get("verification"): f["verification"]=verification
    return f
def summary(target,findings,chains,tech=None,tech_details=None,pages=None,endpoints=None,crawl=None):
    s=score(findings)
    ordered=sorted(findings,key=lambda f:SEV_ORDER.index(f.severity) if f.severity in SEV_ORDER else len(SEV_ORDER))
    dicts=[]
    for f in ordered:
        d=ensure_confidence(f.to_dict()); d["recommendation"]=d.get("recommendation") or DEFAULT_FIX; dicts.append(d)
    groups=_groups(dicts)
    return {"schema_version":SCHEMA_VERSION,"target":target,"score":s,"grade":grade(s),"tech":tech or [],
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
    for raw in data.get("findings",[]):
        f=ensure_confidence(raw)
        rid=f.get("id") or "apex-finding"
        if rid not in rules:
            rules[rid]={"id":rid,"name":_re.sub(r"[^A-Za-z0-9]","",rid.title()) or "ApexFinding",
                        "shortDescription":{"text":_sanitize(f.get("title",rid))},
                        "fullDescription":{"text":_sanitize(f.get("recommendation") or DEFAULT_FIX)},
                        "defaultConfiguration":{"level":level.get(f.get("severity"),"warning")},
                        "properties":{"module":f.get("module",""),"severity":f.get("severity",""),
                        "confidence":f.get("confidence","")}}
        results.append({"ruleId":rid,"level":level.get(f.get("severity"),"warning"),
            "message":{"text":_sanitize(f"{f.get('title','')}: {f.get('evidence','')}")},
            "locations":[{"physicalLocation":{"artifactLocation":{"uri":target},
                          "region":{"startLine":1}}}],
            "properties":{"severity":f.get("severity",""),"module":f.get("module",""),
                          "confidence":f.get("confidence",""),
                          "confidence_reason":_sanitize(f.get("confidence_reason","")),
                          "verification":_sanitize(f.get("verification",""))}})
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
            f=ensure_confidence(f)
            lines.append(f"[{sev.upper():8}] {f['module']:16} {f['title']} — {f['evidence']} (confidence: {f['confidence']})")
            lines.append(f"{'':11}fix: {f.get('recommendation') or DEFAULT_FIX}")
    for c in data["chains"]: lines.append(f"[CHAIN {c['priority']}] {c['name']}")
    return "\n".join(lines)
def to_json(data):
    """JSON report. schema_version is always present (reports re-emitted
    from an older file gain the current one; the shape is unchanged apart
    from that field)."""
    if isinstance(data,dict):
        data=dict(data)
        if "schema_version" not in data:
            data={"schema_version":SCHEMA_VERSION,**data}
        if isinstance(data.get("findings"),list):
            data["findings"]=[ensure_confidence(f) if isinstance(f,dict) else f
                              for f in data["findings"]]
        if isinstance(data.get("by_severity"),dict):
            data["by_severity"]={k:[ensure_confidence(f) if isinstance(f,dict) else f
                                     for f in v] if isinstance(v,list) else v
                                  for k,v in data["by_severity"].items()}
    return json.dumps(data,indent=2)
# Static inline script: no report data is interpolated into it, so finding
# text can never break out of the script block. Filtering is client-side
# only; the file needs no network and loads no external resources.
_HTML_JS="""<script>
(function(){
  var sev="all",q="";
  var rows=document.querySelectorAll("tr.finding");
  var sections=document.querySelectorAll("section.sev");
  var count=document.getElementById("visible-count");
  function apply(){
    var shown=0;
    rows.forEach(function(r){
      var ok=(sev==="all"||r.getAttribute("data-severity")===sev)
        &&(!q||r.textContent.toLowerCase().indexOf(q)!==-1);
      r.style.display=ok?"":"none"; if(ok)shown++;
    });
    sections.forEach(function(s){
      var any=false;
      s.querySelectorAll("tr.finding").forEach(function(r){
        if(r.style.display!=="none")any=true;});
      s.style.display=any?"":"none";});
    count.textContent=shown+" of "+rows.length+" findings shown";
  }
  document.querySelectorAll("button[data-filter]").forEach(function(b){
    b.addEventListener("click",function(){
      sev=b.getAttribute("data-filter");
      document.querySelectorAll("button[data-filter]").forEach(function(x){
        x.classList.toggle("active",x===b);});
      apply();});});
  document.getElementById("search").addEventListener("input",function(e){
    q=e.target.value.trim().toLowerCase(); apply();});
  apply();
})();
</script>"""
def to_html(data):
    """Standalone interactive HTML report (v1.5.0): inline CSS/JS only, no
    external resources. Severity filter buttons + text search filter the
    finding rows client-side. Every interpolated value is HTML-escaped and
    evidence/titles are sanitized (cookies, tokens, sensitive query values
    redacted); the CLI additionally scrubs auth secrets before writing."""
    esc=lambda v: html.escape(_sanitize(str(v if v is not None else "")),quote=True)
    findings=data.get("findings",[])
    counts=Counter(f.get("severity") for f in findings); mx=max(counts.values(),default=1)
    bars="".join(f'<div>{s} <span class="bar" style="width:{int(300*counts.get(s,0)/mx)}px"></span> {counts.get(s,0)}</div>' for s in SEV_ORDER)
    buttons='<button type="button" data-filter="all" class="active">All (%d)</button>'%len(findings)
    buttons+="".join(f'<button type="button" data-filter="{s}">{s} ({counts.get(s,0)})</button>'
                     for s in SEV_ORDER if counts.get(s))
    groups=data.get("by_severity") or _groups(findings)
    sections=""
    for sev in SEV_ORDER:
        group=groups.get(sev) or []
        if not group: continue
        rows="".join(
            f'<tr class="finding" data-severity="{sev}" data-confidence="{esc(f.get("confidence",""))}">'
            f"<td>{esc(f.get('module',''))}</td><td>{esc(f.get('title',''))}</td>"
            f"<td><b>{esc(f.get('confidence',''))}</b><br>{esc(f.get('confidence_reason',''))}"
            f"<br><i>Verify:</i> {esc(f.get('verification',''))}</td>"
            f"<td>{esc(f.get('evidence',''))}</td>"
            f"<td>{esc(f.get('recommendation') or DEFAULT_FIX)}</td></tr>"
            for f in (ensure_confidence(x) for x in group))
        sections+=(f'<section class="sev" data-severity="{sev}">'
                   f"<h3>{sev.upper()} ({len(group)})</h3>"
                   f"<table><tr><th>Module</th><th>Title</th><th>Confidence</th><th>Evidence</th>"
                   f"<th>Recommendation</th></tr>{rows}</table></section>")
    chains="".join(f"<li><b>{esc(c.get('name',''))}</b> ({esc(c.get('priority',''))}/100) — {esc(c.get('impact',''))}</li>"
                   for c in data.get("chains",[]))
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>APEX report</title><style>
body{{background:#0b1020;color:#e5e7eb;font-family:Arial,Helvetica,sans-serif;margin:40px}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #334155;padding:8px;text-align:left;vertical-align:top}}
.bar{{display:inline-block;height:14px;background:#f43f5e;vertical-align:middle}}h1{{color:#5eead4}}
.controls{{margin:16px 0;display:flex;gap:8px;flex-wrap:wrap;align-items:center}}
button{{background:#1e293b;color:#e5e7eb;border:1px solid #475569;border-radius:6px;padding:6px 12px;cursor:pointer}}
button.active{{background:#0f766e;border-color:#5eead4}}
input[type=search]{{background:#1e293b;color:#e5e7eb;border:1px solid #475569;border-radius:6px;padding:6px 10px;min-width:240px}}
</style></head><body>
<h1>🛡️ APEX Report</h1><p>Target: {esc(data.get('target',''))} · Score: {esc(data.get('score',''))}/100 · Grade: {esc(data.get('grade',''))} · Tech: {esc(', '.join(data.get('tech') or []))} · Schema: {esc(data.get('schema_version',SCHEMA_VERSION))}</p>
<h2>Severity</h2>{bars}<h2>Attack chains</h2><ul>{chains or '<li>None</li>'}</ul>
<h2>Findings by severity</h2>
<div class="controls">{buttons}<input type="search" id="search" placeholder="Search findings…" aria-label="Search findings"><span id="visible-count"></span></div>
{sections or '<p>None</p>'}
<p>Authorized testing only.</p>
{_HTML_JS}
</body></html>"""
