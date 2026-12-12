import json,os,urllib.request
def plan(findings,chains):
    steps=[]
    for c in chains: steps.append(f"Validate chain first: {c['name']} (priority {c['priority']}).")
    for f in sorted(findings,key=lambda x:{"critical":0,"high":1,"medium":2,"low":3,"info":4}[x.severity])[:8]:
        steps.append(f"Verify {f.severity} finding: {f.title} — {f.evidence}")
    if not steps: steps.append("No findings: expand recon scope, authenticated crawling, and parameter discovery.")
    return steps
def ai_plan(findings,chains):
    key=os.environ.get("APEX_API_KEY"); model=os.environ.get("APEX_MODEL","gpt-4o-mini")
    base=os.environ.get("APEX_BASE_URL","https://api.openai.com/v1").rstrip("/")
    if not key: return None
    prompt="You are a bug bounty planner. Given findings and chains, list next validation steps only, authorized testing. Findings: "+json.dumps([f.to_dict() for f in findings])+" Chains: "+json.dumps(chains)
    req=urllib.request.Request(base+"/chat/completions",data=json.dumps({"model":model,"messages":[{"role":"user","content":prompt}]}).encode(),
        headers={"Authorization":"Bearer "+key,"Content-Type":"application/json"})
    with urllib.request.urlopen(req,timeout=60) as r:
        return json.loads(r.read())["choices"][0]["message"]["content"]
