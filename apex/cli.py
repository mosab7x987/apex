import argparse,json,sys
from .demo import demo_context
from .modules import run_checks
from .chain import correlate
from .report import summary,terminal,to_json,to_html
from .poc import hackerone_report,csrf_poc,chain_report
from .agent import plan,ai_plan
def emit(data,args):
    print(terminal(data))
    print("\nNext steps:")
    for s in plan_from(data): print(" -",s)
    if getattr(args,"json",None): open(args.json,"w").write(to_json(data)); print("JSON:",args.json)
    if getattr(args,"html",None): open(args.html,"w").write(to_html(data)); print("HTML:",args.html)
    if getattr(args,"poc_dir",None):
        import os;os.makedirs(args.poc_dir,exist_ok=True)
        for i,f in enumerate(data["findings"]):
            from .models import Finding
            open(f"{args.poc_dir}/finding-{i}.md","w").write(hackerone_report(Finding(**f)))
        for i,c in enumerate(data["chains"]): open(f"{args.poc_dir}/chain-{i}.md","w").write(chain_report(c,data["target"]))
        print("PoCs:",args.poc_dir)
def plan_from(data):
    from .models import Finding
    findings=[Finding(**f) for f in data["findings"]]
    try:
        ai=ai_plan(findings,data["chains"])
        if ai: return [ai]
    except Exception as e: print("[!] AI planner failed, deterministic fallback:",e)
    return plan(findings,data["chains"])
def require_auth(args):
    if not args.i_am_authorized:
        print("Refusing: real targets require --i-am-authorized (only test systems you own or are authorized to test).",file=sys.stderr); return False
    return True
def main(argv=None):
    p=argparse.ArgumentParser(prog="apex",description="APEX authorized offensive-security platform")
    sub=p.add_subparsers(dest="cmd",required=True)
    for name in ("demo","scan","recon","report"):
        s=sub.add_parser(name)
        if name in ("scan","recon","report"): s.add_argument("target")
        s.add_argument("--i-am-authorized",action="store_true");s.add_argument("--json");s.add_argument("--html")
        s.add_argument("--threads",type=int,default=10);s.add_argument("--timeout",type=int,default=10)
        s.add_argument("--cookie");s.add_argument("--poc-dir")
    args=p.parse_args(argv)
    if args.cmd=="demo":
        ctx=demo_context(); findings=run_checks(ctx)
        # attach CSRF PoC evidence
        data=summary(ctx.url,findings,correlate(findings),ctx.tech); emit(data,args); return 0
    if args.cmd=="scan":
        if not require_auth(args): return 2
        from .recon import build_context
        ctx=build_context(args.target,args.timeout,args.cookie,args.threads)
        findings=run_checks(ctx); data=summary(ctx.url,findings,correlate(findings),ctx.tech); emit(data,args); return 0
    if args.cmd=="recon":
        if not require_auth(args): return 2
        from .recon import recon
        r=recon(args.target,args.threads,args.timeout)
        print(f"APEX recon {r['domain']}: {len(r['subdomains'])} subdomains, {len(r['live'])} live")
        for h in r["live"]: print(f" {h['url']} [{h['status']}] {','.join(h['tech'])} {h['title']}")
        if args.json: open(args.json,"w").write(json.dumps(r,indent=2));print("JSON:",args.json)
        return 0
    if args.cmd=="report":
        data=json.load(open(args.target)); emit(data,args); return 0
    return 0
