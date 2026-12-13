import argparse,json,sys
from .demo import demo_context
from .modules import run_checks
from .chain import correlate
from .report import summary,terminal,to_json,to_html,to_sarif,gate_failed,SEV_ORDER
from .poc import hackerone_report,csrf_poc,chain_report
from .agent import plan,ai_plan
def emit(data,args):
    print(terminal(data))
    print("\nNext steps:")
    for s in plan_from(data,use_ai=getattr(args,"ai",False)): print(" -",s)
    if getattr(args,"json",None): open(args.json,"w").write(to_json(data)); print("JSON:",args.json)
    if getattr(args,"html",None): open(args.html,"w").write(to_html(data)); print("HTML:",args.html)
    if getattr(args,"sarif",None): open(args.sarif,"w").write(to_sarif(data)); print("SARIF:",args.sarif)
    if getattr(args,"poc_dir",None):
        import os,re;os.makedirs(args.poc_dir,exist_ok=True)
        for i,f in enumerate(data["findings"]):
            from .models import Finding
            finding=Finding(**f)
            with open(f"{args.poc_dir}/finding-{i}.md","w") as fh: fh.write(hackerone_report(finding))
            if finding.id.startswith("csrf"):
                # Evidence looks like: POST /action fields=['a', 'b']
                m=re.match(r"(GET|POST)\s+(\S+)(?:\s+fields=\[(.*)\])?",finding.evidence or "")
                if m:
                    fields=[x.strip().strip("'\"") for x in (m.group(3) or "").split(",") if x.strip()]
                    form={"action":m.group(2),"method":m.group(1).lower(),"fields":fields}
                    with open(f"{args.poc_dir}/finding-{i}-poc.html","w") as fh:
                        fh.write(csrf_poc(form,data["target"]))
        for i,c in enumerate(data["chains"]):
            with open(f"{args.poc_dir}/chain-{i}.md","w") as fh: fh.write(chain_report(c,data["target"]))
        print("PoC drafts:",args.poc_dir)
def plan_from(data,use_ai=False):
    """Deterministic planner by default. The AI planner sends findings to an
    external service, so it runs only with an explicit --ai opt-in."""
    from .models import Finding
    findings=[Finding(**f) for f in data["findings"]]
    if use_ai:
        try:
            ai=ai_plan(findings,data["chains"])
            if ai: return [ai]
            print("[!] AI planner unavailable (no APEX_API_KEY?), deterministic fallback.")
        except Exception as e: print("[!] AI planner failed, deterministic fallback:",e)
    return plan(findings,data["chains"])
def require_auth(args):
    if not args.i_am_authorized:
        print("Refusing: real targets require --i-am-authorized (only test systems you own or are authorized to test).",file=sys.stderr); return False
    return True
def main(argv=None):
    p=argparse.ArgumentParser(prog="apex",description="APEX authorized security-audit assistant")
    sub=p.add_subparsers(dest="cmd",required=True)
    for name in ("demo","scan","recon","report"):
        s=sub.add_parser(name)
        if name in ("scan","recon","report"): s.add_argument("target")
        s.add_argument("--i-am-authorized",action="store_true");s.add_argument("--json");s.add_argument("--html")
        s.add_argument("--threads",type=int,default=10);s.add_argument("--timeout",type=int,default=10)
        s.add_argument("--cookie");s.add_argument("--poc-dir")
        s.add_argument("--ai",action="store_true",help="opt in to the AI planner (sends findings to the configured external API)")
        s.add_argument("--fail-on",choices=SEV_ORDER,help="exit 1 when a finding is at or above this severity (CI gate)")
        s.add_argument("--sarif",help="write a SARIF 2.1.0 report to this path")
        s.add_argument("--crawl-depth",type=int,default=1,help="same-origin crawl depth 0-3 (scan only, default 1)")
        s.add_argument("--max-pages",type=int,default=20,help="max crawled pages 1-100 (scan only, default 20)")
        s.add_argument("--no-sitemap",action="store_true",help="do not seed the crawl from sitemap.xml")
    args=p.parse_args(argv)
    if args.cmd=="demo":
        ctx=demo_context(); findings=run_checks(ctx)
        # attach CSRF PoC evidence
        data=summary(ctx.url,findings,correlate(findings),ctx.tech,ctx.tech_details,ctx.pages,ctx.endpoints,ctx.crawl)
        args.ai=False; emit(data,args); return 1 if gate_failed(data,args.fail_on) else 0
    if args.cmd=="scan":
        if not require_auth(args): return 2
        from .recon import build_context
        ctx=build_context(args.target,args.timeout,args.cookie,args.threads,
                          crawl_depth=args.crawl_depth,max_pages=args.max_pages,
                          use_sitemap=not args.no_sitemap)
        findings=run_checks(ctx)
        data=summary(ctx.url,findings,correlate(findings),ctx.tech,ctx.tech_details,ctx.pages,ctx.endpoints,ctx.crawl)
        emit(data,args); return 1 if gate_failed(data,args.fail_on) else 0
    if args.cmd=="recon":
        if not require_auth(args): return 2
        from .recon import recon
        r=recon(args.target,args.threads,args.timeout)
        print(f"APEX recon {r['domain']}: {len(r['subdomains'])} subdomains, {len(r['live'])} live")
        for h in r["live"]: print(f" {h['url']} [{h['status']}] {','.join(h['tech'])} {h['title']}")
        if args.json: open(args.json,"w").write(json.dumps(r,indent=2));print("JSON:",args.json)
        return 0
    if args.cmd=="report":
        try:
            with open(args.target) as fh: data=json.load(fh)
        except (OSError,ValueError) as e:
            print(f"Error: could not read report {args.target}: {e}",file=sys.stderr); return 1
        emit(data,args); return 1 if gate_failed(data,args.fail_on) else 0
    return 0
