import argparse,json,sys
from .demo import demo_context
from .modules import run_checks
from .chain import correlate
from .report import summary,terminal,to_json,to_html,to_sarif,gate_failed,SEV_ORDER
from .poc import hackerone_report,csrf_poc,chain_report
from .agent import plan,ai_plan
from .auth import load_auth_profile,AuthProfileError,redact_secrets,scrub
from .diff import diff_reports,diff_terminal,diff_has_new,DiffError
from .modules import validate_concurrency,DEFAULT_CONCURRENCY
from .rules import load_rules,rule_check,RulesError
from .config import load_config,ConfigError,SCHEMA as CONFIG_SCHEMA

class CliError(Exception):
    """User-facing input error (exit 2). Messages must be secret-free."""

def _secrets(args):
    secrets=[]
    auth=getattr(args,"_auth",None)
    if auth: secrets+=auth.secret_values()
    cookie=getattr(args,"cookie",None)
    if cookie:
        secrets.append(cookie)
        secrets+=[p.split("=",1)[1].strip() for p in cookie.split(";") if "=" in p]
    return sorted({s for s in secrets if len(s)>=4},key=len,reverse=True)

def prepare(data,args):
    """Scrub auth secrets from the report and attach --diff if requested.
    Returns (data, diff_or_None). The diff is also embedded as data["diff"]
    so --json carries it; without --diff the report shape is unchanged."""
    secrets=_secrets(args)
    data=scrub(data,secrets)
    diff=None
    if getattr(args,"diff",None):
        try:
            with open(args.diff,encoding="utf-8") as fh: previous=json.load(fh)
        except OSError as e:
            raise CliError(f"could not read previous report {args.diff}: {e.strerror or 'error'}")
        except ValueError:
            raise CliError(f"previous report {args.diff} is not valid JSON")
        try:
            diff=diff_reports(scrub(previous,secrets),data)
        except DiffError as e:
            raise CliError(str(e))
        data["diff"]=diff
    return data,diff

def exit_code(data,args,diff):
    """CI gates: --fail-on on current findings; --diff fails on NEW findings
    (at/above --fail-on when given, otherwise any new finding)."""
    if gate_failed(data,getattr(args,"fail_on",None)): return 1
    if diff is not None and diff_has_new(diff,getattr(args,"fail_on",None)): return 1
    return 0

def emit(data,args,diff=None):
    secrets=_secrets(args)
    print(redact_secrets(terminal(data),secrets))
    if diff is not None: print("\n"+redact_secrets(diff_terminal(diff),secrets))
    print("\nNext steps:")
    for s in plan_from(data,use_ai=getattr(args,"ai",False),secrets=secrets):
        print(" -",redact_secrets(s,secrets))
    if getattr(args,"json",None): open(args.json,"w").write(to_json(data)); print("JSON:",args.json)
    if getattr(args,"html",None): open(args.html,"w").write(redact_secrets(to_html(data),secrets)); print("HTML:",args.html)
    if getattr(args,"sarif",None): open(args.sarif,"w").write(redact_secrets(to_sarif(data),secrets)); print("SARIF:",args.sarif)
    if getattr(args,"poc_dir",None):
        import os,re;os.makedirs(args.poc_dir,exist_ok=True)
        for i,f in enumerate(data["findings"]):
            from .models import Finding
            finding=Finding(**{k:v for k,v in f.items() if k in Finding.__dataclass_fields__})
            with open(f"{args.poc_dir}/finding-{i}.md","w") as fh: fh.write(redact_secrets(hackerone_report(finding),secrets))
            if finding.id.startswith("csrf"):
                # Evidence looks like: POST /action fields=['a', 'b']
                m=re.match(r"(GET|POST)\s+(\S+)(?:\s+fields=\[(.*)\])?",finding.evidence or "")
                if m:
                    fields=[x.strip().strip("'\"") for x in (m.group(3) or "").split(",") if x.strip()]
                    form={"action":m.group(2),"method":m.group(1).lower(),"fields":fields}
                    with open(f"{args.poc_dir}/finding-{i}-poc.html","w") as fh:
                        fh.write(redact_secrets(csrf_poc(form,data["target"]),secrets))
        for i,c in enumerate(data["chains"]):
            with open(f"{args.poc_dir}/chain-{i}.md","w") as fh: fh.write(redact_secrets(chain_report(c,data["target"]),secrets))
        print("PoC drafts:",args.poc_dir)
def plan_from(data,use_ai=False,secrets=None):
    """Deterministic planner by default. The AI planner sends findings to an
    external service, so it runs only with an explicit --ai opt-in. Findings
    are scrubbed of auth secrets before either planner sees them."""
    from .models import Finding
    clean=scrub(data,secrets or [])
    findings=[Finding(**{k:v for k,v in f.items() if k in Finding.__dataclass_fields__})
              for f in clean["findings"]]
    if use_ai:
        try:
            ai=ai_plan(findings,clean["chains"])
            if ai: return [redact_secrets(ai,secrets or [])]
            print("[!] AI planner unavailable (no APEX_API_KEY?), deterministic fallback.")
        except Exception as e:
            print("[!] AI planner failed, deterministic fallback:",
                  redact_secrets(str(e),secrets or []))
    return plan(findings,clean["chains"])
def require_auth(args):
    if not args.i_am_authorized:
        print("Refusing: real targets require --i-am-authorized (only test systems you own or are authorized to test).",file=sys.stderr); return False
    return True
# Options that may come from a --config TOML file. Their argparse default
# is None so an explicitly-given CLI value can be told apart from "unset"
# and always wins over the config file (v1.5.0).
_DEFAULTS={"threads":10,"concurrency":DEFAULT_CONCURRENCY,"timeout":10,"max_response_bytes":2000000,
           "delay":0.0,"crawl_depth":1,"max_pages":20,"include":[],"exclude":[],
           "ai":False,"no_sitemap":False}
def _apply_config(args):
    """Merge --config values under CLI values, then fill defaults.
    Records args._cli_set (options given on the command line) so that
    per-command applicability errors fire for CLI misuse, while a shared
    config file's scan-only keys are simply ignored by demo/report/recon."""
    args._cli_set={k for k in CONFIG_SCHEMA if getattr(args,k,None) is not None}
    if getattr(args,"config",None):
        try:
            config=load_config(args.config)
        except ConfigError as e:
            raise CliError(str(e))
        for key,value in config.items():
            if key not in args._cli_set:
                setattr(args,key,value)
    for key,default in _DEFAULTS.items():
        if getattr(args,key,None) is None:
            setattr(args,key,list(default) if isinstance(default,list) else default)
def _validate(args):
    """Validate options (config merged) before any network traffic.
    Raises CliError. Rules/config files are loaded here too, so a bad
    file fails fast with exit 2 and no requests are sent."""
    from .recon import validate_delay,compile_scope
    _apply_config(args)
    try:
        args.concurrency=validate_concurrency(args.concurrency)
        args.delay=validate_delay(args.delay)
        args.include,args.exclude=compile_scope(args.include,args.exclude)
    except ValueError as e:
        raise CliError(str(e))
    for name,low,high in (("threads",1,64),("timeout",1,300),("max_response_bytes",1024,20000000),
                          ("crawl_depth",0,3),("max_pages",1,100)):
        value=getattr(args,name)
        if isinstance(value,bool) or not isinstance(value,int) or not low<=value<=high:
            raise CliError(f"--{name.replace('_','-')} must be between {low} and {high}")
    cli=args._cli_set
    if args.cmd=="recon" and (args.auth_profile or args.auth_env or args.diff
                                or "include" in cli or "exclude" in cli):
        raise CliError("--auth-profile/--auth-env/--diff/--include/--exclude apply to scan, not recon")
    if args.cmd in ("demo","report") and (args.auth_profile or args.auth_env
                                           or "include" in cli or "exclude" in cli
                                           or "delay" in cli):
        raise CliError("--auth-profile/--auth-env/--include/--exclude/--delay apply to scan/recon, not demo/report")
    if args.cmd in ("recon","report") and "rules" in cli:
        raise CliError("--rules applies to scan/demo, not recon/report")
    args._auth=None
    if args.cmd=="scan" and (args.auth_profile or args.auth_env):
        try:
            args._auth=load_auth_profile(args.auth_profile,use_env=args.auth_env)
        except AuthProfileError as e:
            raise CliError(str(e))
    args._rules=None
    if args.cmd in ("scan","demo") and getattr(args,"rules",None):
        try:
            args._rules=load_rules(args.rules)
        except RulesError as e:
            raise CliError(str(e))
def _extra_checks(args):
    return [rule_check(args._rules)] if getattr(args,"_rules",None) else []
def main(argv=None):
    p=argparse.ArgumentParser(prog="apex",description="APEX authorized security-audit assistant")
    sub=p.add_subparsers(dest="cmd",required=True)
    for name in ("demo","scan","recon","report"):
        s=sub.add_parser(name)
        if name in ("scan","recon","report"): s.add_argument("target")
        s.add_argument("--i-am-authorized",action="store_true");s.add_argument("--json");s.add_argument("--html")
        s.add_argument("--threads",type=int,default=None,help="worker threads for recon probing and JS/exposed fetches, 1-64 (default 10)")
        s.add_argument("--concurrency",type=int,default=None,help="max check modules / crawl fetches at once, 1-64 (default 8; 1 = sequential)")
        s.add_argument("--timeout",type=int,default=None,help="per-request timeout seconds, 1-300 (default 10)")
        s.add_argument("--max-response-bytes",type=int,default=None,help="cap on each response body read, 1024-20000000 bytes (default 2000000; larger bodies are truncated)")
        s.add_argument("--cookie",help="session cookie (prefer --auth-profile/--auth-env: argv is visible in process lists)")
        s.add_argument("--poc-dir")
        s.add_argument("--ai",action="store_true",default=None,help="opt in to the AI planner (sends findings to the configured external API)")
        s.add_argument("--fail-on",choices=SEV_ORDER,help="exit 1 when a finding is at or above this severity (CI gate)")
        s.add_argument("--sarif",help="write a SARIF 2.1.0 report to this path")
        s.add_argument("--crawl-depth",type=int,default=None,help="same-origin crawl depth 0-3 (scan only, default 1)")
        s.add_argument("--max-pages",type=int,default=None,help="max crawled pages 1-100 (scan only, default 20)")
        s.add_argument("--no-sitemap",action="store_true",default=None,help="do not seed the crawl from sitemap.xml")
        s.add_argument("--auth-profile",metavar="PATH",
                       help="local JSON auth profile {cookie|cookies, headers} (scan only; never printed)")
        s.add_argument("--auth-env",action="store_true",
                       help="load auth from APEX_AUTH_COOKIE / APEX_AUTH_HEADERS env vars (scan only)")
        s.add_argument("--diff",metavar="PREVIOUS_JSON",
                       help="compare with a previous APEX JSON report; exit 1 on new findings (CI regression gate)")
        s.add_argument("--delay",type=float,default=None,metavar="SECONDS",
                       help="polite delay between request starts, 0-60 (scan/recon)")
        s.add_argument("--include",action="append",default=None,metavar="GLOB",
                       help="only crawl paths matching this glob, repeatable (scan only)")
        s.add_argument("--exclude",action="append",default=None,metavar="GLOB",
                       help="never crawl paths matching this glob, repeatable; wins over --include (scan only)")
        s.add_argument("--rules",metavar="PATH",
                       help="custom check rules JSON file (scan/demo; data only, never executed)")
        s.add_argument("--config",metavar="PATH",
                       help="TOML config file with option defaults; CLI options override it")
    args=p.parse_args(argv)
    try:
        return _run(args)
    except CliError as e:
        print("Error:",redact_secrets(str(e),_secrets(args)),file=sys.stderr); return 2
def _run(args):
    _validate(args)
    if args.cmd=="demo":
        ctx=demo_context(); findings=run_checks(ctx,args.concurrency,_extra_checks(args))
        data=summary(ctx.url,findings,correlate(findings),ctx.tech,ctx.tech_details,ctx.pages,ctx.endpoints,ctx.crawl)
        args.ai=False
        data,diff=prepare(data,args); emit(data,args,diff); return exit_code(data,args,diff)
    if args.cmd=="scan":
        if not require_auth(args): return 2
        from .recon import build_context
        try:
            ctx=build_context(args.target,args.timeout,args.cookie,args.threads,
                              crawl_depth=args.crawl_depth,max_pages=args.max_pages,
                              use_sitemap=not args.no_sitemap,auth=args._auth,
                              delay=args.delay,include=args.include,exclude=args.exclude,
                              concurrency=args.concurrency,max_bytes=args.max_response_bytes)
        except Exception as e:
            print("Error: scan failed:",redact_secrets(str(e),_secrets(args)),file=sys.stderr)
            return 1
        findings=run_checks(ctx,args.concurrency,_extra_checks(args))
        data=summary(ctx.url,findings,correlate(findings),ctx.tech,ctx.tech_details,ctx.pages,ctx.endpoints,ctx.crawl)
        data,diff=prepare(data,args); emit(data,args,diff); return exit_code(data,args,diff)
    if args.cmd=="recon":
        if not require_auth(args): return 2
        from .recon import recon
        r=recon(args.target,args.threads,args.timeout,delay=args.delay,max_bytes=args.max_response_bytes)
        print(f"APEX recon {r['domain']}: {len(r['subdomains'])} subdomains, {len(r['live'])} live")
        for h in r["live"]: print(f" {h['url']} [{h['status']}] {','.join(h['tech'])} {h['title']}")
        if args.json: open(args.json,"w").write(json.dumps(r,indent=2));print("JSON:",args.json)
        return 0
    if args.cmd=="report":
        try:
            with open(args.target) as fh: data=json.load(fh)
        except (OSError,ValueError) as e:
            print(f"Error: could not read report {args.target}: {e}",file=sys.stderr); return 1
        data,diff=prepare(data,args); emit(data,args,diff); return exit_code(data,args,diff)
    return 0
