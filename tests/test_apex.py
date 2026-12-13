import sys,os
sys.path.insert(0,os.path.join(os.path.dirname(__file__),".."))
from apex.models import TargetContext,Finding,score,grade
from apex.recon import fingerprint,parse_html
from apex.modules.checks import check_headers,check_cookies,check_cors,check_csrf,check_js_secrets,redact,check_exposed
from apex.chain import correlate
from apex.poc import csrf_poc,hackerone_report
from apex.demo import demo_context
from apex.modules import run_checks
def ctx(**kw): return TargetContext(url="https://x.example/",**kw)
def test_fingerprint(): assert "WordPress" in fingerprint({"Server":"nginx"},"wp-content")
def test_parse(): 
    l,s,f=parse_html('<a href="/a">x</a><form action="/t" method="post"><input name="amount"></form>')
    assert l==["/a"] and f[0]["fields"]==["amount"]
def test_headers(): assert any(f.id=="clickjacking" for f in check_headers(ctx(headers={})))
def test_cookies(): assert len(check_cookies(ctx(cookies=["session=1"])))==3
def test_cors_critical(): assert check_cors(ctx(headers={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Credentials":"true"}))[0].severity=="critical"
def test_csrf(): assert check_csrf(ctx(forms=[{"action":"/transfer","method":"post","fields":["amount"]}]))[0].severity=="critical"
def test_csrf_protected(): assert check_csrf(ctx(forms=[{"action":"/t","method":"post","fields":["csrf_token"]}]))==[]
def test_secret_redacted():
    fake="AKIA"+"FAKEFAKEFAKEFAKE"[:16]; out=check_js_secrets(ctx(js_bodies={"a.js":fake}))
    assert out and fake not in out[0].evidence
def test_redact(): assert redact("abcdefghij").startswith("abcdef****")
def test_exposed(): assert check_exposed(ctx(exposed={"/.env":200}))[0].severity=="critical"
def test_chain_csrf():
    fs=[Finding("csrf-missing","t","critical","csrf","u"),Finding("cookie-samesite","t","medium","cookies","u")]
    assert correlate(fs)
def test_chain_secret_cors():
    fs=[Finding("secret-x","t","critical","js-secrets","u"),Finding("cors-wildcard-cred","t","critical","cors","u")]
    assert correlate(fs)[0]["priority"]>=95
def test_poc(): assert "form" in csrf_poc({"action":"/t","method":"post","fields":["amount"]},"u")
def test_h1(): assert "Severity" in hackerone_report(Finding("x","T","high","m","u","ev","rec"))
def test_score_grade(): assert score([])==100 and grade(100)=="A" and grade(0)=="F"
def test_demo():
    fs=run_checks(demo_context()); assert len(fs)>=15 and len(correlate(fs))>=2
def test_poc_escapes_html():
    poc=csrf_poc({"action":'/t"><script>alert(1)</script>',"method":"post","fields":['a"><b>']},"https://x.example/")
    assert "<script>alert(1)</script>" not in poc and "&quot;" in poc
def test_ai_planner_is_opt_in():
    import apex.cli as cli
    called=[]
    original=cli.ai_plan
    cli.ai_plan=lambda f,c: called.append(1) or "ai steps"
    try:
        data={"findings":[],"chains":[],"target":"https://x.example/"}
        cli.plan_from(data)  # default: must not call the AI planner
        assert called==[]
        assert cli.plan_from(data,use_ai=True)==["ai steps"] and called==[1]
    finally:
        cli.ai_plan=original
def test_exposed_content_check():
    from apex.recon import looks_like_exposed
    spa="<!doctype html><html><body>app</body></html>"
    assert not looks_like_exposed("/.env",spa)
    assert looks_like_exposed("/.env","APP_KEY=abc\n")
    assert not looks_like_exposed("/backup.zip",spa)
    assert looks_like_exposed("/.git/HEAD","ref: refs/heads/main\n")
def test_cookie_stripped_cross_origin():
    import urllib.request
    from apex.recon import CookieSafeRedirectHandler
    req=urllib.request.Request("https://a.example/x",headers={"Cookie":"session=secret"})
    new=CookieSafeRedirectHandler().redirect_request(req,None,302,"Found",{},"https://b.example/y")
    headers={k.lower() for k in list(new.headers)+list(new.unredirected_hdrs)}
    assert "cookie" not in headers

# --- v1.2.0 checks ---
from apex.modules.checks import (check_security_txt,check_robots,check_sri,check_mixed,
    check_dir_listing,parse_security_txt,parse_robots)
def test_security_txt_missing():
    out=check_security_txt(ctx(security_txt={"found":False,"status":404,"body":""}))
    assert out[0].id=="security-txt-missing" and out[0].severity=="info" and out[0].recommendation
    assert check_security_txt(ctx())==[]  # not fetched -> no finding
def test_security_txt_expired_and_no_contact():
    body="Expires: 2020-01-01T00:00:00.000Z\n"
    ids={f.id for f in check_security_txt(ctx(security_txt={"found":True,"body":body}))}
    assert ids=={"security-txt-no-contact","security-txt-expired"}
def test_security_txt_valid():
    body="Contact: mailto:security@example.com\nExpires: 2999-01-01T00:00:00.000Z\n"
    assert check_security_txt(ctx(security_txt={"found":True,"body":body}))==[]
    assert parse_security_txt(body)["contact"]==["mailto:security@example.com"]
def test_robots_sensitive_paths():
    body="User-agent: *\nDisallow: /admin/\nDisallow: /backup/db.sql\nDisallow: /tmp/\nAllow: /admin/help\n"
    out=check_robots(ctx(robots={"found":True,"body":body}))
    assert len(out)==1 and "/admin/" in out[0].evidence and "/tmp/" not in out[0].evidence
    assert parse_robots(body)==["/admin/","/backup/db.sql","/tmp/"]
    assert check_robots(ctx(robots={"found":True,"body":"User-agent: *\nDisallow: /tmp/\n"}))==[]
    assert check_robots(ctx())==[]
def test_dir_listing_signatures():
    for body in ("<title>Index of /files</title>","<title>Directory listing for /</title>",
                 "<a href='/'>[To Parent Directory]</a>"):
        assert check_dir_listing(ctx(body=body))[0].severity=="high"
    assert check_dir_listing(ctx(body="<title>403 - Forbidden: Directory Listing Denied</title>"))==[]
    assert check_dir_listing(ctx(body="<html><body>hello</body></html>"))==[]
def test_version_headers():
    out=check_headers(ctx(headers={"X-AspNet-Version":"4.0.30319","X-Generator":"WordPress 6.4","Server":"nginx"}))
    titles={f.title for f in out}
    assert "x-aspnet-version version disclosed" in titles
    assert "x-generator version disclosed" in titles
    assert "server banner disclosed" in titles
def test_mixed_active_and_passive():
    body="<script src='http://cdn.example/a.js'></script><img src=\"http://cdn.example/x.png\">"
    out=check_mixed(ctx(body=body))
    assert [f.severity for f in out]==["high","medium"]
    assert check_mixed(ctx(body='<img src="https://cdn.example/x.png">'))==[]
def test_sri_missing_and_ok():
    body=('<script src="https://cdn.example/a.js"></script>'
          '<script src="https://cdn.example/b.js" integrity="sha384-abcDEF123+/=" crossorigin="anonymous"></script>'
          '<script src="/local.js"></script>'
          '<link rel="stylesheet" href="//cdn.example/s.css">')
    out=check_sri(ctx(body=body))
    assert [f.id for f in out]==["sri-missing","sri-missing"]
    assert "a.js" in out[0].evidence and "s.css" in out[1].evidence
def test_sri_malformed():
    out=check_sri(ctx(body='<script src="https://cdn.example/a.js" integrity="md5-xyz"></script>'))
    assert out[0].id=="sri-malformed"
def test_cors_origin_reflection():
    probe=[{"origin":"https://apex-cors-probe.invalid","acao":"https://apex-cors-probe.invalid","credentials":True}]
    out=check_cors(ctx(cors_probes=probe))
    assert out[0].id=="cors-origin-reflection" and out[0].severity=="critical"
    probe[0]["credentials"]=False
    assert check_cors(ctx(cors_probes=probe))[0].severity=="high"
    null=[{"origin":"null","acao":"null","credentials":True}]
    assert check_cors(ctx(cors_probes=null))[0].severity=="high"
    safe=[{"origin":"https://apex-cors-probe.invalid","acao":"https://x.example","credentials":True}]
    assert check_cors(ctx(cors_probes=safe))==[]
def test_report_grouped_by_severity():
    from apex.report import summary,terminal,to_html
    fs=[Finding("a","Low one","low","m","u","ev","fix low"),
        Finding("b","Crit one","critical","m","u","ev",""),
        Finding("c","Crit two","critical","m","u","ev","fix crit")]
    data=summary("https://x.example/",fs,[])
    assert data["counts"]=={"critical":2,"low":1}
    assert [f["id"] for f in data["findings"]]==["b","c","a"]  # severity order
    assert all(f["recommendation"] for f in data["findings"])  # fallback filled
    term=terminal(data)
    assert "== CRITICAL (2) ==" in term and "== LOW (1) ==" in term
    assert term.count("fix:")==3 and term.index("CRITICAL")<term.index("LOW")
    page=to_html(data)
    assert "CRITICAL (2)" in page and "fix low" in page
def test_build_context_local_server():
    # Local-only integration: robots/security.txt/CORS-reflection/resources wiring.
    import threading
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    class H(BaseHTTPRequestHandler):
        def log_message(self,*a): pass
        def do_GET(self):
            routes={"/":(200,'<html><script src="https://cdn.example/a.js"></script></html>'),
                    "/robots.txt":(200,"User-agent: *\nDisallow: /admin/\n"),
                    "/.well-known/security.txt":(200,"Contact: mailto:s@example.com\nExpires: 2999-01-01T00:00:00.000Z\n")}
            status,body=routes.get(self.path,(404,"nope"))
            data=body.encode(); self.send_response(status)
            origin=self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin",origin)
                self.send_header("Access-Control-Allow-Credentials","true")
            self.send_header("Content-Length",str(len(data))); self.end_headers()
            self.wfile.write(data)
    srv=ThreadingHTTPServer(("127.0.0.1",0),H)
    threading.Thread(target=srv.serve_forever,daemon=True).start()
    try:
        from apex.recon import build_context
        c=build_context(f"http://127.0.0.1:{srv.server_address[1]}/",timeout=5)
    finally:
        srv.shutdown()
    assert c.security_txt["found"] and c.robots["found"]
    ids={f.id for f in run_checks(c)}
    assert {"robots-sensitive-paths","cors-origin-reflection","sri-missing"}<=ids
    assert "security-txt-missing" not in ids

# --- v1.3.0 crawl / sitemap / endpoints / fingerprint / SARIF / CI gate ---
def _local_server(routes):
    import threading
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    hits=[]
    class H(BaseHTTPRequestHandler):
        def log_message(self,*a): pass
        def do_GET(self):
            hits.append(self.path)
            status,body=routes.get(self.path,(404,"nope"))
            data=body.encode(); self.send_response(status)
            self.send_header("Content-Length",str(len(data))); self.end_headers()
            self.wfile.write(data)
    srv=ThreadingHTTPServer(("127.0.0.1",0),H)
    threading.Thread(target=srv.serve_forever,daemon=True).start()
    return srv,hits
def test_crawl_same_origin_depth_and_limits():
    from apex.recon import crawl
    routes={"/":(200,'<a href="/a">a</a><a href="https://evil.example/x">x</a><a href="/img.png">i</a>'),
            "/a":(200,'<a href="/b">b</a><form action="/go" method="post"><input name="q"></form>'),
            "/b":(200,'<a href="/c">c</a>'),"/c":(200,"deep")}
    srv,hits=_local_server(routes)
    try:
        base=f"http://127.0.0.1:{srv.server_address[1]}"
        pages=crawl(base+"/",timeout=5,max_pages=10,max_depth=1)
        assert [p["url"].replace(base,"") for p in pages]==["/","/a"]
        assert pages[1]["forms"][0]["action"]=="/go"
        assert not any("evil" in h or "img" in h for h in hits)
        pages=crawl(base+"/",timeout=5,max_pages=2,max_depth=3)
        assert len(pages)==2  # page cap wins over depth
    finally:
        srv.shutdown()
def test_parse_sitemap_urlset_and_index():
    from apex.recon import parse_sitemap
    body='<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://x.example/a</loc></url><url><loc>https://x.example/b</loc></url></urlset>'
    pages,nested=parse_sitemap(body)
    assert pages==["https://x.example/a","https://x.example/b"] and nested==[]
    idx='<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>https://x.example/s1.xml</loc></sitemap></sitemapindex>'
    pages,nested=parse_sitemap(idx)
    assert pages==[] and nested==["https://x.example/s1.xml"]
    pages,_=parse_sitemap("<urlset><url><loc>https://x.example/only</loc></url>")
    assert pages==["https://x.example/only"]  # regex fallback
def test_sitemap_seeds_crawl_same_origin_only():
    from apex.recon import build_context
    routes={"/":(200,"<html>home</html>"),
            "/sitemap.xml":(200,'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                                 '<url><loc>{B}/from-sitemap</loc></url>'
                                 '<url><loc>https://evil.example/steal</loc></url></urlset>'),
            "/from-sitemap":(200,'<form action="/pay" method="post"><input name="amt"></form>')}
    srv,hits=_local_server(routes)
    try:
        base=f"http://127.0.0.1:{srv.server_address[1]}"
        routes["/sitemap.xml"]=(200,routes["/sitemap.xml"][1].replace("{B}",base))
        c=build_context(base+"/",timeout=5,crawl_depth=1,max_pages=10)
    finally:
        srv.shutdown()
    assert c.crawl["sitemap_urls"]==1 and c.crawl["visited"]==2
    assert any(f["action"]=="/pay" for f in c.forms)
    assert not any("evil" in h for h in hits)
def test_extract_endpoints_classified_deduped():
    from apex.recon import extract_endpoints
    js={'a.js':'fetch("/api/v1/users"); fetch("/api/v1/users"); axios.post("/auth/login");'
               'const g="/graphql"; const w="wss://x.example/ws"; const i="/internal/metrics";'
               'fetch("https://evil.example/api/steal"); fetch(`/api/users/${id}`);'}
    eps=extract_endpoints(js,"https://x.example/")
    by_path={e["path"]:e["kind"] for e in eps}
    assert by_path["/api/v1/users"]=="api" and by_path["/auth/login"]=="auth"
    assert by_path["/graphql"]=="graphql" and by_path["/internal/metrics"]=="admin/internal"
    assert "/api/steal" not in by_path  # cross-origin absolute URL skipped
    assert by_path["/api/users/{param}"]=="api"
def test_check_endpoints_grouped_info():
    from apex.modules.checks import check_endpoints
    c=ctx(endpoints=[{"path":"/api/a","kind":"api","source":"a.js"},
                     {"path":"/api/b","kind":"api","source":"a.js"},
                     {"path":"/graphql","kind":"graphql","source":"a.js"}])
    out=check_endpoints(c)
    assert {f.id for f in out}=={"endpoints-api","endpoints-graphql"}
    assert all(f.severity=="info" and f.recommendation for f in out)
    assert "/api/a" in out[0].evidence or "/api/a" in out[1].evidence
def test_fingerprint_details_confidence():
    from apex.recon import fingerprint_details
    d={x["name"]:x for x in fingerprint_details({"Server":"nginx/1.24","X-Powered-By":"Express"},
                                                '<div data-reactroot></div><p>we react quickly</p>')}
    assert d["nginx"]["confidence"]=="high" and d["Node/Express"]["confidence"]=="high"
    assert d["React"]["confidence"]=="medium"
    assert fingerprint_details({},"<p>we react quickly to vue points</p>")==[]
    d2={x["name"]:x for x in fingerprint_details({},'<script id="__NEXT_DATA__">{}</script>')}
    assert d2["Next.js"]["confidence"]=="high"
def test_check_tech_info_finding():
    from apex.modules.checks import check_tech
    out=check_tech(ctx(tech_details=[{"name":"nginx","confidence":"high","evidence":"header"}]))
    assert out[0].id=="tech-fingerprint" and out[0].severity=="info" and "nginx (high)" in out[0].evidence
    assert check_tech(ctx())==[]
def test_sarif_structure_and_sanitization():
    import json
    from apex.report import summary,to_sarif
    fs=[Finding("cors-x","CORS issue","critical","cors","u",
                "Cookie: session=topsecretvalue; https://x.example/cb?token=abc123secret","Fix it"),
        Finding("hdr-y","Header missing","low","headers","u","absent","Add header")]
    doc=json.loads(to_sarif(summary("https://x.example/?api_key=shouldnotleak",fs,[])))
    assert doc["version"]=="2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run=doc["runs"][0]
    assert run["tool"]["driver"]["name"]=="APEX" and run["tool"]["driver"]["version"]=="1.3.0"
    assert len(run["tool"]["driver"]["rules"])==2 and len(run["results"])==2
    assert run["results"][0]["level"]=="error" and run["results"][1]["level"]=="note"
    blob=json.dumps(doc)
    assert "topsecretvalue" not in blob and "abc123secret" not in blob and "shouldnotleak" not in blob
def test_fail_on_gate():
    from apex.report import summary,gate_failed
    data=summary("https://x.example/",[Finding("a","t","medium","m","u")],[])
    assert gate_failed(data,"medium") and gate_failed(data,"low")
    assert not gate_failed(data,"high") and not gate_failed(data,None)
def test_cli_demo_fail_on_and_sarif(tmp_path):
    import json,apex.cli as cli
    sarif=tmp_path/"out.sarif"
    assert cli.main(["demo","--sarif",str(sarif)])==0
    doc=json.loads(sarif.read_text())
    assert doc["runs"][0]["results"]
    assert cli.main(["demo","--fail-on","critical"])==1
    assert cli.main(["scan","https://x.example/"])==2  # auth guard intact
def test_demo_shows_endpoints_and_tech():
    fs=run_checks(demo_context())
    ids={f.id for f in fs}
    assert {"endpoints-api","endpoints-graphql","endpoints-admin-internal","tech-fingerprint"}<=ids
