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
    assert run["tool"]["driver"]["name"]=="APEX" and run["tool"]["driver"]["version"]=="1.6.0"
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

# --- v1.4.0 auth profile / diff / delay / crawl scope ---
def test_auth_profile_file_and_env_merge(tmp_path):
    import json
    from apex.auth import load_auth_profile
    secret="tok-SECRETVALUE-123456"
    path=tmp_path/"auth.json"
    path.write_text(json.dumps({"cookies":{"session":"sess-SECRETVALUE-abcdef"},
        "headers":{"Authorization":"Bearer "+secret,"X-Team":"blue"}}))
    env={"APEX_AUTH_HEADERS":json.dumps({"x-team":"red","X-Extra":"extra-SECRETVALUE-999"}),
         "APEX_AUTH_COOKIE":"session=env-SECRETVALUE-777"}
    prof=load_auth_profile(str(path),environ=env)
    assert prof.headers["Authorization"]=="Bearer "+secret
    assert prof.headers["x-team"]=="red" and "X-Team" not in prof.headers  # env wins, case-insensitive
    assert prof.cookie=="session=env-SECRETVALUE-777"  # env cookie wins
    assert secret not in repr(prof) and "env-SECRETVALUE" not in repr(prof)
    assert "Authorization" in repr(prof)
    env_only=load_auth_profile(use_env=True,environ={"APEX_AUTH_COOKIE":"a=b-SECRETVALUE-1"})
    assert env_only.cookie.startswith("a=")
    assert load_auth_profile(environ={}) is None
def test_auth_profile_errors_never_echo_secrets(tmp_path):
    import json
    from apex.auth import load_auth_profile,AuthProfileError
    secret="leakme-SECRETVALUE-424242"
    cases=[
        {"headers":{"X-Bad":"ok\r\nInjected: "+secret}},
        {"headers":{"Host":"evil.example","Authorization":secret}},
        {"headers":{"Cookie":"session="+secret}},
        {"bogus":secret},
        {"cookie":"session="+secret,"cookies":{"a":"b"}},
        {"headers":{"Bad Name":secret}},
    ]
    for i,data in enumerate(cases):
        path=tmp_path/f"auth{i}.json"; path.write_text(json.dumps(data))
        try:
            load_auth_profile(str(path),environ={}); assert False, data.keys()
        except AuthProfileError as e:
            assert secret not in str(e)
    bad=tmp_path/"bad.json"; bad.write_text('{"headers": {"Authorization": "'+secret)  # invalid JSON
    try:
        load_auth_profile(str(bad),environ={}); assert False
    except AuthProfileError as e:
        assert secret not in str(e)
    try:
        load_auth_profile(use_env=True,environ={"APEX_AUTH_HEADERS":'{"Authorization": "'+secret})
        assert False
    except AuthProfileError as e:
        assert secret not in str(e)
    try:
        load_auth_profile(use_env=True,environ={}); assert False
    except AuthProfileError:
        pass
def test_redact_and_scrub_secrets():
    from apex.auth import AuthProfile,redact_secrets,scrub
    prof=AuthProfile({"Authorization":"Bearer tok SECRETVALUE/+"},"session=cook-SECRETVALUE-1")
    secrets=prof.secret_values()
    text="h=Bearer tok SECRETVALUE/+ enc=Bearer%20tok%20SECRETVALUE%2F%2B c=cook-SECRETVALUE-1"
    out=redact_secrets(text,secrets)
    assert "SECRETVALUE" not in out and "[redacted]" in out
    data=scrub({"a":["cook-SECRETVALUE-1",{"b":"x cook-SECRETVALUE-1 y"}],"n":3},secrets)
    assert "SECRETVALUE" not in str(data) and data["n"]==3
def test_auth_headers_stripped_cross_origin_only():
    import urllib.request
    from apex.recon import CookieSafeRedirectHandler
    handler=CookieSafeRedirectHandler({"x-custom-auth"})
    headers={"Cookie":"session=s","Authorization":"Bearer t","X-Custom-Auth":"v","X-Keep":"1"}
    req=urllib.request.Request("https://a.example/x",headers=headers)
    new=handler.redirect_request(req,None,302,"Found",{},"https://b.example/y")
    names={k.lower() for k in list(new.headers)+list(new.unredirected_hdrs)}
    assert not ({"cookie","authorization","x-custom-auth"} & names) and "x-keep" in names
    req=urllib.request.Request("https://a.example/x",headers=headers)
    new=handler.redirect_request(req,None,302,"Found",{},"https://a.example/y")
    names={k.lower() for k in list(new.headers)+list(new.unredirected_hdrs)}
    assert {"cookie","authorization","x-custom-auth"} <= names  # same origin keeps auth
    req=urllib.request.Request("https://a.example/x",headers=headers)
    new=handler.redirect_request(req,None,302,"Found",{},"http://a.example/y")
    names={k.lower() for k in list(new.headers)+list(new.unredirected_hdrs)}
    assert "cookie" not in names and "authorization" not in names  # downgrade strips too
def _auth_server(secret):
    import threading
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    seen=[]
    class H(BaseHTTPRequestHandler):
        def log_message(self,*a): pass
        def do_GET(self):
            seen.append((self.path,dict(self.headers)))
            if self.path=="/":
                # Reflect the secret into the page: reports must still scrub it.
                body=(f'<html><a href="/private">p</a>'
                      f'<a href="/login?next={secret}">l</a></html>')
                status=200
            elif self.path=="/private":
                body='<form action="/transfer" method="post"><input name="amount"></form>'; status=200
            else:
                body="nope"; status=404
            data=body.encode(); self.send_response(status)
            self.send_header("Content-Length",str(len(data))); self.end_headers()
            self.wfile.write(data)
    srv=ThreadingHTTPServer(("127.0.0.1",0),H)
    threading.Thread(target=srv.serve_forever,daemon=True).start()
    return srv,seen
def test_cli_scan_auth_profile_no_leak_anywhere(tmp_path):
    import contextlib,io,json,apex.cli as cli
    secret="tok-SECRETVALUE-abcdef123456"
    cookie_secret="sess-SECRETVALUE-xyz789"
    profile=tmp_path/"auth.json"
    profile.write_text(json.dumps({"cookie":f"session={cookie_secret}",
        "headers":{"Authorization":"Bearer "+secret}}))
    srv,seen=_auth_server(secret)
    out_json=tmp_path/"r.json"; out_html=tmp_path/"r.html"; out_sarif=tmp_path/"r.sarif"
    poc_dir=tmp_path/"pocs"
    stdout,stderr=io.StringIO(),io.StringIO()
    try:
        base=f"http://127.0.0.1:{srv.server_address[1]}"
        with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
            code=cli.main(["scan",base+"/","--i-am-authorized","--auth-profile",str(profile),
                           "--json",str(out_json),"--html",str(out_html),
                           "--sarif",str(out_sarif),"--poc-dir",str(poc_dir)])
    finally:
        srv.shutdown()
    assert code==0
    blob=stdout.getvalue()+stderr.getvalue()+out_json.read_text()+out_html.read_text()+out_sarif.read_text()
    blob+="".join(p.read_text() for p in poc_dir.iterdir())
    assert secret not in blob and cookie_secret not in blob
    assert "[redacted]" in blob  # reflected secret was scrubbed, not just absent
    root_headers=[h for path,h in seen if path=="/"][0]
    assert root_headers.get("Authorization")=="Bearer "+secret
    assert cookie_secret in root_headers.get("Cookie","")
    cors=[h for path,h in seen if h.get("Origin")]
    assert cors and all("Authorization" not in h and "Cookie" not in h for h in cors)
    data=json.loads(out_json.read_text())
    assert data["crawl"]["authenticated"] is True
    assert any(p["url"].endswith("/private") for p in data["pages"])
def test_cli_auth_profile_error_exit2_no_leak(tmp_path):
    import contextlib,io,json,apex.cli as cli
    secret="err-SECRETVALUE-31337"
    profile=tmp_path/"auth.json"
    profile.write_text(json.dumps({"headers":{"X-Bad":"a\r\nB: "+secret}}))
    stderr=io.StringIO()
    with contextlib.redirect_stderr(stderr):
        code=cli.main(["scan","http://127.0.0.1:9/","--i-am-authorized",
                       "--auth-profile",str(profile)])
    assert code==2 and secret not in stderr.getvalue()
def _report(findings,target="https://x.example/"):
    return {"target":target,"score":50,"grade":"D","tech":[],"findings":findings,"chains":[]}
def _finding(fid,sev="low",evidence="ev",module="m",title="T"):
    return {"id":fid,"title":title,"severity":sev,"module":module,
            "target":"https://x.example/","evidence":evidence,"recommendation":"fix"}
def test_diff_new_fixed_remaining_severity_change():
    from apex.diff import diff_reports,diff_terminal
    prev=_report([_finding("a","high"),_finding("b"),_finding("c","medium"),
                  _finding("dup",evidence="same"),_finding("dup",evidence="same")])
    curr=_report([_finding("a","critical"),_finding("c","medium"),_finding("d"),
                  _finding("dup",evidence="same")])
    diff=diff_reports(prev,curr)
    assert diff["counts"]=={"new":1,"fixed":2,"remaining":3}  # b + one dup fixed
    assert diff["new"][0]["id"]=="d" and {f["id"] for f in diff["fixed"]}=={"b","dup"}
    assert diff["severity_changes"]==[{"id":"a","title":"T","from":"high","to":"critical"}]
    term=diff_terminal(diff)
    assert "new=1 fixed=2 remaining=3" in term and "severity changed" in term
    changed=diff_reports(prev,_report([],target="https://y.example/"))
    assert changed["target_changed"] and "target changed" in diff_terminal(changed)
    leaky=diff_reports(_report([]),_report([_finding("x",evidence="Cookie: session=topsecretvalue")]))
    assert "topsecretvalue" not in str(leaky)
def test_diff_gate_and_cli_exit_codes(tmp_path):
    import contextlib,io,json,apex.cli as cli
    from apex.diff import diff_reports,diff_has_new
    prev=_report([_finding("a","high")])
    same=diff_reports(prev,_report([_finding("a","high")]))
    assert not diff_has_new(same) and not diff_has_new(same,"low")
    regressed=diff_reports(prev,_report([_finding("a","high"),_finding("new-low","low")]))
    assert diff_has_new(regressed) and diff_has_new(regressed,"low")
    assert not diff_has_new(regressed,"high")  # new finding below the gate
    prev_path=tmp_path/"prev.json"; prev_path.write_text(json.dumps(prev))
    curr_path=tmp_path/"curr.json"
    curr_path.write_text(json.dumps(_report([_finding("a","high"),_finding("new-low","low")])))
    out_path=tmp_path/"out.json"; stdout=io.StringIO()
    with contextlib.redirect_stdout(stdout):
        assert cli.main(["report",str(curr_path),"--diff",str(prev_path),
                         "--json",str(out_path)])==1  # new finding fails CI
        assert cli.main(["report",str(curr_path),"--diff",str(prev_path),
                         "--fail-on","critical"])==0  # below gate, nothing at/above critical
        assert cli.main(["report",str(prev_path),"--diff",str(prev_path)])==0  # no regression
    assert "APEX diff" in stdout.getvalue()
    assert json.loads(out_path.read_text())["diff"]["counts"]["new"]==1
    stderr=io.StringIO()
    with contextlib.redirect_stderr(stderr):
        assert cli.main(["report",str(curr_path),"--diff",str(tmp_path/"missing.json")])==2
    bad=tmp_path/"bad.json"; bad.write_text('{"nope": true}')
    with contextlib.redirect_stderr(stderr):
        assert cli.main(["report",str(curr_path),"--diff",str(bad)])==2
def test_delay_gate_spacing_and_validation():
    from apex.recon import DelayGate,validate_delay
    clock=[100.0]; sleeps=[]
    def fake_sleep(seconds):
        sleeps.append(seconds); clock[0]+=seconds
    gate=DelayGate(2.0,sleep_fn=fake_sleep,clock=lambda:clock[0])
    gate.wait(); assert sleeps==[]  # first request never delayed
    clock[0]+=0.5; gate.wait(); assert sleeps==[1.5]
    gate.wait(); assert sleeps==[1.5,2.0]
    assert validate_delay(0)==0 and validate_delay(60)==60
    for bad in (-1,61):
        try:
            validate_delay(bad); assert False
        except ValueError:
            pass
def test_delay_applied_in_build_context():
    import time
    from apex.recon import build_context
    routes={"/":(200,'<a href="/a">a</a>'),"/a":(200,"ok")}
    srv,hits=_local_server(routes)
    times=[]
    orig_hits=hits
    try:
        base=f"http://127.0.0.1:{srv.server_address[1]}"
        start=time.monotonic()
        c=build_context(base+"/",timeout=5,crawl_depth=1,max_pages=5,delay=0.05)
        elapsed=time.monotonic()-start
    finally:
        srv.shutdown()
    # ~15 network probes (crawl+sitemap+exposed+security/robots+CORS), each
    # start spaced 0.05s: total must clearly exceed the no-delay runtime.
    assert len(orig_hits)>=10 and elapsed>=0.4
    assert c.crawl["delay"]==0.05
def test_cli_delay_validation():
    import contextlib,io,apex.cli as cli
    stderr=io.StringIO()
    with contextlib.redirect_stderr(stderr):
        assert cli.main(["scan","http://127.0.0.1:9/","--i-am-authorized","--delay","999"])==2
        assert cli.main(["demo","--delay","1"])==2
def test_scope_include_exclude_semantics():
    from apex.recon import compile_scope,in_scope
    inc,exc=compile_scope(["/app/*"],["/app/admin/*","*/logout*"])
    assert in_scope("https://x.example/app/home",inc,exc)
    assert not in_scope("https://x.example/app/admin/panel",inc,exc)  # exclude wins
    assert not in_scope("https://x.example/app/logout",inc,exc)
    assert not in_scope("https://x.example/other",inc,exc)  # include must match
    inc2,_=compile_scope(["app/*"],None)
    assert inc2==["/app/*"]  # normalized
    assert in_scope("https://x.example/anything",[],[])  # no scope = all
    assert in_scope("https://x.example/a/b/c",[],["/a/*"]) is False  # * crosses /
    try:
        compile_scope(["/ok","bad\npattern"],None); assert False
    except ValueError:
        pass
def test_crawl_scope_filters_links_and_seeds():
    from apex.recon import crawl
    routes={"/":(200,'<a href="/public">p</a><a href="/admin/panel">a</a><a href="/logout">l</a>'),
            "/public":(200,"ok"),"/admin/panel":(200,"secret"),"/logout":(200,"bye"),
            "/seeded":(200,"seed"),"/admin/seeded":(200,"no")}
    srv,hits=_local_server(routes)
    try:
        base=f"http://127.0.0.1:{srv.server_address[1]}"
        stats={}
        pages=crawl(base+"/",timeout=5,max_pages=10,max_depth=1,
                    seed_urls=[base+"/seeded",base+"/admin/seeded"],
                    exclude=["/admin/*","*/logout*"],stats=stats)
        visited=[p["url"].replace(base,"") for p in pages]
        assert visited==["/","/seeded","/public"]
        assert stats["skipped_scope"]==3
        assert not any("admin" in h or "logout" in h for h in hits)
        pages=crawl(base+"/",timeout=5,max_pages=10,max_depth=1,include=["/public"])
        assert [p["url"].replace(base,"") for p in pages]==["/","/public"]
    finally:
        srv.shutdown()
def test_sitemap_seeds_respect_scope():
    from apex.recon import build_context
    routes={"/":(200,"<html>home</html>"),
            "/sitemap.xml":(200,'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                                 '<url><loc>{B}/keep</loc></url>'
                                 '<url><loc>{B}/admin/hidden</loc></url></urlset>'),
            "/keep":(200,"ok"),"/admin/hidden":(200,"no")}
    srv,hits=_local_server(routes)
    try:
        base=f"http://127.0.0.1:{srv.server_address[1]}"
        routes["/sitemap.xml"]=(200,routes["/sitemap.xml"][1].replace("{B}",base))
        c=build_context(base+"/",timeout=5,crawl_depth=1,max_pages=10,exclude=["/admin/*"])
    finally:
        srv.shutdown()
    assert c.crawl["sitemap_urls"]==1 and c.crawl["exclude"]==["/admin/*"]
    assert not any("admin" in h for h in hits)
def test_version_160():
    import apex
    assert apex.__version__=="1.6.0"
def test_cli_scan_auth_env_cookie_precedence_and_exclude(tmp_path):
    import contextlib,io,json,os,apex.cli as cli
    secret="env-SECRETVALUE-555111"
    srv,seen=_auth_server(secret)
    old=os.environ.get("APEX_AUTH_HEADERS")
    os.environ["APEX_AUTH_HEADERS"]=json.dumps({"Authorization":"Bearer "+secret})
    stdout,stderr=io.StringIO(),io.StringIO()
    try:
        base=f"http://127.0.0.1:{srv.server_address[1]}"
        with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
            code=cli.main(["scan",base+"/","--i-am-authorized","--auth-env",
                           "--cookie","session=cli-SECRETVALUE-222",
                           "--exclude","/private","--delay","0.01"])
    finally:
        srv.shutdown()
        if old is None: os.environ.pop("APEX_AUTH_HEADERS",None)
        else: os.environ["APEX_AUTH_HEADERS"]=old
    assert code==0
    assert secret not in stdout.getvalue()+stderr.getvalue()
    assert "cli-SECRETVALUE-222" not in stdout.getvalue()
    root=[h for path,h in seen if path=="/"][0]
    assert root.get("Authorization")=="Bearer "+secret
    assert "cli-SECRETVALUE-222" in root.get("Cookie","")  # explicit --cookie wins
    assert not any(path=="/private" for path,h in seen)  # scope honored via CLI

# --- v1.5.0 parallel checks/crawl, custom rules, TOML config, schema, HTML ---
def test_parallel_checks_deterministic_and_bounded():
    import threading,time
    seq=[(f.id,f.title) for f in run_checks(demo_context(),max_workers=1)]
    par=[(f.id,f.title) for f in run_checks(demo_context(),max_workers=8)]
    assert seq==par and len(seq)>=15  # identical order and content
    active=[0]; peak=[0]; lock=threading.Lock()
    def make(i):
        def check(c):
            with lock:
                active[0]+=1; peak[0]=max(peak[0],active[0])
            time.sleep(0.05)
            with lock: active[0]-=1
            return [Finding(f"extra-{i}","t","info","x",c.url)]
        return check
    out=run_checks(ctx(),max_workers=2,extra=[make(i) for i in range(6)])
    assert peak[0]==2  # bounded by max_workers, and actually parallel
    assert [f.id for f in out if f.id.startswith("extra-")]==[f"extra-{i}" for i in range(6)]
    for bad in (0,65,-1,"8",True):
        try:
            run_checks(ctx(),max_workers=bad); assert False
        except ValueError:
            pass
def test_parallel_crawl_order_scope_delay_and_cookie_stripping():
    import threading,time
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    from apex.recon import crawl
    routes={"/":(200,'<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>'
                     '<a href="/d">d</a><a href="/admin/x">x</a>'),
            "/a":(200,"A"),"/b":(200,"B"),"/c":(200,"C"),"/admin/x":(200,"no")}
    srv,hits=_local_server(routes)
    try:
        base=f"http://127.0.0.1:{srv.server_address[1]}"
        routes["/d"]=(200,"D")
        seq=[p["url"].replace(base,"") for p in crawl(
            base+"/",timeout=5,max_pages=10,max_depth=1,exclude=["/admin/*"])]
        par=[p["url"].replace(base,"") for p in crawl(
            base+"/",timeout=5,max_pages=10,max_depth=1,exclude=["/admin/*"],max_workers=4)]
        assert seq==par==["/","/a","/b","/c","/d"]
        assert not any("admin" in h for h in hits)
        start=time.monotonic()
        crawl(base+"/",timeout=5,max_pages=10,max_depth=1,exclude=["/admin/*"],
              max_workers=4,delay=0.05)
        # 5 request starts spaced 0.05s despite parallel fetching.
        assert time.monotonic()-start>=0.15
    finally:
        srv.shutdown()
def test_parallel_crawl_strips_cookie_on_cross_origin_redirect():
    import threading
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    from apex.recon import crawl
    seen=[]
    def handler(routes,redirects):
        class H(BaseHTTPRequestHandler):
            def log_message(self,*a): pass
            def do_GET(self):
                seen.append((self.server.server_address[1],self.path,dict(self.headers)))
                if self.path in redirects:
                    self.send_response(302)
                    self.send_header("Location",redirects[self.path])
                    self.send_header("Content-Length","0"); self.end_headers(); return
                status,body=routes.get(self.path,(404,"nope"))
                data=body.encode(); self.send_response(status)
                self.send_header("Content-Length",str(len(data))); self.end_headers()
                self.wfile.write(data)
        return H
    srv_b=ThreadingHTTPServer(("127.0.0.1",0),handler({"/landing":(200,"ok")},{}))
    threading.Thread(target=srv_b.serve_forever,daemon=True).start()
    target=f"http://127.0.0.1:{srv_b.server_address[1]}/landing"
    links="".join(f'<a href="/r{i}">r</a>' for i in range(3))
    srv_a=ThreadingHTTPServer(("127.0.0.1",0),handler(
        {"/":(200,links)},{f"/r{i}":target for i in range(3)}))
    threading.Thread(target=srv_a.serve_forever,daemon=True).start()
    try:
        base=f"http://127.0.0.1:{srv_a.server_address[1]}"
        pages=crawl(base+"/",timeout=5,cookie="session=TOPSECRETVALUE",
                    max_pages=10,max_depth=1,max_workers=4)
        assert len(pages)==4
    finally:
        srv_a.shutdown(); srv_b.shutdown()
    on_a=[h for port,path,h in seen if port==srv_a.server_address[1]]
    on_b=[h for port,path,h in seen if port==srv_b.server_address[1]]
    assert on_a and all("TOPSECRETVALUE" in h.get("Cookie","") for h in on_a)
    assert len(on_b)==3 and all("Cookie" not in h for h in on_b)  # stripped
def _rules_data():
    return {"rules":[
        {"id":"debug-flag","title":"Debug on","severity":"medium",
         "recommendation":"Turn it off.",
         "match":{"type":"content","pattern":"DEBUG\\s*=\\s*true","ignore_case":True}},
        {"id":"legacy","title":"Legacy banner","severity":"low",
         "recommendation":"Upgrade.",
         "match":{"type":"header","name":"Server","pattern":"Apache/2\\.2"}},
        {"id":"no-x-robots","title":"X-Robots missing","severity":"info",
         "recommendation":"Consider it.",
         "match":{"type":"header_missing","name":"X-Robots-Tag"}}]}
def test_custom_rules_match_and_redact():
    from apex.rules import validate_rules,check_custom_rules
    rules=validate_rules(_rules_data())
    c=ctx(headers={"Server":"Apache/2.2.1"},body="x DEBUG = true; token=shouldnotleak123")
    out=check_custom_rules(c,rules)
    assert [f.id for f in out]==["custom/debug-flag","custom/legacy","custom/no-x-robots"]
    assert all(f.module=="custom-rules" for f in out)
    assert out[0].severity=="medium" and out[0].recommendation=="Turn it off."
    assert "DEBUG = true" not in out[0].evidence and "****(len=" in out[0].evidence
    assert "shouldnotleak123" not in out[0].evidence
    clean=ctx(headers={"Server":"nginx","X-Robots-Tag":"noindex"},body="hello")
    assert check_custom_rules(clean,rules)==[]
    js_only=validate_rules({"rules":[{"id":"in-js","title":"t","severity":"high",
        "recommendation":"r","match":{"type":"content","pattern":"eval\\(","where":"js"}}]})
    assert check_custom_rules(ctx(body="eval(x)"),js_only)==[]  # body not searched
    assert len(check_custom_rules(ctx(js_bodies={"a.js":"eval(x)"}),js_only))==1
def test_custom_rules_strict_validation():
    import copy
    from apex.rules import validate_rules,RulesError
    def bad(mutate):
        data=copy.deepcopy(_rules_data()); mutate(data)
        try:
            validate_rules(data); assert False
        except RulesError:
            pass
    bad(lambda d: d.update(extra=1))
    bad(lambda d: d["rules"][0].update(command="rm -rf /"))  # no code fields
    bad(lambda d: d["rules"][0].pop("recommendation"))
    bad(lambda d: d["rules"][0].update(severity="urgent"))
    bad(lambda d: d["rules"][1].update(id="debug-flag"))  # duplicate
    bad(lambda d: d["rules"][0].update(id="Bad ID!"))
    bad(lambda d: d["rules"][0]["match"].update(pattern="(["))
    bad(lambda d: d["rules"][0]["match"].update(pattern="(\\w+)+$"))  # nested quantifier
    bad(lambda d: d["rules"][0]["match"].update(type="xpath"))
    bad(lambda d: d["rules"][0]["match"].update(where="cookies"))
    bad(lambda d: d["rules"][2]["match"].update(pattern="x"))  # not allowed here
    bad(lambda d: d["rules"][1]["match"].update(name="Bad Header"))
    bad(lambda d: d.update(rules=[]))
def test_custom_rules_merge_reports_sarif_and_gate(tmp_path):
    import json,apex.cli as cli
    from apex.report import summary,to_sarif,gate_failed
    from apex.rules import validate_rules,check_custom_rules
    findings=check_custom_rules(ctx(body="DEBUG=true"),validate_rules(_rules_data()))
    data=summary("https://x.example/",findings,[])
    assert data["counts"]=={"medium":1,"info":1}
    assert gate_failed(data,"medium") and not gate_failed(data,"high")
    doc=json.loads(to_sarif(data))
    assert {r["ruleId"] for r in doc["runs"][0]["results"]}=={"custom/debug-flag","custom/no-x-robots"}
    # End to end via CLI demo: custom finding lands in JSON + SARIF.
    rules_path=tmp_path/"rules.json"
    rules_path.write_text(json.dumps({"rules":[{"id":"demobank","title":"DemoBank marker",
        "severity":"high","recommendation":"n/a",
        "match":{"type":"content","pattern":"DemoBank","where":"body"}}]}))
    json_path,sarif_path=tmp_path/"r.json",tmp_path/"r.sarif"
    assert cli.main(["demo","--rules",str(rules_path),"--json",str(json_path),
                     "--sarif",str(sarif_path),"--fail-on","high"])==1
    report=json.loads(json_path.read_text())
    assert any(f["id"]=="custom/demobank" for f in report["findings"])
    assert "custom/demobank" in sarif_path.read_text()
def test_rules_and_concurrency_cli_errors(tmp_path):
    import contextlib,io,apex.cli as cli
    stderr=io.StringIO()
    with contextlib.redirect_stderr(stderr):
        assert cli.main(["demo","--concurrency","0"])==2
        assert cli.main(["demo","--concurrency","999"])==2
        assert cli.main(["demo","--rules",str(tmp_path/"missing.json")])==2
        bad=tmp_path/"bad.json"; bad.write_text("{not json")
        assert cli.main(["demo","--rules",str(bad)])==2
        assert cli.main(["report","x.json","--rules",str(bad)])==2
        assert cli.main(["scan","https://x.example/","--concurrency","4"])==2  # auth guard
def test_config_parse_and_strict_validation():
    from apex.config import parse_config_text,_parse_toml_subset,ConfigError
    cfg=parse_config_text('concurrency = 4\ndelay = 0.5\nfail_on = "high"\n'
                          'exclude = ["/admin/*", "*/logout*"] # comment\nai = true\n')
    assert cfg=={"concurrency":4,"delay":0.5,"fail_on":"high",
                 "exclude":["/admin/*","*/logout*"],"ai":True}
    # The Python 3.10 fallback parser accepts the same documented subset.
    assert _parse_toml_subset('threads = 3\njson = "a#b.json"\ninclude = []\n')=={
        "threads":3,"json":"a#b.json","include":[]}
    for text in ('unknown_key = 1\n','cookie = "session=x"\n',
                 'i_am_authorized = true\n','auth_profile = "a.json"\n',
                 'threads = "many"\n','ai = 1\n','concurrency = 0\n',
                 'concurrency = 65\n','delay = 61\n','fail_on = "urgent"\n',
                 'exclude = "/admin/*"\n','[apex]\nthreads = 2\n',
                 'threads = 2\nthreads = 3\n'):
        try:
            parse_config_text(text); assert False, text
        except ConfigError:
            pass
    try:
        _parse_toml_subset("[apex]\nthreads = 2\n"); assert False
    except ConfigError:
        pass
def test_config_cli_override_and_shared_defaults(tmp_path):
    import contextlib,io,json,apex.cli as cli
    cfg=tmp_path/"apex.toml"
    from_config=tmp_path/"from-config.json"; from_cli=tmp_path/"from-cli.json"
    cfg.write_text(f'json = "{from_config}"\nfail_on = "info"\ndelay = 5\nconcurrency = 1\n')
    # Config supplies json + fail_on; scan-only delay is ignored by demo.
    with contextlib.redirect_stdout(io.StringIO()):
        assert cli.main(["demo","--config",str(cfg)])==1  # fail_on=info from config
    assert json.loads(from_config.read_text())["schema_version"]=="1.0"
    # CLI --json overrides the config path; CLI --fail-on overrides too.
    with contextlib.redirect_stdout(io.StringIO()):
        assert cli.main(["demo","--config",str(cfg),"--json",str(from_cli),
                         "--fail-on","critical"])==1  # demo has criticals
    assert from_cli.exists()
    # Secrets/authorization in config are rejected; auth guard intact.
    bad=tmp_path/"bad.toml"; bad.write_text("i_am_authorized = true\n")
    stderr=io.StringIO()
    with contextlib.redirect_stderr(stderr):
        assert cli.main(["demo","--config",str(bad)])==2
        assert cli.main(["scan","https://x.example/","--config",str(cfg)])==2
        assert cli.main(["demo","--config",str(tmp_path/"missing.toml")])==2
def test_schema_version_in_json_outputs():
    import json
    from apex.report import summary,to_json
    from apex.models import SCHEMA_VERSION
    data=summary("https://x.example/",[],[])
    assert data["schema_version"]==SCHEMA_VERSION=="1.0"
    assert json.loads(to_json(data))["schema_version"]=="1.0"
    # Re-emitting an older report (no field) gains the current version.
    assert json.loads(to_json({"target":"u","findings":[]}))["schema_version"]=="1.0"
def test_html_interactive_standalone_and_escaped():
    from apex.report import summary,to_html
    fs=[Finding("x","<script>alert(1)</script>","critical","m","u",
                "Cookie: session=topsecretvalue","fix <b>now</b>"),
        Finding("y","Low one","low","m","u","ev","fix low")]
    page=to_html(summary("https://x.example/?token=abc123secret",fs,[]))
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert "topsecretvalue" not in page and "abc123secret" not in page
    assert 'data-filter="all"' in page and 'data-filter="critical"' in page
    assert 'data-filter="low"' in page and 'id="search"' in page
    assert 'data-severity="critical"' in page and "CRITICAL (1)" in page
    assert "<script>" in page  # inline filter script
    assert 'src="http' not in page and "href=\"http" not in page and "<link" not in page
    assert "fix low" in page
