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
