import json,re,socket,ssl,urllib.request,urllib.parse
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from datetime import datetime,timezone
from .models import TargetContext
UA={"User-Agent":"APEX/1.2 authorized-security-audit"}
TECH=[("WordPress",r"wp-content|wp-includes"),("Drupal",r"Drupal|drupal"),("Joomla",r"Joomla"),("Laravel",r"laravel_session|XSRF-TOKEN"),
("Django",r"csrftoken|__admin_media"),("Rails",r"authenticity_token|_session_id"),("React",r"react|__NEXT_DATA__"),("Next.js",r"__NEXT_DATA__|_next/static"),
("Vue",r"vue|__NUXT__"),("Angular",r"ng-version|angular"),("jQuery",r"jquery"),("Bootstrap",r"bootstrap"),
("Cloudflare",r"cloudflare"),("nginx",r"nginx"),("Apache",r"Apache"),("IIS",r"Microsoft-IIS"),("PHP",r"PHP/|\.php"),
("ASP.NET",r"ASP\.NET|__VIEWSTATE"),("Node/Express",r"Express"),("Shopify",r"Shopify|cdn\.shopify"),("Firebase",r"firebase")]
def fingerprint(headers,body):
    blob=" ".join(f"{k}:{v}" for k,v in headers.items())+" "+(body or "")[:20000]
    return [name for name,pat in TECH if re.search(pat,blob,re.I)]
class Parser(HTMLParser):
    def __init__(self): super().__init__();self.links=[];self.scripts=[];self.forms=[];self.resources=[];self._form=None
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=="a" and a.get("href"): self.links.append(a["href"])
        if tag=="script" and a.get("src"): self.scripts.append(a["src"])
        if tag in ("script","link","img","iframe","source","video","audio","embed","object","form"):
            url=a.get("src") or a.get("href") or a.get("data") or (a.get("action") if tag=="form" else None)
            if url: self.resources.append({"tag":tag,"url":url,"integrity":a.get("integrity",""),"rel":a.get("rel","")})
        if tag=="form": self._form={"action":a.get("action",""),"method":a.get("method","get"),"fields":[]}
        if tag in ("input","select","textarea") and self._form is not None and a.get("name"): self._form["fields"].append(a["name"])
    def handle_endtag(self,tag):
        if tag=="form" and self._form is not None: self.forms.append(self._form);self._form=None
def parse_html(body):
    p=Parser()
    try:p.feed(body or "")
    except Exception:pass
    return p.links,p.scripts,p.forms
def parse_resources(body):
    p=Parser()
    try:p.feed(body or "")
    except Exception:pass
    return p.resources
def _origin(url):
    u=urllib.parse.urlparse(url); return (u.scheme.lower(),u.netloc.lower())
class CookieSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip Cookie on cross-origin redirects or https-to-http downgrade."""
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        new=super().redirect_request(req,fp,code,msg,headers,newurl)
        if new is not None and _origin(req.full_url)!=_origin(newurl):
            for store in (new.headers,new.unredirected_hdrs):
                for key in [k for k in store if k.lower()=="cookie"]:
                    del store[key]
        return new
def fetch(url,timeout=10,cookie=None,extra_headers=None):
    h=dict(UA)
    if cookie:h["Cookie"]=cookie
    if extra_headers:h.update(extra_headers)
    req=urllib.request.Request(url,headers=h)
    opener=urllib.request.build_opener(CookieSafeRedirectHandler())
    try:
        with opener.open(req,timeout=timeout) as r:
            body=r.read(2_000_000).decode("utf-8","ignore")
            return r.status,dict(r.headers),body
    except urllib.error.HTTPError as e:
        return e.code,dict(e.headers or {}),e.read(500_000).decode("utf-8","ignore") if e.fp else ""
def tls_info(host,port=443):
    try:
        ctx=ssl.create_default_context()
        with socket.create_connection((host,port),timeout=8) as sock:
            with ctx.wrap_socket(sock,server_hostname=host) as ss:
                cert=ss.getpeercert(); exp=datetime.strptime(cert["notAfter"],"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                return {"version":ss.version(),"days_left":(exp-datetime.now(timezone.utc)).days}
    except Exception as e: return {"error":str(e)}
def looks_like_exposed(path,body):
    """Simple content signatures so SPA fallbacks are not false positives."""
    if not body: return False
    text=body[:8192]; low=text.lower()
    is_html=low.lstrip().startswith(("<!doctype","<html"))
    if path=="/.env":
        return not is_html and any("=" in line and not line.strip().startswith("#") for line in text.splitlines())
    if path=="/.git/config": return "[core]" in low or "repositoryformatversion" in low
    if path=="/.git/HEAD": return text.strip().startswith("ref:") or bool(re.fullmatch(r"[0-9a-f]{40}",text.strip()))
    if path=="/backup.zip": return text.startswith("PK\x03\x04")
    if path=="/phpinfo.php": return "phpinfo" in low or "php version" in low
    if path=="/server-status": return "server status" in low or "server version" in low
    if path=="/dump.sql": return any(k in low for k in ("create table","insert into","-- mysql dump","-- postgresql"))
    if path=="/.DS_Store": return text.startswith("Bud1")
    if path.endswith(".bak"): return not is_html and ("<?php" in low or "define(" in low or "=" in text)
    return not is_html
EXPOSED_PATHS=["/.env","/.git/config","/.git/HEAD","/backup.zip","/phpinfo.php","/server-status","/dump.sql","/.DS_Store","/config.php.bak"]
def build_context(url,timeout=10,cookie=None,threads=10):
    status,headers,body=fetch(url,timeout,cookie)
    links,scripts,forms=parse_html(body)
    base=urllib.parse.urljoin(url,"/")
    ctx=TargetContext(url=url,status=status,headers=headers,body=body,forms=forms,
        links=[urllib.parse.urljoin(base,l) for l in links],
        scripts=[urllib.parse.urljoin(base,s) for s in scripts])
    sc=headers.get("Set-Cookie") or headers.get("set-cookie")
    if sc: ctx.cookies=[sc]
    ctx.tech=fingerprint(headers,body)
    # JS bodies same-origin, bounded
    def get_js(u):
        try:
            s,h,b=fetch(u,timeout,cookie); return u,b if s==200 else ""
        except Exception: return u,""
    js=[s for s in ctx.scripts if _origin(s)==_origin(url)][:15]
    with ThreadPoolExecutor(max_workers=max(1,threads)) as ex:
        for u,b in ex.map(get_js,js):
            if b: ctx.js_bodies[u]=b
    def probe(path):
        try:
            s,h,b=fetch(urllib.parse.urljoin(base,path),timeout,cookie)
            # HTTP 200 alone is not proof: SPA fallbacks answer 200 HTML
            # for every path. Only count content that matches the file.
            return path,(s if s==200 and looks_like_exposed(path,b) else 0)
        except Exception: return path,0
    with ThreadPoolExecutor(max_workers=max(1,threads)) as ex:
        for path,s in ex.map(probe,EXPOSED_PATHS): ctx.exposed[path]=s
    ctx.resources=[{**r,"url":urllib.parse.urljoin(base,r["url"])} for r in parse_resources(body)]
    def get_text(path):
        try: return fetch(urllib.parse.urljoin(base,path),timeout,cookie)
        except Exception: return 0,{},""
    def looks_like(body,fields):
        # SPA fallbacks answer 200 HTML for every path; require real fields.
        return bool(body) and not body.lstrip().lower().startswith(("<!doctype","<html")) \
            and bool(re.search(r"(?im)^\s*(?:"+fields+r")\s*:",body))
    s,h,b=get_text("/.well-known/security.txt")
    if not (s==200 and looks_like(b,"contact|expires|policy|encryption")):
        s2,h2,b2=get_text("/security.txt")
        if s2==200 and looks_like(b2,"contact|expires|policy|encryption"): s,b=s2,b2
        else: s,b=s2,""
    ctx.security_txt={"found":bool(b),"status":s,"body":b}
    s,h,b=get_text("/robots.txt")
    found=s==200 and looks_like(b,"user-agent|disallow|allow|sitemap")
    ctx.robots={"found":found,"status":s,"body":b if found else ""}
    # CORS reflection probe: unauthenticated GETs with a foreign/null Origin.
    for origin in ("https://apex-cors-probe.invalid","null"):
        try:
            s,h,b=fetch(url,timeout,None,{"Origin":origin})
            hl={k.lower():v for k,v in h.items()}
            ctx.cors_probes.append({"origin":origin,
                "acao":hl.get("access-control-allow-origin",""),
                "credentials":hl.get("access-control-allow-credentials","").lower()=="true"})
        except Exception: pass
    parsed=urllib.parse.urlparse(url)
    if parsed.scheme=="https": ctx.tls=tls_info(parsed.hostname,parsed.port or 443)
    return ctx
def subdomains(domain,timeout=15):
    found=set()
    for url in (f"https://crt.sh/?q=%25.{domain}&output=json",f"https://api.hackertarget.com/hostsearch/?q={domain}"):
        try:
            req=urllib.request.Request(url,headers=UA)
            with urllib.request.urlopen(req,timeout=timeout) as r: text=r.read().decode("utf-8","ignore")
            if "crt.sh" in url:
                for row in json.loads(text):
                    for n in str(row.get("name_value","")).splitlines():
                        n=n.strip().lstrip("*.").lower()
                        if n.endswith(domain): found.add(n)
            else:
                for line in text.splitlines():
                    n=line.split(",")[0].strip().lower()
                    if n.endswith(domain): found.add(n)
        except Exception as e: print(f"[!] source failed {url.split('/')[2]}: {e}")
    return sorted(found)
def resolve(host):
    try: return socket.gethostbyname(host)
    except Exception: return None
def probe_host(host,timeout=6):
    ip=resolve(host)
    if not ip: return {"host":host,"ip":None,"live":False}
    for scheme in ("https","http"):
        try:
            s,h,b=fetch(f"{scheme}://{host}",timeout)
            return {"host":host,"ip":ip,"live":True,"url":f"{scheme}://{host}","status":s,"tech":fingerprint(h,b),"title":(re.search(r"<title>(.*?)</title>",b,re.I|re.S).group(1).strip()[:80] if re.search(r"<title>(.*?)</title>",b,re.I|re.S) else "")}
        except Exception: continue
    return {"host":host,"ip":ip,"live":False}
def recon(domain,threads=20,timeout=8):
    subs=subdomains(domain)
    if domain not in subs: subs=[domain]+subs
    with ThreadPoolExecutor(max_workers=max(1,threads)) as ex:
        hosts=list(ex.map(lambda h:probe_host(h,timeout),subs[:200]))
    return {"domain":domain,"subdomains":subs,"hosts":hosts,"live":[h for h in hosts if h.get("live")]}
