import fnmatch,json,re,socket,ssl,threading,time,urllib.request,urllib.parse
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from datetime import datetime,timezone
from . import __version__
from .models import TargetContext,SCHEMA_VERSION
UA={"User-Agent":f"APEX/{__version__} authorized-security-audit"}
MAX_DELAY=60.0
# Resource limits (documented in README "Resource limits"): every response
# body read is capped, so a hostile or broken target cannot exhaust memory.
# The cap truncates silently: checks only ever see the first bytes.
DEFAULT_MAX_RESPONSE_BYTES=2_000_000
MIN_MAX_RESPONSE_BYTES=1024
MAX_MAX_RESPONSE_BYTES=20_000_000
def validate_max_response_bytes(value):
    if isinstance(value,bool) or not isinstance(value,int):
        raise ValueError("--max-response-bytes must be an integer")
    if not MIN_MAX_RESPONSE_BYTES<=value<=MAX_MAX_RESPONSE_BYTES:
        raise ValueError(f"--max-response-bytes must be between {MIN_MAX_RESPONSE_BYTES} and {MAX_MAX_RESPONSE_BYTES}")
    return value
def validate_delay(delay):
    delay=float(delay or 0)
    if delay<0 or delay>MAX_DELAY: raise ValueError(f"--delay must be between 0 and {MAX_DELAY:g} seconds")
    return delay
class DelayGate:
    """Polite request spacing: request *starts* are at least `delay` seconds
    apart, shared across threads. The first request is never delayed."""
    def __init__(self,delay=0,sleep_fn=None,clock=None):
        self.delay=validate_delay(delay); self._sleep=sleep_fn or time.sleep
        self._clock=clock or time.monotonic; self._lock=threading.Lock(); self._last=None
    def wait(self):
        if not self.delay: return
        with self._lock:
            now=self._clock()
            if self._last is not None:
                remaining=self.delay-(now-self._last)
                if remaining>0: self._sleep(remaining); now=self._clock()
            self._last=now
def compile_scope(include=None,exclude=None):
    """Validate/normalize crawl path glob patterns (fnmatch; * crosses /).
    Patterns match the URL path only, e.g. /admin/* or */logout*."""
    def norm(patterns,kind):
        out=[]
        for pat in patterns or []:
            pat=str(pat).strip()
            if not pat or len(pat)>200 or any(c in pat for c in "\r\n\x00"):
                raise ValueError(f"invalid --{kind} pattern")
            if not pat.startswith(("/","*")): pat="/"+pat
            out.append(pat)
        return out
    return norm(include,"include"),norm(exclude,"exclude")
def in_scope(url,include=None,exclude=None):
    """Exclude wins; a non-empty include list must match. Path-only match."""
    path=urllib.parse.urlparse(url).path or "/"
    if any(fnmatch.fnmatchcase(path,p) for p in exclude or []): return False
    if include and not any(fnmatch.fnmatchcase(path,p) for p in include): return False
    return True
# (name, pattern, body-confidence) — header matches are always "high".
# Patterns are deliberately specific: bare words like "react" false-positive
# on ordinary prose, so body markers require framework-shaped evidence.
TECH=[("WordPress",r"wp-content|wp-includes","high"),("Drupal",r"sites/default/files|drupal\.js|X-Drupal","high"),
("Joomla",r"/media/jui/|joomla!","medium"),("Laravel",r"laravel_session|XSRF-TOKEN","high"),
("Django",r"csrftoken|__admin_media","medium"),("Rails",r"authenticity_token|_session_id","medium"),
("React",r"data-reactroot|react-dom|__REACT","medium"),("Next.js",r"__NEXT_DATA__|_next/static","high"),
("Nuxt",r"__NUXT__|_nuxt/","high"),("Vue",r"__VUE__|vue(?:\.min)?\.js|data-v-[0-9a-f]{8}","medium"),
("Angular",r"ng-version|angular(?:\.min)?\.js","high"),("Svelte",r"svelte-[0-9a-z]{6}|__svelte","medium"),
("Gatsby",r"___gatsby|gatsby-","high"),("Vite",r"/@vite/|vite/client","high"),
("jQuery",r"jquery(?:-\d|\.min\.js|/)","medium"),("Bootstrap",r"bootstrap(?:\.min)?\.(?:css|js)|data-bs-","medium"),
("Cloudflare",r"cloudflare","high"),("nginx",r"nginx","high"),("Apache",r"Apache","high"),
("IIS",r"Microsoft-IIS","high"),("Tomcat",r"Apache-Coyote|Tomcat","high"),("Jetty",r"Jetty","high"),
("Envoy",r"envoy","high"),("Vercel",r"vercel","high"),("Netlify",r"netlify","high"),
("CloudFront",r"cloudfront","high"),("Fastly",r"fastly","high"),
("PHP",r"PHP/|\.php(?:\?|\"|'| )","medium"),("ASP.NET",r"ASP\.NET|__VIEWSTATE","high"),
("Node/Express",r"X-Powered-By:\s*Express|express-session","high"),
("Shopify",r"cdn\.shopify|Shopify\.theme","high"),("Firebase",r"firebaseio\.com|firebaseapp\.com","medium")]
def fingerprint_details(headers,body,cookies=None):
    """Tech guesses with confidence. Header evidence is strong; body markers
    vary. This is a heuristic lead, never a certainty."""
    head=" ".join(f"{k}:{v}" for k,v in (headers or {}).items())
    if cookies: head+=" "+" ".join(cookies)
    text=(body or "")[:50000]; out=[]
    for name,pat,body_conf in TECH:
        if re.search(pat,head,re.I): out.append({"name":name,"confidence":"high","evidence":"response header/cookie"})
        elif re.search(pat,text,re.I): out.append({"name":name,"confidence":body_conf,"evidence":"page content marker"})
    return out
def fingerprint(headers,body):
    return [d["name"] for d in fingerprint_details(headers,body)]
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
DEFAULT_SENSITIVE={"cookie","authorization","x-api-key","api-key","x-auth-token"}
class CookieSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip Cookie and auth-profile headers on cross-origin redirects
    (which includes https-to-http downgrades: scheme is part of origin)."""
    def __init__(self,sensitive=None):
        super().__init__()
        self.sensitive=DEFAULT_SENSITIVE|{str(s).lower() for s in sensitive or []}
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        new=super().redirect_request(req,fp,code,msg,headers,newurl)
        if new is not None and _origin(req.full_url)!=_origin(newurl):
            for store in (new.headers,new.unredirected_hdrs):
                for key in [k for k in store if k.lower() in self.sensitive]:
                    del store[key]
        return new
def fetch(url,timeout=10,cookie=None,extra_headers=None,auth=None,gate=None,max_bytes=DEFAULT_MAX_RESPONSE_BYTES):
    max_bytes=validate_max_response_bytes(max_bytes)
    h=dict(UA)
    sensitive=set()
    if auth is not None:
        h.update(getattr(auth,"headers",{}) or {})
        sensitive=set(getattr(auth,"header_names",lambda:set())())
        if cookie is None: cookie=getattr(auth,"cookie",None)
    if cookie:h["Cookie"]=cookie
    if extra_headers:h.update(extra_headers)
    if gate is not None: gate.wait()
    req=urllib.request.Request(url,headers=h)
    opener=urllib.request.build_opener(CookieSafeRedirectHandler(sensitive))
    try:
        with opener.open(req,timeout=timeout) as r:
            body=r.read(max_bytes).decode("utf-8","ignore")
            return r.status,dict(r.headers),body
    except urllib.error.HTTPError as e:
        return e.code,dict(e.headers or {}),e.read(min(500_000,max_bytes)).decode("utf-8","ignore") if e.fp else ""
STATIC_EXT=(".png",".jpg",".jpeg",".gif",".svg",".ico",".css",".js",".map",".woff",".woff2",
".ttf",".eot",".pdf",".zip",".gz",".tar",".mp4",".mp3",".webp",".avif",".xml",".txt",".json")
def normalize_url(url,base=None):
    """Absolute http(s) URL without fragment, or None for non-page schemes."""
    if base: url=urllib.parse.urljoin(base,url)
    u=urllib.parse.urlparse(url)
    if u.scheme.lower() not in ("http","https") or not u.netloc: return None
    return urllib.parse.urlunparse((u.scheme.lower(),u.netloc.lower(),u.path or "/","",u.query,""))
def same_origin(a,b): return _origin(a)==_origin(b)
def _crawlable(url):
    return not urllib.parse.urlparse(url).path.lower().endswith(STATIC_EXT)
def parse_sitemap(body):
    """Return (page_urls, nested_sitemap_urls) from sitemap XML.
    Namespace-agnostic; falls back to <loc> regex on malformed XML."""
    import xml.etree.ElementTree as ET
    pages=[]; nested=[]
    try:
        root=ET.fromstring(body or "")
        is_index=root.tag.rsplit("}",1)[-1].lower()=="sitemapindex"
        for el in root.iter():
            if el.tag.rsplit("}",1)[-1].lower()=="loc" and el.text and el.text.strip():
                (nested if is_index else pages).append(el.text.strip())
    except Exception:
        pages=[m.strip() for m in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>",body or "",re.I)]
    return pages,nested
def fetch_sitemap_urls(start_url,timeout=10,cookie=None,max_sitemaps=3,auth=None,gate=None,include=None,exclude=None,max_bytes=DEFAULT_MAX_RESPONSE_BYTES):
    """Same-origin page URLs from /sitemap.xml (one index level)."""
    base=urllib.parse.urljoin(start_url,"/")
    queue=[urllib.parse.urljoin(base,"/sitemap.xml")]; seen=set(); out=[]
    while queue and len(seen)<max_sitemaps:
        sm=queue.pop(0)
        if sm in seen or not same_origin(sm,start_url): continue
        seen.add(sm)
        try: status,headers,body=fetch(sm,timeout,cookie,auth=auth,gate=gate,max_bytes=max_bytes)
        except Exception: continue
        if status!=200 or "<" not in body[:200]: continue
        pages,nested=parse_sitemap(body)
        for u in pages:
            n=normalize_url(u,base)
            if n and same_origin(n,start_url) and _crawlable(n) and in_scope(n,include,exclude) and n not in out: out.append(n)
        for u in nested:
            n=normalize_url(u,base)
            if n and same_origin(n,start_url) and n not in seen: queue.append(n)
    return out
def crawl(start_url,timeout=10,cookie=None,max_pages=20,max_depth=1,seed_urls=None,fetch_fn=None,
          auth=None,gate=None,include=None,exclude=None,stats=None,delay=0,max_workers=1,max_bytes=DEFAULT_MAX_RESPONSE_BYTES):
    """Bounded same-origin BFS crawl. External links are never followed;
    credentials travel only through fetch(), whose redirect handler strips
    them on cross-origin redirects. Include/exclude path globs filter seeds
    and discovered links (the start URL itself is always fetched: the user
    named it explicitly). Returns page records with parsed HTML.

    With max_workers > 1 (v1.5.0) the front of the BFS queue is fetched
    concurrently in batches; results are processed in queue order, so page
    order, scope filtering and the max_pages cap match a sequential crawl.
    Every fetch still passes the shared DelayGate (request starts stay
    spaced by --delay) and fetch()'s cross-origin credential stripping."""
    include,exclude=compile_scope(include,exclude)
    if gate is None and delay: gate=DelayGate(delay)
    if fetch_fn is None:
        def fetch_fn(u,t,c): return fetch(u,t,c,auth=auth,gate=gate,max_bytes=max_bytes)
    max_pages=max(1,min(int(max_pages),100)); max_depth=max(0,min(int(max_depth),3))
    start=normalize_url(start_url)
    if not start: return []
    queue=[(start,0)]; queued={start}
    skipped=0
    for u in seed_urls or []:
        n=normalize_url(u,start)
        if n and same_origin(n,start) and _crawlable(n) and n not in queued:
            if in_scope(n,include,exclude): queue.append((n,0)); queued.add(n)
            else: skipped+=1
    workers=max(1,min(int(max_workers or 1),64))
    pages=[]
    while queue and len(pages)<max_pages:
        batch=queue[:min(workers,max_pages-len(pages))]
        del queue[:len(batch)]
        def fetch_one(item):
            try: return fetch_fn(item[0],timeout,cookie)
            except Exception: return None
        if workers==1 or len(batch)==1:
            fetched=[fetch_one(item) for item in batch]
        else:
            with ThreadPoolExecutor(max_workers=len(batch)) as ex:
                fetched=list(ex.map(fetch_one,batch))  # queue order preserved
        for (url,depth),result in zip(batch,fetched):
            if result is None: continue
            status,headers,body=result
            links,scripts,forms=parse_html(body)
            page={"url":url,"status":status,"depth":depth,"headers":headers,"body":body,
                  "links":[urllib.parse.urljoin(url,l) for l in links],
                  "scripts":[urllib.parse.urljoin(url,s) for s in scripts],
                  "forms":forms,"resources":[{**r,"url":urllib.parse.urljoin(url,r["url"])} for r in parse_resources(body)]}
            pages.append(page)
            if depth>=max_depth: continue
            for link in page["links"]:
                n=normalize_url(link,url)
                if n and same_origin(n,start) and _crawlable(n) and n not in queued:
                    if in_scope(n,include,exclude):
                        queued.add(n); queue.append((n,depth+1))
                    else: skipped+=1
    if stats is not None: stats["skipped_scope"]=skipped
    return pages
ENDPOINT_RE=re.compile(r"""["'`](/(?:api|v\d+|graphql|auth|oauth|admin|internal|private|account|users?|rest|ws|socket)[\w\-./~%:]*)["'`]""")
FETCH_RE=re.compile(r"""(?:fetch|axios(?:\.\w+)?|\$\.(?:get|post|ajax)|XMLHttpRequest|new\s+WebSocket)\s*\(\s*["'`]([^"'`\s]+)["'`]""")
def classify_endpoint(path):
    low=path.lower()
    if "graphql" in low: return "graphql"
    if any(k in low for k in ("/admin","/internal","/private")): return "admin/internal"
    if any(k in low for k in ("/auth","/oauth","/login","/token")): return "auth"
    if low.startswith(("/ws","/socket")) or "websocket" in low: return "websocket"
    if low.startswith(("/api","/rest")) or re.match(r"/v\d+/",low): return "api"
    return "other"
def extract_endpoints(js_bodies,base_url=""):
    """Endpoint paths referenced in JS, classified. Pure parsing: no
    requests are sent to the discovered endpoints."""
    found={}
    for src,body in (js_bodies or {}).items():
        candidates=[m.group(1) for m in ENDPOINT_RE.finditer(body or "")]
        candidates+=[m.group(1) for m in FETCH_RE.finditer(body or "")]
        for raw in candidates:
            raw=raw.strip()
            if raw.startswith(("http://","https://")):
                if base_url and not same_origin(raw,base_url): continue
                path=urllib.parse.urlparse(raw).path
            elif raw.startswith("/"):
                path=urllib.parse.urlparse(raw).path
            else:
                continue
            path=re.sub(r"\$\{[^}]*\}","{param}",path)
            if len(path)<2 or path.endswith((".js",".css",".png",".svg",".ico")): continue
            if path not in found:
                found[path]={"path":path,"kind":classify_endpoint(path),"source":src}
            if len(found)>=100: break
    return sorted(found.values(),key=lambda e:(e["kind"],e["path"]))
def tls_info(host,port=443,timeout=8):
    try:
        ctx=ssl.create_default_context()
        with socket.create_connection((host,port),timeout=timeout) as sock:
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
def build_context(url,timeout=10,cookie=None,threads=10,crawl_depth=0,max_pages=20,use_sitemap=True,
                  auth=None,delay=0,include=None,exclude=None,concurrency=1,max_bytes=DEFAULT_MAX_RESPONSE_BYTES):
    gate=DelayGate(delay); include,exclude=compile_scope(include,exclude)
    status,headers,body=fetch(url,timeout,cookie,auth=auth,gate=gate,max_bytes=max_bytes)
    links,scripts,forms=parse_html(body)
    base=urllib.parse.urljoin(url,"/")
    ctx=TargetContext(url=url,status=status,headers=headers,body=body,forms=forms,
        links=[urllib.parse.urljoin(url,l) for l in links],
        scripts=[urllib.parse.urljoin(url,s) for s in scripts])
    sc=headers.get("Set-Cookie") or headers.get("set-cookie")
    if sc: ctx.cookies=[sc]
    ctx.tech_details=fingerprint_details(headers,body,ctx.cookies)
    ctx.tech=[d["name"] for d in ctx.tech_details]
    ctx.pages=[{"url":url,"status":status,"depth":0}]
    ctx.crawl={"depth":max(0,min(int(crawl_depth),3)),"max_pages":max(1,min(int(max_pages),100)),
               "visited":1,"sitemap_urls":0,"delay":gate.delay,
               "include":include,"exclude":exclude,"skipped_scope":0,
               "authenticated":bool(auth),"concurrency":max(1,min(int(concurrency or 1),64)),
               "max_response_bytes":validate_max_response_bytes(max_bytes),"timeout":timeout}
    if crawl_depth and int(crawl_depth)>0:
        seeds=fetch_sitemap_urls(url,timeout,cookie,auth=auth,gate=gate,include=include,exclude=exclude,max_bytes=max_bytes) if use_sitemap else []
        ctx.crawl["sitemap_urls"]=len(seeds)
        # Reuse the already-fetched start page instead of fetching it twice.
        first={"url":normalize_url(url) or url,"status":status,"depth":0,"headers":headers,"body":body,
               "links":ctx.links,"scripts":ctx.scripts,"forms":forms,
               "resources":[{**r,"url":urllib.parse.urljoin(url,r["url"])} for r in parse_resources(body)]}
        def fetch_once(u,t,c):
            if normalize_url(u)==normalize_url(url): return status,headers,body
            return fetch(u,t,c,auth=auth,gate=gate,max_bytes=max_bytes)
        stats={}
        pages=crawl(url,timeout,cookie,max_pages=max_pages,max_depth=crawl_depth,
                    seed_urls=seeds,fetch_fn=fetch_once,include=include,exclude=exclude,stats=stats,
                    max_workers=concurrency,max_bytes=max_bytes)
        ctx.crawl["skipped_scope"]=stats.get("skipped_scope",0)
        ctx.pages=[{"url":p["url"],"status":p["status"],"depth":p["depth"]} for p in pages]
        ctx.crawl["visited"]=len(pages)
        seen_forms={(f.get("action",""),f.get("method","get"),tuple(f.get("fields",[]))) for f in ctx.forms}
        seen_links=set(ctx.links); seen_scripts=set(ctx.scripts); seen_res=set()
        merged_resources=[]
        for p in pages:
            for f in p["forms"]:
                key=(f.get("action",""),f.get("method","get"),tuple(f.get("fields",[])))
                if key not in seen_forms: seen_forms.add(key); ctx.forms.append(f)
            for l in p["links"]:
                if l not in seen_links: seen_links.add(l); ctx.links.append(l)
            for s in p["scripts"]:
                if s not in seen_scripts: seen_scripts.add(s); ctx.scripts.append(s)
            for r in p["resources"]:
                key=(r.get("tag"),r.get("url"))
                if key not in seen_res: seen_res.add(key); merged_resources.append(r)
            sc2=(p["headers"].get("Set-Cookie") or p["headers"].get("set-cookie"))
            if sc2 and sc2.split("=")[0] not in {c.split("=")[0] for c in ctx.cookies}:
                ctx.cookies.append(sc2)
        ctx._crawled_resources=merged_resources
    # JS bodies same-origin, bounded
    def get_js(u):
        try:
            s,h,b=fetch(u,timeout,cookie,auth=auth,gate=gate,max_bytes=max_bytes); return u,b if s==200 else ""
        except Exception: return u,""
    js=[s for s in ctx.scripts if _origin(s)==_origin(url)][:15]
    with ThreadPoolExecutor(max_workers=max(1,threads)) as ex:
        for u,b in ex.map(get_js,js):
            if b: ctx.js_bodies[u]=b
    def probe(path):
        try:
            s,h,b=fetch(urllib.parse.urljoin(base,path),timeout,cookie,auth=auth,gate=gate,max_bytes=max_bytes)
            # HTTP 200 alone is not proof: SPA fallbacks answer 200 HTML
            # for every path. Only count content that matches the file.
            return path,(s if s==200 and looks_like_exposed(path,b) else 0)
        except Exception: return path,0
    with ThreadPoolExecutor(max_workers=max(1,threads)) as ex:
        for path,s in ex.map(probe,EXPOSED_PATHS): ctx.exposed[path]=s
    ctx.resources=getattr(ctx,"_crawled_resources",None) or \
        [{**r,"url":urllib.parse.urljoin(url,r["url"])} for r in parse_resources(body)]
    ctx.endpoints=extract_endpoints(ctx.js_bodies,url)
    def get_text(path):
        try: return fetch(urllib.parse.urljoin(base,path),timeout,cookie,auth=auth,gate=gate,max_bytes=max_bytes)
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
            s,h,b=fetch(url,timeout,None,{"Origin":origin},gate=gate,max_bytes=max_bytes)  # no auth: probe must stay unauthenticated
            hl={k.lower():v for k,v in h.items()}
            ctx.cors_probes.append({"origin":origin,
                "acao":hl.get("access-control-allow-origin",""),
                "credentials":hl.get("access-control-allow-credentials","").lower()=="true"})
        except Exception: pass
    parsed=urllib.parse.urlparse(url)
    if parsed.scheme=="https": ctx.tls=tls_info(parsed.hostname,parsed.port or 443,timeout=timeout)
    return ctx
def subdomains(domain,timeout=15,gate=None,max_bytes=DEFAULT_MAX_RESPONSE_BYTES):
    found=set()
    for url in (f"https://crt.sh/?q=%25.{domain}&output=json",f"https://api.hackertarget.com/hostsearch/?q={domain}"):
        try:
            if gate is not None: gate.wait()
            req=urllib.request.Request(url,headers=UA)
            with urllib.request.urlopen(req,timeout=timeout) as r: text=r.read(max_bytes).decode("utf-8","ignore")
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
def probe_host(host,timeout=6,gate=None,max_bytes=DEFAULT_MAX_RESPONSE_BYTES):
    ip=resolve(host)
    if not ip: return {"host":host,"ip":None,"live":False}
    for scheme in ("https","http"):
        try:
            s,h,b=fetch(f"{scheme}://{host}",timeout,gate=gate,max_bytes=max_bytes)
            return {"host":host,"ip":ip,"live":True,"url":f"{scheme}://{host}","status":s,"tech":fingerprint(h,b),"title":(re.search(r"<title>(.*?)</title>",b,re.I|re.S).group(1).strip()[:80] if re.search(r"<title>(.*?)</title>",b,re.I|re.S) else "")}
        except Exception: continue
    return {"host":host,"ip":ip,"live":False}
def recon(domain,threads=20,timeout=8,delay=0,max_bytes=DEFAULT_MAX_RESPONSE_BYTES):
    gate=DelayGate(delay)
    subs=subdomains(domain,gate=gate,max_bytes=max_bytes)
    if domain not in subs: subs=[domain]+subs
    with ThreadPoolExecutor(max_workers=max(1,threads)) as ex:
        hosts=list(ex.map(lambda h:probe_host(h,timeout,gate,max_bytes=max_bytes),subs[:200]))
    return {"schema_version":SCHEMA_VERSION,"domain":domain,"subdomains":subs,"hosts":hosts,"live":[h for h in hosts if h.get("live")]}
