import re
from datetime import datetime,timezone
from urllib.parse import urlparse
from ..models import Finding
def F(id,title,sev,mod,ctx,ev="",rec=""): return Finding(id,title,sev,mod,ctx.url,ev,rec)
def check_headers(ctx):
    out=[];h={str(k).lower():str(v or "") for k,v in (ctx.headers or {}).items()}
    req=[("strict-transport-security","HSTS missing","high"),("content-security-policy","Content-Security-Policy missing","high"),
    ("x-content-type-options","X-Content-Type-Options missing","medium"),("referrer-policy","Referrer-Policy missing","low"),
    ("permissions-policy","Permissions-Policy missing","low")]
    for name,title,sev in req:
        if name not in h: out.append(F("hdr-"+name,title,sev,"headers",ctx,f"{name} header absent",f"Add a strict {name} header."))
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy",""):
        out.append(F("clickjacking","Clickjacking protection missing","medium","headers",ctx,"No X-Frame-Options / frame-ancestors","Add X-Frame-Options: DENY or CSP frame-ancestors."))
    for b in ("server","x-powered-by","x-aspnet-version","x-aspnetmvc-version",
              "x-generator","x-drupal-version","x-wordpress-version","via"):
        if b in h and h[b].strip():
            kind="version" if re.search(r"\d+\.\d+",h[b]) else "banner"
            out.append(F("banner-"+b,f"{b} {kind} disclosed","low","headers",ctx,h[b][:120],
                         "Remove or genericize version-disclosing headers."))
    if ctx.url.startswith("http://"): out.append(F("plain-http","Plain HTTP (no TLS)","critical","headers",ctx,ctx.url,"Redirect all traffic to HTTPS."))
    return out
def check_cookies(ctx):
    out=[]
    for c in ctx.cookies or []:
        c=str(c or "")
        if not c.strip(): continue
        low=c.lower(); name=c.split("=")[0]
        if "samesite" not in low: out.append(F("cookie-samesite","Cookie without SameSite","medium","cookies",ctx,name,"Set SameSite=Lax or Strict."))
        if "httponly" not in low: out.append(F("cookie-httponly","Cookie without HttpOnly","medium","cookies",ctx,name,"Set HttpOnly on session cookies."))
        if ctx.url.startswith("https") and "secure" not in low: out.append(F("cookie-secure","Cookie without Secure","medium","cookies",ctx,name,"Set Secure on all cookies."))
        if "samesite=none" in low.replace(" ","") and "secure" not in low: out.append(F("cookie-none","SameSite=None without Secure","high","cookies",ctx,name,"SameSite=None requires Secure."))
    return out
def check_cors(ctx):
    h={str(k).lower():str(v or "") for k,v in (ctx.headers or {}).items()}; out=[]
    # Active probe results (see recon.build_context): a foreign Origin was
    # sent and the response checked for reflection. Heuristic: one probe
    # origin + "null", no preflight, root URL only.
    for probe in getattr(ctx,"cors_probes",[]) or []:
        if not isinstance(probe,dict): continue
        origin=str(probe.get("origin","") or ""); acao_p=str(probe.get("acao") or "").strip()
        cred_p=bool(probe.get("credentials"))
        if origin and acao_p==origin:
            if origin=="null":
                title,sev="CORS reflects null origin","high" if cred_p else "medium"
            else:
                title,sev="CORS reflects arbitrary Origin","critical" if cred_p else "high"
            ev=f"Origin: {origin} -> Access-Control-Allow-Origin: {acao_p}"+(" + credentials:true" if cred_p else "")
            out.append(F("cors-origin-reflection",title,sev,"cors",ctx,ev,
                         "Allowlist trusted origins exactly; never reflect arbitrary Origin, especially with credentials."))
    acao=h.get("access-control-allow-origin",""); cred=h.get("access-control-allow-credentials","").lower()=="true"
    if acao=="*" and cred: out.append(F("cors-wildcard-cred","CORS wildcard with credentials","critical","cors",ctx,"ACAO:* + credentials:true","Reflect only trusted origins when credentials are allowed."))
    elif acao=="*": out.append(F("cors-wildcard","CORS wildcard origin","medium","cors",ctx,"Access-Control-Allow-Origin: *","Restrict CORS to trusted origins."))
    elif acao and cred: out.append(F("cors-cred","CORS credentialed origin","info","cors",ctx,acao,"Verify origin allowlist cannot be bypassed."))
    return out
def check_exposed(ctx):
    out=[]
    sev={".env":"critical",".git":"critical","backup":"high","phpinfo":"high","server-status":"medium",".sql":"critical"}
    for path,status in (ctx.exposed or {}).items():
        if status==200:
            s=next((v for k,v in sev.items() if k in path),"high")
            out.append(F("exposed"+path,f"Exposed sensitive file {path}",s,"exposed-files",ctx,f"GET {path} -> 200","Remove/block access to sensitive files."))
    return out
TOKEN_RE=re.compile(r"(csrf|xsrf|authenticity_token|_token|nonce)",re.I)
SENSITIVE=re.compile(r"(email|password|transfer|delete|payment|settings|account)",re.I)
def check_csrf(ctx):
    out=[]
    for form in ctx.forms or []:
        if not isinstance(form,dict): continue
        action=str(form.get("action","") or ""); method=str(form.get("method","get") or "get").lower(); fields=[str(f) for f in (form.get("fields") or [])]
        has_token=any(TOKEN_RE.search(f) for f in fields)
        sensitive=bool(SENSITIVE.search(action+" "+" ".join(fields)))
        if method=="post" and not has_token:
            out.append(F("csrf-missing","State-changing form without anti-CSRF token","critical" if sensitive else "high","csrf",ctx,f"POST {action} fields={fields}","Add per-session anti-CSRF token and verify server-side."))
        if method=="get" and sensitive:
            out.append(F("csrf-get","Sensitive action via GET","high","csrf",ctx,f"GET {action}","Use POST + anti-CSRF token for state changes."))
    return out
SECRET_PATTERNS=[
 ("AWS access key",r"AKIA[0-9A-Z]{16}","critical"),("Google API key",r"AIza[0-9A-Za-z\-_]{35}","high"),
 ("Stripe live key",r"sk_live_[0-9a-zA-Z]{16,}","critical"),("GitHub token",r"gh[pousr]_[0-9A-Za-z]{36,}","critical"),
 ("JWT",r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}","high"),
 ("Private key",r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----","critical"),
 ("Slack webhook",r"https://hooks\.slack\.com/services/T[A-Z0-9/]+","high"),
 ("Discord webhook",r"https://discord(?:app)?\.com/api/webhooks/\d+/[\w-]+","high"),
 ("SendGrid key",r"SG\.[\w-]{22}\.[\w-]{43}","critical"),("Twilio key",r"SK[0-9a-f]{32}","high"),
 ("Mailgun key",r"key-[0-9a-z]{32}","high"),("npm token",r"npm_[0-9A-Za-z]{36}","critical"),
 ("OpenAI key",r"sk-[A-Za-z0-9]{32,}","critical"),("Telegram bot token",r"\d{8,10}:AA[\w-]{30,}","high"),
 ("MongoDB URI",r"mongodb(?:\+srv)?://[^\s\"']+","critical"),("SQL URI",r"(?:mysql|postgres(?:ql)?)://[^\s\"']+","critical"),
 ("Firebase URL",r"https://[\w-]+\.firebaseio\.com","medium"),("S3 bucket",r"https://[\w.-]+\.s3[.-][\w-]*\.amazonaws\.com","medium"),
 ("Generic api_key",r"(?i)api[_-]?key\s*[:=]\s*[\"'][A-Za-z0-9_\-]{16,}[\"']","high"),
 ("Generic secret",r"(?i)(?:secret|password)\s*[:=]\s*[\"'][^\"']{8,}[\"']","high"),
 ("Bearer token",r"(?i)bearer\s+[A-Za-z0-9_\-.]{20,}","high"),
 ("Internal endpoint",r"/(?:api|internal|admin|private)/[\w/.-]+","info"),
]
def redact(s): return s[:6]+"****(len=%d)"%len(s) if len(s)>6 else "****"
def check_js_secrets(ctx):
    out=[]; seen=set()
    sources=dict(ctx.js_bodies or {}); 
    if ctx.body: sources[ctx.url]=ctx.body
    for src,body in sources.items():
        if not isinstance(body,str) or not body: continue
        for name,pat,sev in SECRET_PATTERNS:
            for m in re.finditer(pat,body):
                val=m.group(0)
                if name.startswith("Generic") and any(x in val.lower() for x in ("example","placeholder","your_","xxxx")): continue
                key=(name,redact(val))
                if key in seen: continue
                seen.add(key)
                out.append(F("secret-"+name.lower().replace(" ","-"),f"Exposed {name} in JavaScript",sev,"js-secrets",ctx,f"{src}: {redact(val)}","Remove secrets from client code; rotate exposed credentials."))
    return out
def check_open_redirect(ctx):
    out=[]
    for link in ctx.links or []:
        if not isinstance(link,str): continue
        if re.search(r"[?&](next|redirect|url|return|continue|dest)=",link,re.I):
            out.append(F("open-redirect","Possible open-redirect parameter","medium","open-redirect",ctx,link,"Allowlist redirect destinations."))
    return out
LISTING_PATTERNS=[r"<title>\s*Index of /",r"<h1>\s*Index of /",
    r"<title>\s*Directory listing for /",r"<title>\s*Directory Listing For /",
    r"\[To Parent Directory\]",r">\s*Parent Directory\s*</a>[^<]*(?:<[^>]+>\s*)*(?:Last modified|Size)"]
def check_dir_listing(ctx):
    # Heuristic on the fetched page body only (no directory brute-forcing):
    # Apache/nginx/python/Tomcat/IIS autoindex signatures.
    body=ctx.body or ""
    if "directory listing denied" in body.lower(): return []
    for pat in LISTING_PATTERNS:
        m=re.search(pat,body,re.I|re.S)
        if m:
            return [F("dir-listing","Directory listing enabled","high","directory-listing",ctx,
                      "Autoindex signature: "+re.sub(r"\s+"," ",m.group(0))[:80],
                      "Disable directory listing/autoindex and serve an index page or 403.")]
    return []
def check_tls(ctx):
    out=[];t=ctx.tls or {}
    if t.get("error"): out.append(F("tls-error","TLS handshake problem","medium","tls",ctx,str(t["error"]),"Fix TLS configuration."))
    if t.get("version") in ("TLSv1","TLSv1.1","SSLv3"): out.append(F("tls-old","Outdated TLS version","high","tls",ctx,t["version"],"Disable TLS < 1.2."))
    if isinstance(t.get("days_left"),int) and t["days_left"]<30: out.append(F("tls-expiry","TLS certificate expiring soon","medium","tls",ctx,f"{t['days_left']} days left","Renew certificate."))
    return out
RESOURCE_RE=re.compile(r"<(script|link|img|iframe|source|video|audio|embed|object|form)\b([^>]*)>",re.I)
ATTR_RE=re.compile(r"""(\w[\w-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
def _resources(ctx):
    """Subresources from recon's parser, or a regex fallback on the body."""
    if getattr(ctx,"resources",None): return [r for r in ctx.resources if isinstance(r,dict)]
    out=[]
    for tag,attrs in RESOURCE_RE.findall(ctx.body or ""):
        a={k.lower():(v1 or v2 or v3) for k,v1,v2,v3 in ATTR_RE.findall(attrs)}
        url=a.get("src") or a.get("href") or a.get("data") or a.get("action") or ""
        if url: out.append({"tag":tag.lower(),"url":url,"integrity":a.get("integrity",""),"rel":a.get("rel","")})
    return out
ACTIVE_TAGS={"script","iframe","link","form","object","embed"}
def check_mixed(ctx):
    if not ctx.url.startswith("https"): return []
    out=[]; seen=set()
    for r in _resources(ctx):
        url=r.get("url","")
        if url.lower().startswith("http://") and url not in seen:
            seen.add(url); active=r.get("tag") in ACTIVE_TAGS
            out.append(F("mixed-content",
                         f"Mixed content ({'active' if active else 'passive'}) on HTTPS page",
                         "high" if active else "medium","mixed-content",ctx,
                         f"{r.get('tag')}: {url[:160]}","Serve all resources over HTTPS (or remove them)."))
            if len(out)>=10: break
    return out
def check_sri(ctx):
    page=urlparse(ctx.url); out=[]; seen=set()
    for r in _resources(ctx):
        tag=r.get("tag"); url=r.get("url","")
        if tag=="link" and "stylesheet" not in (r.get("rel") or "").lower(): continue
        if tag not in ("script","link"): continue
        u=urlparse(page.scheme+":"+url if url.startswith("//") else url)
        if not u.netloc or u.netloc.lower()==page.netloc.lower() or url in seen: continue
        seen.add(url); integ=(r.get("integrity") or "").strip()
        if not integ:
            out.append(F("sri-missing","Cross-origin resource without SRI","low","sri",ctx,
                         f"{tag}: {url[:160]}",
                         'Add integrity="sha384-..." and crossorigin to cross-origin scripts/styles, or self-host them.'))
        elif not re.match(r"sha(256|384|512)-[A-Za-z0-9+/=]+",integ):
            out.append(F("sri-malformed","Malformed SRI integrity attribute","low","sri",ctx,
                         f"{tag}: {url[:160]} integrity={integ[:60]}",
                         "Use a valid sha256/sha384/sha512 integrity hash matching the resource."))
        if len(out)>=10: break
    return out
def parse_security_txt(text):
    fields={}
    for line in (text or "").splitlines():
        line=line.strip()
        if not line or line.startswith("#") or ":" not in line: continue
        k,v=line.split(":",1); k=k.strip().lower()
        if k: fields.setdefault(k,[]).append(v.strip())
    return fields
def check_security_txt(ctx):
    info=getattr(ctx,"security_txt",None)
    if info is None: return []  # not fetched (offline/unit contexts)
    if not info.get("found"):
        return [F("security-txt-missing","security.txt missing","info","security-txt",ctx,
                  "/.well-known/security.txt not found",
                  "Publish /.well-known/security.txt (RFC 9116) with Contact and Expires fields.")]
    fields=parse_security_txt(info.get("body","")); out=[]
    if not fields.get("contact"):
        out.append(F("security-txt-no-contact","security.txt without Contact","low","security-txt",ctx,
                     "No Contact field","Add a Contact field (mailto: or https:) to security.txt."))
    exp=(fields.get("expires") or [""])[0]
    if not exp:
        out.append(F("security-txt-no-expires","security.txt without Expires","info","security-txt",ctx,
                     "No Expires field","Add an Expires field (RFC 9116) and renew before it lapses."))
    else:
        try:
            when=datetime.fromisoformat(exp.replace("Z","+00:00"))
            if when.tzinfo is None: when=when.replace(tzinfo=timezone.utc)
        except ValueError:
            out.append(F("security-txt-bad-expires","security.txt Expires unparseable","info","security-txt",ctx,
                         exp[:80],"Use an ISO 8601 Expires timestamp, e.g. 2027-01-01T00:00:00.000Z."))
        else:
            if when<datetime.now(timezone.utc):
                out.append(F("security-txt-expired","security.txt expired","low","security-txt",ctx,
                             f"Expires: {exp[:80]}","Renew security.txt and set a future Expires date."))
    return out
SENSITIVE_PATH=re.compile(r"(admin|backup|config|\.env|\.git|private|internal|staging|phpinfo|\.sql|database|db[-_/]|wp-admin|server-status|debug|secret|credential)",re.I)
def parse_robots(text):
    paths=[]
    for line in (text or "").splitlines():
        line=line.split("#",1)[0].strip()
        m=re.match(r"(?i)disallow\s*:\s*(\S+)",line)
        if m and m.group(1) not in ("/",""): paths.append(m.group(1))
    return paths
def check_robots(ctx):
    info=getattr(ctx,"robots",None)
    if not info or not info.get("found"): return []
    sensitive=sorted({p for p in parse_robots(info.get("body","")) if SENSITIVE_PATH.search(p)})
    if not sensitive: return []
    shown=", ".join(sensitive[:10])+(f" (+{len(sensitive)-10} more)" if len(sensitive)>10 else "")
    return [F("robots-sensitive-paths","Sensitive paths disclosed in robots.txt","low","robots",ctx,shown,
              "robots.txt is public, not access control: ensure these paths require authentication/authorization, and avoid listing truly sensitive paths.")]
def check_endpoints(ctx):
    """JS-referenced endpoints, grouped by kind. Informational only:
    APEX does not send requests to discovered endpoints."""
    eps=getattr(ctx,"endpoints",None) or []
    if not eps:
        # Offline/demo contexts may carry JS bodies without extraction.
        from ..recon import extract_endpoints
        eps=extract_endpoints(getattr(ctx,"js_bodies",{}) or {},ctx.url)
    out=[]; by_kind={}
    for e in eps:
        if isinstance(e,dict): by_kind.setdefault(e.get("kind","other"),[]).append(e.get("path",""))
    for kind in sorted(by_kind):
        paths=sorted(set(by_kind[kind]))
        shown=", ".join(paths[:5])+(f" (+{len(paths)-5} more)" if len(paths)>5 else "")
        out.append(F("endpoints-"+kind.replace("/","-"),f"JS endpoints discovered ({kind})","info",
                     "endpoints",ctx,shown,
                     "Review each endpoint for authentication, authorization and input handling; discovery alone is not a vulnerability."))
    return out
def check_tech(ctx):
    details=getattr(ctx,"tech_details",None) or []
    if not details and getattr(ctx,"tech",None):
        details=[{"name":t,"confidence":"medium","evidence":"fingerprint"} for t in ctx.tech]
    if not details: return []
    details=[d for d in details if isinstance(d,dict) and d.get("name")]
    if not details: return []
    shown=", ".join(f"{d['name']} ({d.get('confidence','?')})" for d in details[:12])
    return [F("tech-fingerprint","Technology fingerprint (heuristic)","info","tech",ctx,shown,
              "Confirm versions manually and keep the stack patched; fingerprints can be spoofed or stale.")]
