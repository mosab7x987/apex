import re
from ..models import Finding
def F(id,title,sev,mod,ctx,ev="",rec=""): return Finding(id,title,sev,mod,ctx.url,ev,rec)
def check_headers(ctx):
    out=[];h={k.lower():v for k,v in ctx.headers.items()}
    req=[("strict-transport-security","HSTS missing","high"),("content-security-policy","Content-Security-Policy missing","high"),
    ("x-content-type-options","X-Content-Type-Options missing","medium"),("referrer-policy","Referrer-Policy missing","low"),
    ("permissions-policy","Permissions-Policy missing","low")]
    for name,title,sev in req:
        if name not in h: out.append(F("hdr-"+name,title,sev,"headers",ctx,f"{name} header absent",f"Add a strict {name} header."))
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy",""):
        out.append(F("clickjacking","Clickjacking protection missing","medium","headers",ctx,"No X-Frame-Options / frame-ancestors","Add X-Frame-Options: DENY or CSP frame-ancestors."))
    for b in ("server","x-powered-by"):
        if b in h: out.append(F("banner-"+b,f"{b} banner disclosed","low","headers",ctx,h[b],"Remove version banners."))
    if ctx.url.startswith("http://"): out.append(F("plain-http","Plain HTTP (no TLS)","critical","headers",ctx,ctx.url,"Redirect all traffic to HTTPS."))
    return out
def check_cookies(ctx):
    out=[]
    for c in ctx.cookies:
        low=c.lower(); name=c.split("=")[0]
        if "samesite" not in low: out.append(F("cookie-samesite","Cookie without SameSite","medium","cookies",ctx,name,"Set SameSite=Lax or Strict."))
        if "httponly" not in low: out.append(F("cookie-httponly","Cookie without HttpOnly","medium","cookies",ctx,name,"Set HttpOnly on session cookies."))
        if ctx.url.startswith("https") and "secure" not in low: out.append(F("cookie-secure","Cookie without Secure","medium","cookies",ctx,name,"Set Secure on all cookies."))
        if "samesite=none" in low.replace(" ","") and "secure" not in low: out.append(F("cookie-none","SameSite=None without Secure","high","cookies",ctx,name,"SameSite=None requires Secure."))
    return out
def check_cors(ctx):
    h={k.lower():v for k,v in ctx.headers.items()}; out=[]
    acao=h.get("access-control-allow-origin",""); cred=h.get("access-control-allow-credentials","").lower()=="true"
    if acao=="*" and cred: out.append(F("cors-wildcard-cred","CORS wildcard with credentials","critical","cors",ctx,"ACAO:* + credentials:true","Reflect only trusted origins when credentials are allowed."))
    elif acao=="*": out.append(F("cors-wildcard","CORS wildcard origin","medium","cors",ctx,"Access-Control-Allow-Origin: *","Restrict CORS to trusted origins."))
    elif acao and cred: out.append(F("cors-cred","CORS credentialed origin","info","cors",ctx,acao,"Verify origin allowlist cannot be bypassed."))
    return out
def check_exposed(ctx):
    out=[]
    sev={".env":"critical",".git":"critical","backup":"high","phpinfo":"high","server-status":"medium",".sql":"critical"}
    for path,status in ctx.exposed.items():
        if status==200:
            s=next((v for k,v in sev.items() if k in path),"high")
            out.append(F("exposed"+path,f"Exposed sensitive file {path}",s,"exposed-files",ctx,f"GET {path} -> 200","Remove/block access to sensitive files."))
    return out
TOKEN_RE=re.compile(r"(csrf|xsrf|authenticity_token|_token|nonce)",re.I)
SENSITIVE=re.compile(r"(email|password|transfer|delete|payment|settings|account)",re.I)
def check_csrf(ctx):
    out=[]
    for form in ctx.forms:
        action=form.get("action",""); method=form.get("method","get").lower(); fields=form.get("fields",[])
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
    sources=dict(ctx.js_bodies); 
    if ctx.body: sources[ctx.url]=ctx.body
    for src,body in sources.items():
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
    for link in ctx.links:
        if re.search(r"[?&](next|redirect|url|return|continue|dest)=",link,re.I):
            out.append(F("open-redirect","Possible open-redirect parameter","medium","open-redirect",ctx,link,"Allowlist redirect destinations."))
    return out
def check_dir_listing(ctx):
    if re.search(r"Index of /|Directory listing for",ctx.body or ""):
        return [F("dir-listing","Directory listing enabled","high","directory-listing",ctx,"Index page detected","Disable directory listing.")]
    return []
def check_tls(ctx):
    out=[];t=ctx.tls or {}
    if t.get("error"): out.append(F("tls-error","TLS handshake problem","medium","tls",ctx,str(t["error"]),"Fix TLS configuration."))
    if t.get("version") in ("TLSv1","TLSv1.1","SSLv3"): out.append(F("tls-old","Outdated TLS version","high","tls",ctx,t["version"],"Disable TLS < 1.2."))
    if isinstance(t.get("days_left"),int) and t["days_left"]<30: out.append(F("tls-expiry","TLS certificate expiring soon","medium","tls",ctx,f"{t['days_left']} days left","Renew certificate."))
    return out
def check_mixed(ctx):
    if ctx.url.startswith("https") and re.search(r'(?:src|href)="http://',ctx.body or ""):
        return [F("mixed-content","Mixed content on HTTPS page","medium","mixed-content",ctx,"http:// resource on https page","Serve all resources over HTTPS.")]
    return []
