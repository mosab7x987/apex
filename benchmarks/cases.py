"""Synthetic benchmark cases with known ground truth (v1.6.0).

Each case is a fabricated page/response (a TargetContext built in memory,
or a throwaway HTTP server on 127.0.0.1 for the recon-level cases) plus
labeled assertions: finding ids that MUST be reported (`present`) and ids
that must NOT (`absent`). The runner scores assertions, not whole scans:
findings nobody labeled are ignored (and counted separately), so read
BENCHMARKS.md for what the numbers do and do not mean.

The set deliberately includes cases APEX is known to get wrong today --
false positives (public-API CORS wildcard, an AWS documentation example
key, a CSRF form protected by a JS-set header, an internal-only redirect
parameter...) and false negatives (weak-but-present CSP, a secret split
across string concatenation, CORS reflection only on an API route, a
CSRF token the server never validates). A benchmark that only contains
cases the tool already passes would measure nothing.

All secret-shaped values are fabricated. Nothing here contacts a real
target; server cases bind to 127.0.0.1 on an ephemeral port.
"""

from apex.models import TargetContext

CLEAN_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=()",
    "X-Frame-Options": "DENY",
}
VALID_SECURITY_TXT = ("Contact: mailto:security@example.com\n"
                      "Expires: 2099-01-01T00:00:00.000Z\n")
BENIGN_ROBOTS = "User-agent: *\nDisallow: /tmp/\n"


def clean_ctx(**overrides):
    """A context with nothing to find; cases mutate one aspect of it."""
    ctx = TargetContext(
        url="https://bench.example/",
        status=200,
        headers=dict(CLEAN_HEADERS),
        body="<html><head><title>Bench</title></head><body>hello</body></html>",
        tls={"version": "TLSv1.3", "days_left": 90},
        security_txt={"found": True, "status": 200, "body": VALID_SECURITY_TXT},
        robots={"found": True, "status": 200, "body": BENIGN_ROBOTS},
    )
    for key, value in overrides.items():
        setattr(ctx, key, value)
    return ctx


def _headers_without(*names):
    return {k: v for k, v in CLEAN_HEADERS.items() if k not in names}


# Fabricated secret-shaped values, assembled from fragments.
FAKE_AWS = "AKIA" + "7F3K9Q2W8E5R1T6Y"
AWS_DOCS_EXAMPLE = "AKIA" + "IOSFODNN7EXAMPLE"  # AWS's own docs example key
FAKE_STRIPE_LIVE = "sk_" + "live_" + "51H7examplevalue123456"
FAKE_STRIPE_TEST = "sk_" + "test_" + "51H7examplevalue123456"
FAKE_JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFub24ifQ."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
FAKE_PRIVATE_KEY = "-----BEGIN " + "PRIVATE KEY-----"

HDR_IDS = ["hdr-strict-transport-security", "hdr-content-security-policy",
           "hdr-x-content-type-options", "hdr-referrer-policy",
           "hdr-permissions-policy", "clickjacking"]

# Each case: name, ground-truth note, make() -> TargetContext OR
# ("server", routes, options) for a local HTTP server, present, absent.
CASES = []


def case(name, note, make, present=(), absent=()):
    CASES.append({"name": name, "note": note, "make": make,
                  "present": list(present), "absent": list(absent)})


# --- headers -------------------------------------------------------------
case("clean-page", "Fully hardened page: nothing to report.",
     lambda: clean_ctx(), absent=HDR_IDS + ["plain-http", "banner-server"])
case("no-security-headers", "Bare response with a version banner.",
     lambda: clean_ctx(headers={"Server": "nginx/1.18.0"}),
     present=HDR_IDS + ["banner-server"], absent=["plain-http"])
case("weak-csp-present", "CSP exists but allows unsafe-inline/eval and *; "
     "APEX checks presence only, so this is an expected false negative.",
     lambda: clean_ctx(headers={**CLEAN_HEADERS,
                                "Content-Security-Policy":
                                "default-src * 'unsafe-inline' 'unsafe-eval'"}),
     present=["hdr-content-security-policy"], absent=["hdr-strict-transport-security"])
case("frame-ancestors-only", "Clickjacking covered by CSP, no X-Frame-Options.",
     lambda: clean_ctx(headers=_headers_without("X-Frame-Options")),
     absent=["clickjacking", "hdr-content-security-policy"])
case("generic-banner", "Server banner without a version number.",
     lambda: clean_ctx(headers={**CLEAN_HEADERS, "Server": "nginx"}),
     present=["banner-server"], absent=HDR_IDS)
case("plain-http", "Cleartext HTTP target.",
     lambda: clean_ctx(url="http://bench.example/"),
     present=["plain-http"], absent=HDR_IDS)

# --- cookies -------------------------------------------------------------
case("weak-session-cookie", "Session cookie with no flags at all.",
     lambda: clean_ctx(cookies=["session=abc123; Path=/"]),
     present=["cookie-samesite", "cookie-httponly", "cookie-secure"],
     absent=["cookie-none"])
case("strong-session-cookie", "All flags set.",
     lambda: clean_ctx(cookies=["session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict"]),
     absent=["cookie-samesite", "cookie-httponly", "cookie-secure", "cookie-none"])
case("samesite-none-with-secure", "Cross-site cookie done correctly.",
     lambda: clean_ctx(cookies=["embed=1; Secure; HttpOnly; SameSite=None"]),
     absent=["cookie-none", "cookie-samesite", "cookie-secure"])
case("samesite-none-without-secure", "SameSite=None without Secure is rejected by browsers.",
     lambda: clean_ctx(cookies=["embed=1; HttpOnly; SameSite=None"]),
     present=["cookie-none", "cookie-secure"], absent=["cookie-samesite"])
case("analytics-cookie-no-httponly", "Non-sensitive analytics cookie that JS "
     "must read; flagging HttpOnly here is an expected false positive.",
     lambda: clean_ctx(cookies=["_ga=GA1.2.123; Secure; SameSite=Lax"]),
     absent=["cookie-httponly", "cookie-samesite", "cookie-secure"])

# --- CORS ----------------------------------------------------------------
case("cors-wildcard-credentials", "Wildcard origin with credentials.",
     lambda: clean_ctx(headers={**CLEAN_HEADERS,
                                "Access-Control-Allow-Origin": "*",
                                "Access-Control-Allow-Credentials": "true"}),
     present=["cors-wildcard-cred"], absent=["cors-wildcard"])
case("cors-public-api-wildcard", "Public read-only API intentionally serves "
     "ACAO:* without credentials; expected false positive.",
     lambda: clean_ctx(headers={**CLEAN_HEADERS,
                                "Access-Control-Allow-Origin": "*"}),
     absent=["cors-wildcard", "cors-wildcard-cred"])
case("cors-allowlisted-origin", "Single trusted origin with credentials: "
     "the info-level cors-cred lead fires; counted as a false positive "
     "because the condition is not a vulnerability.",
     lambda: clean_ctx(headers={**CLEAN_HEADERS,
                                "Access-Control-Allow-Origin": "https://app.example.com",
                                "Access-Control-Allow-Credentials": "true"}),
     absent=["cors-cred", "cors-wildcard", "cors-wildcard-cred"])
case("cors-reflection-probe", "Probe origin reflected with credentials.",
     lambda: clean_ctx(cors_probes=[{"origin": "https://apex-cors-probe.invalid",
                                     "acao": "https://apex-cors-probe.invalid",
                                     "credentials": True}]),
     present=["cors-origin-reflection"], absent=["cors-wildcard"])
case("cors-null-reflection", "null origin reflected.",
     lambda: clean_ctx(cors_probes=[{"origin": "null", "acao": "null",
                                     "credentials": False}]),
     present=["cors-origin-reflection"])
case("cors-probe-not-reflected", "Probe origins not reflected.",
     lambda: clean_ctx(cors_probes=[
         {"origin": "https://apex-cors-probe.invalid",
          "acao": "https://app.example.com", "credentials": True},
         {"origin": "null", "acao": "", "credentials": False}]),
     absent=["cors-origin-reflection"])

# --- exposed files / directory listing ------------------------------------
case("exposed-env", ".env answered 200 with env-file content (recon-verified).",
     lambda: clean_ctx(exposed={"/.env": 200, "/.git/config": 404}),
     present=["exposed/.env"], absent=["exposed/.git/config"])
case("exposed-not-found", "Sensitive paths all 404.",
     lambda: clean_ctx(exposed={"/.env": 404, "/backup.zip": 404, "/dump.sql": 403}),
     absent=["exposed/.env", "exposed/backup.zip", "exposed/dump.sql"])
case("dir-listing-apache", "Apache autoindex page.",
     lambda: clean_ctx(body="<html><head><title>Index of /files</title></head>"
                            "<body><h1>Index of /files</h1></body></html>"),
     present=["dir-listing"])
case("dir-listing-denied", "Explicit denial page mentioning listing.",
     lambda: clean_ctx(body="<html><body>Directory listing denied.</body></html>"),
     absent=["dir-listing"])
case("blog-index-title", "Blog post whose title starts 'Index of /'; "
     "expected false positive for the signature heuristic.",
     lambda: clean_ctx(body="<html><head><title>Index of / - my travel blog</title>"
                            "</head><body>posts</body></html>"),
     absent=["dir-listing"])

# --- CSRF ------------------------------------------------------------------
case("csrf-tokenless-sensitive", "POST /transfer with no token.",
     lambda: clean_ctx(forms=[{"action": "/transfer", "method": "post",
                               "fields": ["amount", "to"]}]),
     present=["csrf-missing"], absent=["csrf-get"])
case("csrf-token-present", "POST form with a token field.",
     lambda: clean_ctx(forms=[{"action": "/transfer", "method": "post",
                               "fields": ["amount", "csrf_token"]}]),
     absent=["csrf-missing"])
case("csrf-token-not-validated", "Token field exists but the server never "
     "checks it; statically invisible, expected false negative.",
     lambda: clean_ctx(forms=[{"action": "/account/email", "method": "post",
                               "fields": ["email", "csrf_token"]}]),
     present=["csrf-missing"])
case("csrf-header-token", "SPA form protected by a JS-set X-CSRF header, "
     "no token field; expected false positive.",
     lambda: clean_ctx(forms=[{"action": "/api/settings", "method": "post",
                               "fields": ["display_name"]}]),
     absent=["csrf-missing"])
case("csrf-get-delete", "Sensitive action via GET.",
     lambda: clean_ctx(forms=[{"action": "/account/delete", "method": "get",
                               "fields": []}]),
     present=["csrf-get"], absent=["csrf-missing"])
case("get-search-form", "Harmless GET search.",
     lambda: clean_ctx(forms=[{"action": "/search", "method": "get",
                               "fields": ["q"]}]),
     absent=["csrf-get", "csrf-missing"])

# --- JS secrets --------------------------------------------------------------
case("secret-aws-key", "AWS-shaped key in JS.",
     lambda: clean_ctx(js_bodies={"https://bench.example/app.js":
                                  f'const k="{FAKE_AWS}";'}),
     present=["secret-aws-access-key"])
case("secret-aws-docs-example", "AWS documentation example key pasted into a "
     "tutorial page; expected false positive.",
     lambda: clean_ctx(body=f"<html><body>Example: {AWS_DOCS_EXAMPLE}</body></html>"),
     absent=["secret-aws-access-key"])
case("secret-stripe-live", "Stripe live key in JS.",
     lambda: clean_ctx(js_bodies={"https://bench.example/app.js":
                                  f'const s="{FAKE_STRIPE_LIVE}";'}),
     present=["secret-stripe-live-key"])
case("secret-stripe-test", "Stripe test key: not a live credential.",
     lambda: clean_ctx(js_bodies={"https://bench.example/app.js":
                                  f'const s="{FAKE_STRIPE_TEST}";'}),
     absent=["secret-stripe-live-key"])
case("secret-generic-placeholder", "Placeholder api_key value.",
     lambda: clean_ctx(js_bodies={"https://bench.example/app.js":
                                  'const api_key = "your_api_key_here_1234";'}),
     absent=["secret-generic-api_key"])
case("secret-generic-real", "Real-looking generic api_key assignment.",
     lambda: clean_ctx(js_bodies={"https://bench.example/app.js":
                                  'const api_key = "9f27c1ab84de4f0aa31c77d2";'}),
     present=["secret-generic-api_key"])
case("secret-split-concatenation", "Live key split across concatenation; "
     "pattern matching misses it, expected false negative.",
     lambda: clean_ctx(js_bodies={"https://bench.example/app.js":
                                  'const s="sk_"+"live_"+"51H7examplevalue123456";'}),
     present=["secret-stripe-live-key"])
case("secret-public-jwt", "Public anonymous-role JWT (designed to ship in "
     "client code); expected false positive.",
     lambda: clean_ctx(js_bodies={"https://bench.example/app.js":
                                  f'const anon="{FAKE_JWT}";'}),
     absent=["secret-jwt"])
case("secret-private-key", "Private key block in JS.",
     lambda: clean_ctx(js_bodies={"https://bench.example/app.js":
                                  f'const pem="{FAKE_PRIVATE_KEY}";'}),
     present=["secret-private-key"])
case("clean-js", "Ordinary JS with no secrets or endpoints.",
     lambda: clean_ctx(js_bodies={"https://bench.example/app.js":
                                  "function add(a,b){return a+b;}"}),
     absent=["secret-aws-access-key", "secret-generic-api_key", "endpoints-api"])

# --- open redirect -----------------------------------------------------------
case("redirect-external-param", "Login link with external next= target.",
     lambda: clean_ctx(links=["https://bench.example/login?next=https://evil.example/"]),
     present=["open-redirect"])
case("redirect-internal-param", "next= points at an internal path only and "
     "the server allowlists it; expected false positive.",
     lambda: clean_ctx(links=["https://bench.example/login?next=/dashboard"]),
     absent=["open-redirect"])
case("no-redirect-param", "Ordinary links.",
     lambda: clean_ctx(links=["https://bench.example/about", "https://bench.example/search?q=x"]),
     absent=["open-redirect"])

# --- TLS ---------------------------------------------------------------------
case("tls-old-version", "TLS 1.0 negotiated.",
     lambda: clean_ctx(tls={"version": "TLSv1", "days_left": 90}),
     present=["tls-old"], absent=["tls-expiry"])
case("tls-expiring", "Certificate expires in 5 days.",
     lambda: clean_ctx(tls={"version": "TLSv1.3", "days_left": 5}),
     present=["tls-expiry"], absent=["tls-old"])
case("tls-healthy", "Modern TLS, long-lived cert.",
     lambda: clean_ctx(), absent=["tls-old", "tls-expiry", "tls-error"])
case("tls-handshake-error", "Handshake failure.",
     lambda: clean_ctx(tls={"error": "certificate verify failed"}),
     present=["tls-error"])

# --- mixed content / SRI -------------------------------------------------------
case("mixed-active-script", "http:// script on an HTTPS page, cross-origin, no SRI.",
     lambda: clean_ctx(resources=[{"tag": "script", "url": "http://cdn.example/lib.js",
                                   "integrity": "", "rel": ""}]),
     present=["mixed-content", "sri-missing"])
case("sri-valid", "Cross-origin script with a well-formed integrity hash.",
     lambda: clean_ctx(resources=[{"tag": "script", "url": "https://cdn.example/lib.js",
                                   "integrity": "sha384-abcDEF123+/abcDEF123+/abcDEF123+/abcDEF123+/abcDEF123+/ab==",
                                   "rel": ""}]),
     absent=["sri-missing", "sri-malformed", "mixed-content"])
case("sri-malformed", "Integrity attribute that is not a valid hash.",
     lambda: clean_ctx(resources=[{"tag": "script", "url": "https://cdn.example/lib.js",
                                   "integrity": "md5-deadbeef", "rel": ""}]),
     present=["sri-malformed"], absent=["sri-missing"])
case("same-origin-script", "Same-origin script needs no SRI.",
     lambda: clean_ctx(resources=[{"tag": "script", "url": "https://bench.example/app.js",
                                   "integrity": "", "rel": ""}]),
     absent=["sri-missing", "mixed-content"])

# --- security.txt / robots ------------------------------------------------------
case("security-txt-missing", "No security.txt at either path.",
     lambda: clean_ctx(security_txt={"found": False, "status": 404, "body": ""}),
     present=["security-txt-missing"],
     absent=["security-txt-no-contact", "security-txt-expired"])
case("security-txt-valid", "Complete, unexpired security.txt.",
     lambda: clean_ctx(),
     absent=["security-txt-missing", "security-txt-no-contact",
             "security-txt-no-expires", "security-txt-expired"])
case("security-txt-expired", "Expires in the past.",
     lambda: clean_ctx(security_txt={"found": True, "status": 200, "body":
                                     "Contact: mailto:s@example.com\n"
                                     "Expires: 2020-01-01T00:00:00.000Z\n"}),
     present=["security-txt-expired"], absent=["security-txt-missing"])
case("security-txt-no-contact", "No Contact field.",
     lambda: clean_ctx(security_txt={"found": True, "status": 200, "body":
                                     "Expires: 2099-01-01T00:00:00.000Z\n"}),
     present=["security-txt-no-contact"], absent=["security-txt-missing"])
case("security-txt-bad-expires", "Unparseable Expires value.",
     lambda: clean_ctx(security_txt={"found": True, "status": 200, "body":
                                     "Contact: mailto:s@example.com\n"
                                     "Expires: next spring\n"}),
     present=["security-txt-bad-expires"], absent=["security-txt-expired"])
case("robots-sensitive", "robots.txt discloses admin/backup paths.",
     lambda: clean_ctx(robots={"found": True, "status": 200, "body":
                               "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n"}),
     present=["robots-sensitive-paths"])
case("robots-benign", "Only a temp path disallowed.",
     lambda: clean_ctx(), absent=["robots-sensitive-paths"])
case("robots-admin-login", "Public admin login page in robots.txt; the "
     "keyword heuristic flags it, expected false positive.",
     lambda: clean_ctx(robots={"found": True, "status": 200, "body":
                               "User-agent: *\nDisallow: /admin-login\n"}),
     absent=["robots-sensitive-paths"])

# --- endpoints / tech (info leads: condition truly present = correct) ----------
case("endpoints-discovered", "JS references API and GraphQL endpoints.",
     lambda: clean_ctx(js_bodies={"https://bench.example/app.js":
                                  'fetch("/api/v1/users"); const g="/graphql";'}),
     present=["endpoints-api", "endpoints-graphql"])
case("tech-fingerprint", "WordPress markers in body.",
     lambda: clean_ctx(tech_details=[{"name": "WordPress", "confidence": "high",
                                      "evidence": "page content marker"}]),
     present=["tech-fingerprint"])

# --- local-server cases (recon path: build_context over 127.0.0.1) -------------
SPA_SHELL = ("<!doctype html><html><head><title>App</title></head>"
             "<body><div id=root></div></body></html>")

case("server-spa-fallback",
     "SPA fallback: every path answers 200 HTML. Exposed-file, security.txt "
     "and robots checks must not false-positive on the shell.",
     lambda: ("server", {}, {"fallback": (200, dict(CLEAN_HEADERS), SPA_SHELL)}),
     present=["security-txt-missing", "plain-http"],
     absent=["exposed/.env", "exposed/.git/config", "exposed/backup.zip",
             "robots-sensitive-paths", "cors-origin-reflection",
             "cors-wildcard", "dir-listing"] + HDR_IDS)

case("server-healthy",
     "Hardened local site (plain HTTP only because it is localhost).",
     lambda: ("server", {
         "/": (200, {**CLEAN_HEADERS,
                     "Set-Cookie": "session=abc; Secure; HttpOnly; SameSite=Strict",
                     "Access-Control-Allow-Origin": "https://app.example.com",
                     "Access-Control-Allow-Credentials": "true"},
               "<html><body>hello</body></html>"),
         "/.well-known/security.txt": (200, {}, VALID_SECURITY_TXT),
         "/robots.txt": (200, {}, BENIGN_ROBOTS),
     }, {}),
     present=["plain-http"],
     absent=HDR_IDS + ["cookie-samesite", "cookie-httponly", "cookie-secure",
                       "cors-wildcard", "cors-origin-reflection",
                       "exposed/.env", "security-txt-missing",
                       "robots-sensitive-paths", "csrf-missing", "dir-listing"])

case("server-vulnerable",
     "Unprotected local site: real .env and phpinfo, weak cookie, "
     "tokenless form, reflecting CORS, sensitive robots paths.",
     lambda: ("server", {
         "/": (200, {"Set-Cookie": "session=abc; Path=/"},
               '<html><body><form action="/transfer" method="post">'
               '<input name="amount"></form></body></html>'),
         "/.env": (200, {}, "APP_KEY=base64:fakefakefake\nDB_PASSWORD=fake\n"),
         "/phpinfo.php": (200, {}, "<html><body>phpinfo() PHP Version 8.1</body></html>"),
         "/robots.txt": (200, {}, "User-agent: *\nDisallow: /admin/\n"),
     }, {"reflect_cors": True}),
     present=["plain-http", "hdr-strict-transport-security",
              "hdr-content-security-policy", "clickjacking",
              "cookie-samesite", "cookie-httponly", "csrf-missing",
              "exposed/.env", "exposed/phpinfo.php",
              "security-txt-missing", "robots-sensitive-paths",
              "cors-origin-reflection"],
     absent=["dir-listing", "tls-old"])

case("server-cors-api-only",
     "CORS reflection only on /api/data; APEX probes the root URL only, "
     "so this is an expected false negative.",
     lambda: ("server", {
         "/": (200, dict(CLEAN_HEADERS), "<html><body>hello</body></html>"),
         "/.well-known/security.txt": (200, {}, VALID_SECURITY_TXT),
         "/robots.txt": (200, {}, BENIGN_ROBOTS),
     }, {"reflect_cors_paths": {"/api/data"}}),
     present=["cors-origin-reflection"],
     absent=["security-txt-missing", "exposed/.env"])

case("server-security-txt-root-only",
     "security.txt only at /security.txt (fallback path).",
     lambda: ("server", {
         "/": (200, dict(CLEAN_HEADERS), "<html><body>hello</body></html>"),
         "/security.txt": (200, {}, VALID_SECURITY_TXT),
         "/robots.txt": (200, {}, BENIGN_ROBOTS),
     }, {}),
     absent=["security-txt-missing", "security-txt-no-contact",
             "robots-sensitive-paths", "exposed/.env"])

case("server-exposed-forbidden",
     ".env exists but is forbidden (403): not exposed.",
     lambda: ("server", {
         "/": (200, dict(CLEAN_HEADERS), "<html><body>hello</body></html>"),
         "/.env": (403, {}, "Forbidden"),
         "/.well-known/security.txt": (200, {}, VALID_SECURITY_TXT),
         "/robots.txt": (200, {}, BENIGN_ROBOTS),
     }, {}),
     absent=["exposed/.env", "security-txt-missing"])
