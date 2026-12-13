from dataclasses import dataclass, field, asdict
# Version of the JSON report shape (summary()/recon output), independent of
# the tool version: bump only when fields are removed or change meaning.
# v1.6.0 added confidence/confidence_reason/verification to findings:
# purely additive, so the schema version stays "1.0" and older reports
# (without the fields) remain readable everywhere, including --diff.
SCHEMA_VERSION="1.0"
SEV_W={"critical":25,"high":15,"medium":8,"low":3,"info":1}

# Unified finding confidence (v1.6.0). This is about how sure APEX is that
# the reported condition is real, NOT about impact (that is severity):
#   confirmed    - directly observed in a response APEX actually received
#                  (a header/flag is absent, a probe was reflected, file
#                  content matched its signature, markup was parsed).
#   likely       - strong pattern/heuristic evidence, but exploitability
#                  or validity was not proven (secret-shaped string not
#                  validated with the provider, tokenless form whose
#                  server-side checks APEX cannot see).
#   needs-review - a lead only: name/keyword/discovery heuristics that
#                  commonly false-positive and need a human to confirm.
CONFIDENCE_LEVELS=("confirmed","likely","needs-review")

# id-prefix -> (confidence, reason, how to verify). First match wins, so
# specific prefixes come before generic ones (secret-generic before
# secret-, cors-cred is handled before the cors- catch-all below).
_CONFIDENCE_RULES=[
 ("secret-generic",("needs-review",
   "Generic keyword=value pattern matched; placeholders and public identifiers match this shape too.",
   "Open the cited source, check whether the value is a real credential, and rotate it if so.")),
 ("secret-internal-endpoint",("needs-review",
   "Endpoint path referenced in client code; discovery alone is not a vulnerability.",
   "Request the endpoint with and without authentication and check authorization.")),
 ("secret-",("likely",
   "Provider-shaped secret pattern matched in client-visible code; APEX does not validate it with the provider, so test/fake keys also match.",
   "Confirm the key is live in the provider console, then rotate/revoke it; never test it against third-party systems.")),
 ("csrf-",("likely",
   "Form markup observed without an anti-CSRF token (or a sensitive GET action); server-side Origin/custom-header checks and cookie SameSite enforcement are not visible to APEX.",
   "Submit the form cross-origin from a test account (see the PoC draft) and check whether the state change succeeds.")),
 ("cors-cred",("likely",
   "Credentialed CORS origin observed in response headers; whether the allowlist can be bypassed was not tested beyond the two probe origins.",
   "Probe look-alike origins (subdomain, null, scheme downgrade) and check which are reflected with credentials.")),
 ("cors-",("confirmed",
   "Observed directly: the response CORS headers, or APEX's own Origin probe, showed the permissive policy.",
   "Re-send the request with a foreign Origin header and confirm Access-Control-Allow-Origin/-Credentials in the response.")),
 ("exposed",("confirmed",
   "The probed path returned HTTP 200 and its body matched the file's content signature (SPA HTML fallbacks are rejected).",
   "Fetch the path yourself and confirm the content is the real file, then remove/block it and rotate anything it contained.")),
 ("hdr-",("confirmed",
   "The response headers APEX received do not contain this header.",
   "Check the response headers (curl -I) on the final URL after redirects; a CDN/proxy may add it on other paths.")),
 ("clickjacking",("confirmed",
   "Neither X-Frame-Options nor CSP frame-ancestors was present in the response headers.",
   "Confirm with curl -I, and try framing the page from a test origin you control.")),
 ("banner-",("confirmed",
   "Version/banner header present verbatim in the response.",
   "Confirm with curl -I; check whether the version is real or spoofed before treating it as patch evidence.")),
 ("plain-http",("confirmed",
   "The target URL itself uses cleartext HTTP.",
   "Confirm whether HTTP redirects to HTTPS and whether HSTS is set on the HTTPS response.")),
 ("cookie-",("confirmed",
   "The Set-Cookie header APEX received lacks the flag; whether this cookie is security-sensitive is for you to judge.",
   "Inspect the Set-Cookie header and decide based on what the cookie authorizes.")),
 ("tls-old",("confirmed",
   "The negotiated TLS version was observed in the handshake.",
   "Confirm with a TLS scanner (e.g. testssl.sh) which protocol versions are accepted.")),
 ("tls-expiry",("confirmed",
   "Certificate expiry date read from the presented certificate.",
   "Check the certificate dates and confirm renewal automation is in place.")),
 ("tls-",("likely",
   "TLS handshake failed or behaved unexpectedly; transient network errors can cause this too.",
   "Retry the handshake and run a TLS scanner to see the real configuration.")),
 ("mixed-content",("confirmed",
   "An http:// subresource URL was parsed from the HTTPS page markup.",
   "Load the page and check the browser console/network tab for blocked or upgraded requests.")),
 ("sri-",("confirmed",
   "Cross-origin script/stylesheet tag parsed from markup without a valid integrity attribute.",
   "Inspect the tag; APEX does not verify that a present hash matches the served resource.")),
 ("security-txt-",("confirmed",
   "security.txt was fetched (or not found) at the well-known paths and its fields parsed directly; SPA HTML fallbacks are not counted as found.",
   "Fetch /.well-known/security.txt and /security.txt yourself to confirm.")),
 ("dir-listing",("confirmed",
   "Autoindex signature (Apache/nginx/python/Tomcat/IIS) matched the fetched page body.",
   "Open the URL and confirm a directory listing is really served, not a look-alike page.")),
 ("open-redirect",("needs-review",
   "Only the parameter name looks redirect-like; APEX did not follow it or test where it leads.",
   "Set the parameter to an external URL you control and see whether the response redirects there.")),
 ("robots-",("needs-review",
   "Sensitive-looking path names in public robots.txt; a Disallow entry says nothing about whether the path is protected.",
   "Request the listed paths with and without authentication and check access control.")),
 ("endpoints-",("needs-review",
   "Endpoint paths referenced in JavaScript; APEX sent no requests to them.",
   "Review each endpoint for authentication, authorization and input handling.")),
 ("tech-",("needs-review",
   "Technology fingerprint is a header/content-marker heuristic; banners can be spoofed or stale.",
   "Confirm the stack and version from response headers and page source before acting on it.")),
 ("custom/",("needs-review",
   "Matched a user-supplied custom rule; pattern quality is the rule author's responsibility.",
   "Check the cited evidence against what the rule was meant to catch.")),
]
_DEFAULT_CONFIDENCE=("needs-review",
  "No confidence rule for this finding type; treat it as an unverified lead.",
  "Verify the evidence manually before acting on it.")

def classify_confidence(finding_id="",module="",title="",evidence=""):
    """Return (confidence, reason, verification) for a finding.

    Pure function of the finding id (module is accepted for future rules
    and for callers that only have a report dict). Unknown ids default to
    needs-review rather than overstating certainty."""
    fid=str(finding_id or "")
    for prefix,verdict in _CONFIDENCE_RULES:
        if fid.startswith(prefix): return verdict
    return _DEFAULT_CONFIDENCE

@dataclass
class Finding:
    id:str; title:str; severity:str; module:str; target:str; evidence:str=""; recommendation:str=""; poc:str=""
    confidence:str=""; confidence_reason:str=""; verification:str=""
    def __post_init__(self):
        level,reason,verification=classify_confidence(self.id,self.module,self.title,self.evidence)
        if self.confidence not in CONFIDENCE_LEVELS: self.confidence=level
        if not self.confidence_reason: self.confidence_reason=reason
        if not self.verification: self.verification=verification
    def to_dict(self): return asdict(self)
@dataclass
class TargetContext:
    url:str; status:int=0; headers:dict=field(default_factory=dict); body:str=""; cookies:list=field(default_factory=list)
    forms:list=field(default_factory=list); links:list=field(default_factory=list); scripts:list=field(default_factory=list)
    js_bodies:dict=field(default_factory=dict); exposed:dict=field(default_factory=dict); tls:dict=field(default_factory=dict)
    tech:list=field(default_factory=list); resources:list=field(default_factory=list)
    security_txt:dict|None=None; robots:dict|None=None; cors_probes:list=field(default_factory=list)
    pages:list=field(default_factory=list); endpoints:list=field(default_factory=list)
    tech_details:list=field(default_factory=list); crawl:dict=field(default_factory=dict)
def score(findings):
    return max(0,100-sum(SEV_W.get(f.severity,1) for f in findings))
def grade(s): return "A" if s>=90 else "B" if s>=75 else "C" if s>=60 else "D" if s>=40 else "F"
