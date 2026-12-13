![cover](assets/cover.webp)

![APEX](assets/banner.svg)

# 👑 APEX

![tests](https://github.com/mosab7x987/apex/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**One command. Full attack surface. Attack chains, not just findings.**

APEX is an assisted security-audit tool for authorized bug bounty and pentest work: recon, heuristic vulnerability checks, attack-chain correlation, and report/PoC drafts you review before use — in a single zero-dependency Python tool. It does not exploit targets autonomously; findings are leads to verify manually.

> ⚠️ Authorized testing only. Real targets require `--i-am-authorized`. Only test systems you own or are explicitly permitted to test (in-scope bug bounty programs).

## Why APEX

| Capability | APEX |
|---|---|
| Subdomain recon (crt.sh + hackertarget) | ✅ |
| Live probing + tech fingerprinting (20+ techs) | ✅ |
| 10 hunting modules (CSRF, secrets, CORS, exposed files…) | ✅ |
| Attack-chain correlation with priority scoring | ✅ |
| PoC drafts (HTML) + markdown report drafts | ✅ |
| Dark HTML + JSON reports | ✅ |
| Optional AI planner (OpenAI-compatible) | ✅ |
| Offline demo, zero dependencies | ✅ |

## Report preview

![APEX report](assets/report.png)

## Quick start

```bash
git clone https://github.com/mosab7x987/apex
cd apex
python3 -m apex demo
python3 -m apex recon example.com --i-am-authorized --json recon.json
python3 -m apex scan https://target.example --i-am-authorized --html report.html --json report.json --poc-dir pocs/
```

## Architecture

```mermaid
flowchart LR
  A[Recon] --> B[TargetContext] --> C[Check modules] --> D[Findings] --> E[Attack chains] --> F[PoC + Reports]
  D --> G[AI / deterministic planner]
```

## Modules

| Module | Hunts |
|---|---|
| headers | HSTS, CSP, clickjacking, banners, plain HTTP |
| cookies | SameSite / HttpOnly / Secure |
| cors | wildcard + credentials |
| exposed-files | .env, .git, backups, phpinfo, dumps |
| csrf | tokenless state-changing forms, GET actions |
| js-secrets | 22 secret patterns, redacted evidence |
| open-redirect | redirect parameters |
| directory-listing | index pages |
| tls | version + certificate expiry |
| mixed-content | http resources on https |

## Attack chains

APEX correlates findings into exploitable paths, e.g. *exposed secret + permissive CORS → account takeover*, *no CSRF token + no SameSite → exploitable CSRF*, *exposed .git/.env → source/secrets disclosure*, each with a priority score.

## Sample demo output (real)

```text
APEX  target=https://demo.apex.local/  score=0/100 grade=F
tech=nginx, React  findings=23  chains=6
[HIGH    ] headers          HSTS missing — strict-transport-security header absent
[HIGH    ] headers          Content-Security-Policy missing — content-security-policy header absent
[MEDIUM  ] headers          X-Content-Type-Options missing — x-content-type-options header absent
[LOW     ] headers          Referrer-Policy missing — referrer-policy header absent
[LOW     ] headers          Permissions-Policy missing — permissions-policy header absent
[MEDIUM  ] headers          Clickjacking protection missing — No X-Frame-Options / frame-ancestors
[LOW     ] headers          server banner disclosed — nginx/1.18
[MEDIUM  ] cookies          Cookie without SameSite — session
[MEDIUM  ] cookies          Cookie without HttpOnly — session
[MEDIUM  ] cookies          Cookie without Secure — session
[CRITICAL] cors             CORS wildcard with credentials — ACAO:* + credentials:true
[CRITICAL] exposed-files    Exposed sensitive file /.env — GET /.env -> 200
[CRITICAL] exposed-files    Exposed sensitive file /.git/config — GET /.git/config -> 200
[HIGH    ] exposed-files    Exposed sensitive file /phpinfo.php — GET /phpinfo.php -> 200
[CRITICAL] csrf             State-changing form without anti-CSRF token — POST /account/email fields=['email']
[CRITICAL] csrf             State-changing form without anti-CSRF token — POST /transfer fields=['amount', 'to']
[HIGH    ] csrf             Sensitive action via GET — GET /account/delete
[CRITICAL] js-secrets       Exposed Stripe live key in JavaScript — https://demo.apex.local/app.js: sk_liv****(len=28)
[INFO    ] js-secrets       Exposed Internal endpoint in JavaScript — https://demo.apex.local/app.js: /api/i****(len=19)
[CRITICAL] js-secrets       Exposed AWS access key in JavaScript — https://demo.apex.local/: AKIAFA****(len=20)
[MEDIUM  ] open-redirect    Possible open-redirect parameter — https://demo.apex.local/login?next=https://evil.example
[MEDIUM  ] tls              TLS certificate expiring soon — 12 days left
[MEDIUM  ] mixed-content    Mixed content on HTTPS page — http:// resource on https page
[CHAIN 98] Exposed secret + permissive CORS -> account takeover path
[CHAIN 97] Environment secrets disclosure via .env
[CHAIN 95] Exploitable CSRF (no token + no SameSite)
[CHAIN 94] Source disclosure via exposed .git
[CHAIN 82] Clickjacking + CSRF UI redress
[CHAIN 78] Open redirect + weak cookie flags -> phishing/session risk

Next steps:
 - Validate chain first: Exposed secret + permissive CORS -> account takeover path (priority 98).
 - Validate chain first: Environment secrets disclosure via .env (priority 97).
 - Validate chain first: Exploitable CSRF (no token + no SameSite) (priority 95).
 - Validate chain first: Source disclosure via exposed .git (priority 94).
 - Validate chain first: Clickjacking + CSRF UI redress (priority 82).
 - Validate chain first: Open redirect + weak cookie flags -> phishing/session risk (priority 78).
 - Verify critical finding: CORS wildcard with credentials — ACAO:* + credentials:true
 - Verify critical finding: Exposed sensitive file /.env — GET /.env -> 200
 - Verify critical finding: Exposed sensitive file /.git/config — GET /.git/config -> 200
 - Verify critical finding: State-changing form without anti-CSRF token — POST /account/email fields=['email']
 - Verify critical finding: State-changing form without anti-CSRF token — POST /transfer fields=['amount', 'to']
 - Verify critical finding: Exposed Stripe live key in JavaScript — https://demo.apex.local/app.js: sk_liv****(len=28)
 - Verify critical finding: Exposed AWS access key in JavaScript — https://demo.apex.local/: AKIAFA****(len=20)
 - Verify high finding: HSTS missing — strict-transport-security header absent
```

## AI planner (optional)

```bash
export APEX_API_KEY=... APEX_MODEL=gpt-4o-mini
python3 -m apex scan https://target.example --i-am-authorized
```
Without a key, APEX uses its deterministic planner.

## Ethics
Built for authorized bug bounty and pentest work. No autonomous exploitation beyond validation checks. Respect program scope and rate limits.

## Roadmap
- [ ] Authenticated crawling profiles
- [ ] Parameter discovery + reflected-input checks
- [ ] Subdomain takeover fingerprints
- [ ] SARIF output
- [ ] Plugin marketplace format

## Author
**Musab (Erdem Seven X Hex)** — independent security researcher (Android security, CSRF, prompt injection), HackerOne · Gray Swan · Genbounty.

MIT License.
