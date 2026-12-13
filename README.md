![cover](assets/cover.webp)

![APEX](assets/banner.svg)

# 👑 APEX

![tests](https://github.com/mosab7x987/apex/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**One command. Full attack surface. Attack chains, not just findings.**

APEX is an assisted security-audit tool for authorized bug bounty and pentest work: recon, heuristic vulnerability checks, attack-chain correlation, and report/PoC drafts you review before use — in a single zero-dependency Python tool. It does not exploit targets autonomously; findings are leads to verify manually.

> ⚠️ Authorized testing only. Real targets require `--i-am-authorized`. Only test systems you own or are explicitly permitted to test (in-scope bug bounty programs).

## When to use APEX — and when not

**Use it when** you want a fast, zero-dependency first pass over a web
target you are authorized to test: recon, security-header/cookie/CORS/
exposed-file/CSRF/secret checks, attack-chain correlation, and
report/PoC drafts — with JSON/SARIF output and CI gates
(`--fail-on`, `--diff`) so it can run on every deploy. Every finding
carries a `confidence` level (`confirmed` / `likely` / `needs-review`)
with the reason and how to verify it, and the tool's accuracy on its
synthetic benchmark is measured, not asserted:
[benchmarks/BENCHMARKS.md](benchmarks/BENCHMARKS.md) (v1.6.0:
65 cases, precision 85.9%, recall 93.2% — with the false
positives/negatives and measurement limits listed there).

**Don't use it when** you need deep or authenticated application
testing (no login flows, no JS-rendered DOM, no form submission, no
parameter fuzzing), proof of exploitability (findings are leads to
verify manually — APEX does not exploit targets), or coverage of
non-web surfaces. It complements a proxy/manual testing and dedicated
scanners; it does not replace them.

## Quick start

```bash
git clone https://github.com/mosab7x987/apex
cd apex
python3 -m apex demo   # offline, fabricated target, no network
python3 -m apex scan https://target.example --i-am-authorized --json report.json --html report.html
```

Python 3.10+, standard library only — nothing to install.

## CI example

Fail the build on new high-severity findings and upload SARIF to code
scanning (GitHub Actions sketch; adapt the target/authorization to a
system you own, e.g. a staging deployment):

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-python@v5
  with: {python-version: "3.12"}
- name: APEX scan (authorized staging target)
  run: >
    python3 -m apex scan https://staging.example.com --i-am-authorized
    --json report.json --sarif report.sarif
    --diff previous-report.json --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: {sarif_file: report.sarif}
```

`--fail-on high` alone (without `--diff`) fails on any current
high-or-above finding; with `--diff` it fails only on findings that
are new versus the previous report.

## Responsible, authorized use

Only test systems you own or are explicitly permitted to test
(in-scope bug bounty programs, your own staging). Real targets
require `--i-am-authorized` on every run — it cannot come from a
config file. Respect program scope and rate limits (`--delay`,
`--include`/`--exclude`, `--max-pages` help you stay polite and in
scope), keep auth profiles out of version control, and verify every
finding manually before reporting it. See [SECURITY.md](SECURITY.md).

Release history: [CHANGELOG.md](CHANGELOG.md) ·
Benchmark: [benchmarks/BENCHMARKS.md](benchmarks/BENCHMARKS.md) ·
Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Why APEX

| Capability | APEX |
|---|---|
| Subdomain recon (crt.sh + hackertarget) | ✅ |
| Live probing + tech fingerprinting with confidence (30+ techs) | ✅ |
| Bounded same-origin crawl + sitemap seeding | ✅ |
| JS endpoint discovery (classified, no probing) | ✅ |
| SARIF 2.1.0 export + CI gate (`--fail-on`) | ✅ |
| Authenticated scans (local JSON profile / env vars, secrets never printed) | ✅ |
| Report diff vs previous JSON (`--diff`, CI regression gate) | ✅ |
| Polite `--delay` + crawl scope (`--include`/`--exclude` path globs) | ✅ |
| 15 hunting modules (CSRF, secrets, CORS reflection, exposed files, security.txt/robots, SRI, endpoints, tech…) | ✅ |
| Attack-chain correlation with priority scoring | ✅ |
| PoC drafts (HTML) + markdown report drafts | ✅ |
| Parallel check modules + crawl fetches (`--concurrency`, deterministic order) | ✅ |
| Custom check rules from JSON (`--rules`, data only — never executed) | ✅ |
| TOML config defaults (`--config`, CLI overrides, no secrets allowed) | ✅ |
| Interactive standalone HTML (severity filter + search) + versioned JSON (`schema_version`) | ✅ |
| Optional AI planner (OpenAI-compatible) | ✅ |
| Finding confidence (`confirmed`/`likely`/`needs-review`) + reason + verification step | ✅ |
| Synthetic benchmark with measured precision/recall (`benchmarks/`) | ✅ |
| Offline demo, zero dependencies | ✅ |

## Report preview

![APEX report](assets/report.png)

## More commands

```bash
git clone https://github.com/mosab7x987/apex
cd apex
python3 -m apex demo
python3 -m apex recon example.com --i-am-authorized --json recon.json
python3 -m apex scan https://target.example --i-am-authorized --html report.html --json report.json --poc-dir pocs/
python3 -m apex scan https://target.example --i-am-authorized --crawl-depth 2 --max-pages 50 --sarif report.sarif --fail-on high
# Authenticated scan: credentials from a local profile file (never commit it)
python3 -m apex scan https://target.example --i-am-authorized --auth-profile auth.json --delay 0.5 --exclude '/admin/*' --exclude '*/logout*'
# ...or from the environment (APEX_AUTH_COOKIE / APEX_AUTH_HEADERS as JSON)
APEX_AUTH_COOKIE='session=...' python3 -m apex scan https://target.example --i-am-authorized --auth-env
# CI regression gate: fail only on findings that are new vs the last report
python3 -m apex scan https://target.example --i-am-authorized --json report.json --diff previous-report.json --fail-on high
# Custom rules + shared defaults (CLI options override the config file)
python3 -m apex scan https://target.example --i-am-authorized --rules examples/rules.example.json --config examples/apex.example.toml --concurrency 4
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
| headers | HSTS, CSP, clickjacking, version-disclosing headers (Server, X-Powered-By, X-AspNet-Version, X-Generator…), plain HTTP |
| cookies | SameSite / HttpOnly / Secure |
| cors | wildcard + credentials, arbitrary/null Origin reflection probe |
| exposed-files | .env, .git, backups, phpinfo, dumps |
| csrf | tokenless state-changing forms, GET actions |
| js-secrets | 22 secret patterns, redacted evidence |
| open-redirect | redirect parameters |
| directory-listing | Apache/nginx/python/Tomcat/IIS autoindex signatures on the fetched page |
| tls | version + certificate expiry |
| mixed-content | active/passive http resources on https pages |
| sri | cross-origin scripts/styles without (or with malformed) Subresource Integrity |
| security-txt | missing /.well-known/security.txt, missing Contact/Expires, expired (RFC 9116) |
| robots | sensitive-looking Disallow paths disclosed in robots.txt |
| endpoints | JS-referenced endpoints grouped by kind (api/auth/graphql/admin/websocket), informational, never probed |
| tech | technology fingerprint with per-tech confidence (header = high, content marker = medium/high) |

## Attack chains

APEX correlates findings into exploitable paths, e.g. *exposed secret + permissive CORS → account takeover*, *no CSRF token + no SameSite → exploitable CSRF*, *exposed .git/.env → source/secrets disclosure*, each with a priority score.

## Sample demo output (real, abridged)

```text
APEX  target=https://demo.apex.local/  score=0/100 grade=F
tech=nginx(high), React(medium)  findings=31  chains=6  pages=1 endpoints=3
== CRITICAL (7) ==
[CRITICAL] cors             CORS wildcard with credentials — ACAO:* + credentials:true (confidence: confirmed)
           fix: Reflect only trusted origins when credentials are allowed.
[CRITICAL] exposed-files    Exposed sensitive file /.env — GET /.env -> 200 (confidence: confirmed)
           fix: Remove/block access to sensitive files.
[CRITICAL] exposed-files    Exposed sensitive file /.git/config — GET /.git/config -> 200 (confidence: confirmed)
           fix: Remove/block access to sensitive files.
[CRITICAL] csrf             State-changing form without anti-CSRF token — POST /account/email fields=['email']
           fix: Add per-session anti-CSRF token and verify server-side.
[CRITICAL] csrf             State-changing form without anti-CSRF token — POST /transfer fields=['amount', 'to']
           fix: Add per-session anti-CSRF token and verify server-side.
[CRITICAL] js-secrets       Exposed Stripe live key in JavaScript — https://demo.apex.local/app.js: sk_liv****(len=28)
           fix: Remove secrets from client code; rotate exposed credentials.
[CRITICAL] js-secrets       Exposed AWS access key in JavaScript — https://demo.apex.local/: AKIAFA****(len=20)
           fix: Remove secrets from client code; rotate exposed credentials.
== HIGH (4) ==
[HIGH    ] headers          HSTS missing — strict-transport-security header absent
           fix: Add a strict strict-transport-security header.
[HIGH    ] headers          Content-Security-Policy missing — content-security-policy header absent
           fix: Add a strict content-security-policy header.
... (abridged; full real output in examples/sample-output.txt)
```

## Reports
Findings are grouped by severity (critical → info) in the terminal, HTML and JSON (`by_severity`) reports, each with a short remediation recommendation (`fix:` line in the terminal). JSON reports carry `schema_version` (currently `"1.0"`, independent of the tool version). The HTML report is a single standalone file — inline CSS/JS, no external resources — with severity filter buttons and a text search over the findings.

## New in v1.2.0 — and its limits
- **security.txt / robots.txt**: one GET each (`/.well-known/security.txt`, falling back to `/security.txt`). SPA-style 200-HTML fallbacks are not counted as found. robots.txt sensitive paths are a disclosure lead only — APEX does not probe those paths, and a `Disallow` entry says nothing about whether the path is actually protected.
- **CORS Origin reflection**: two unauthenticated GETs to the target URL with a foreign (`https://apex-cors-probe.invalid`) and a `null` Origin. No preflight (OPTIONS) and no per-endpoint probing, so reflection that only happens on authenticated API routes will be missed.
- **Mixed content / SRI**: parsed from the fetched page's markup only (no crawling, no JS-rendered DOM). SRI is flagged for cross-origin scripts/stylesheets; whether a present hash actually matches the resource is not verified.
- **Directory listing / version headers**: signature heuristics on the fetched page and response headers; no directory brute-forcing.
All of these are leads to verify manually, like the existing modules.

## AI planner (optional)

```bash
export APEX_API_KEY=... APEX_MODEL=gpt-4o-mini
python3 -m apex scan https://target.example --i-am-authorized --ai
```
The AI planner is opt-in only: without `--ai` nothing is sent anywhere, even if a key is set, and `demo` never uses it. Without a key, APEX falls back to its deterministic planner.

## Ethics
Built for authorized bug bounty and pentest work. No autonomous exploitation beyond validation checks. Respect program scope and rate limits.

## New in v1.3.0 — and its limits
- **Bounded same-origin crawl** (`--crawl-depth 0-3`, default 1; `--max-pages 1-100`, default 20): BFS over links with the exact same scheme+host, static assets skipped, external links never followed, and the session cookie still stripped on cross-origin redirects. Forms, links, scripts and resources from crawled pages feed the existing checks. It is plain HTML parsing — no JS-rendered DOM, no form submission, no authenticated profiles yet (added in v1.4.0). Redirects that leave the origin are not detected as a final-URL change (the body is still parsed, but its links are only followed if same-origin).
- **sitemap.xml seeding**: `/sitemap.xml` (plus one sitemap-index level, max 3 sitemap files) seeds the crawl queue; only same-origin page URLs are kept. Disable with `--no-sitemap`.
- **JS endpoint discovery**: endpoint paths referenced in same-origin JS are extracted, deduplicated and grouped by kind (api/auth/graphql/admin-internal/websocket) as info findings. APEX sends **no requests** to discovered endpoints; dynamically built URLs may be missed or shown with `{param}` placeholders.
- **Tech fingerprint with confidence**: 30+ signatures; header/cookie evidence is `high`, content markers are `medium`/`high`. Still a heuristic — banners can be spoofed and markers can be stale.
- **CI gate + SARIF**: `--fail-on <severity>` exits 1 when a finding is at or above that severity; `--sarif <path>` writes SARIF 2.1.0 with sanitized messages (cookies, tokens and sensitive query values redacted). SARIF locations point at the target URL, since findings are not source-file locations.

## New in v1.4.0 — and its limits
- **Authenticated scan profile** (`--auth-profile auth.json` and/or `--auth-env`): a local JSON file `{"cookie": "session=...", "headers": {"Authorization": "Bearer ..."}}` (or `"cookies": {"session": "..."}`), and/or `APEX_AUTH_COOKIE` / `APEX_AUTH_HEADERS` (JSON object) environment variables; env values merge over file values, and an explicit `--cookie` overrides the profile cookie. See `examples/auth-profile.example.json`. Credentials are sent only to the target origin — the Cookie and every profile header are stripped on cross-origin redirects (including https→http downgrades) — and the CORS reflection probes stay unauthenticated by design. Secret values (whole header, credential part after `Bearer`, cookie values, URL-encoded forms) are scrubbed from terminal/JSON/HTML/SARIF/PoC output, planner input and error messages, and profile validation errors never echo values. Limits: this is static credential injection only — no login flow, OAuth refresh, or CSRF-token fetching, so an expired session scans as logged-out. The profile file is plaintext: `chmod 600` it and never commit it (`.gitignore` covers `auth*.json`); scrubbing is exact-match, so a target reflecting a transformed (e.g. base64) credential would not be caught. Prefer profile/env over `--cookie`, whose value is visible in process lists.
- **Report diff** (`--diff previous.json` on `scan`/`demo`/`report`): findings are matched by (id, module, title, evidence) and reported as new / fixed / remaining, with severity changes noted separately (sample: `examples/diff-sample.txt`); the diff is embedded as `diff` in `--json` output. Exit code: 1 when a **new** finding is at/above `--fail-on` (or any new finding when `--fail-on` is absent), so fixed/remaining findings alone don't fail CI. Limit: if evidence text itself changes (e.g. an endpoint list grows), that finding counts as fixed+new rather than remaining.
- **Polite delay** (`--delay SECONDS`, 0–60, scan/recon): request *starts* are spaced at least that far apart across crawl, sitemap, JS, exposed-file, security.txt/robots and CORS probes (and recon sources/host probes), shared across threads. Requests can still be in flight concurrently; the one TLS handshake check is not delayed.
- **Crawl scope** (`--include GLOB` / `--exclude GLOB`, repeatable): path-only glob patterns (`fnmatch`; `*` crosses `/`, e.g. `/admin/*`, `*/logout*`) filter sitemap seeds and discovered links; exclude wins, and a non-empty include list must match. The start URL you named is always fetched, and scope applies to crawling only — exposed-file, security.txt/robots, CORS and same-origin JS fetches from fetched pages are not scope-filtered. Query strings are not matched.

## New in v1.5.0 — and its limits
- **Parallel execution** (`--concurrency N`, 1–64, default 8; `1` = sequential): check modules run concurrently over the already-fetched context and crawl pages are fetched in concurrent BFS batches. Results are assembled in the same deterministic order as a sequential run, and a failing check is isolated. The `--delay` gate still spaces every request *start* (shared across threads), credentials are still stripped on cross-origin redirects, real targets still require `--i-am-authorized`, and the AI planner is still opt-in via `--ai` only. Limits: `--threads` remains the separate knob for recon host probing and JS/exposed-file fetches; security.txt/robots/CORS probes and sitemap fetching stay sequential; checks are mostly CPU-light, so the win is mainly on larger crawls.
- **Custom rules** (`--rules rules.json`, scan/demo; example: `examples/rules.example.json`): a strictly validated JSON file — unknown fields, duplicate ids, bad severities/regexes and nested-quantifier (catastrophic-backtracking-shaped) patterns are rejected before any request is sent. Rules are data only: nothing in the file is executed. Match types are `content` (regex over page body and/or same-origin JS, searched up to 200k chars per source), `header` (present, optionally matching a regex) and `header_missing`. Findings appear as module `custom-rules`, id `custom/<id>`, with redacted evidence, and flow through terminal/JSON/HTML/SARIF, `--fail-on` and `--diff` like built-in findings. Limits: at most 100 rules, one finding per rule (first matching source), no per-page/per-endpoint rules, and regex quality is the author's responsibility — a broad pattern will false-positive.
- **TOML config** (`--config apex.toml`; example: `examples/apex.example.toml`): defaults for common options (`threads`, `concurrency`, `timeout`, `delay`, `crawl_depth`, `max_pages`, `no_sitemap`, `fail_on`, `ai`, `include`/`exclude`, `rules`, output paths). Loaded only when explicitly named — never auto-discovered — and command-line options always override it (a CLI `--include`/`--exclude` list replaces the config list; there is no CLI switch to turn a config `ai = true` back off for one run). Validation is strict (unknown keys/wrong types/out-of-range = exit 2), and `cookie`, `auth_profile`, `auth_env`, `i_am_authorized`, `target` and `diff` are rejected in config on purpose: secrets and authorization stay explicit per run. Scan-only keys in a shared config are ignored by `demo`/`report`/`recon` instead of erroring (CLI misuse still errors). Parsing uses `tomllib` on Python 3.11+; on 3.10 a built-in parser accepts exactly the documented flat subset.
- **Versioned JSON**: scan/demo/report and recon JSON now include `schema_version: "1.0"`. It versions the report shape, not the tool, and only changes when fields are removed or change meaning; `--diff` still accepts older reports without it.
- **Interactive HTML report**: severity filter buttons (with counts) and a text search filter finding rows client-side. The file is fully standalone (inline CSS/JS, no external resources, works offline), all finding text is HTML-escaped and sanitized, and auth secrets are scrubbed before writing, as before. Limit: filtering is presentational only — the full findings are in the file, so treat it as sensitive as the JSON report.

## New in v1.6.0 — and its limits
- **Measured accuracy**: `benchmarks/` contains 65 synthetic cases with known ground truth (including SPA fallback, missing security.txt and healthy CORS, plus cases APEX is known to get wrong). Latest local run: TP=55 FP=9 FN=4 TN=117, precision 85.9%, recall 93.2%. The cases are self-authored and scoring is per labeled assertion, so read the limits in [benchmarks/BENCHMARKS.md](benchmarks/BENCHMARKS.md) before quoting the numbers.
- **Finding confidence**: every finding carries `confidence` (`confirmed` = directly observed in a response, `likely` = strong pattern, exploitability unproven, `needs-review` = heuristic lead), a short `confidence_reason`, and a `verification` step — in terminal, JSON, HTML and SARIF. On the benchmark, `confirmed` findings were 93.2% precise versus 63.6% for `likely`. Confidence is assigned by finding type, not per-instance evidence strength, so treat it as triage guidance, not proof. Pre-v1.6.0 reports are backfilled when re-emitted and `--diff` still matches them.
- **Edge-case hardening**: malformed parsed data (None/wrong-type fields, garbage HTML/XML/security.txt) degrades to "no evidence" instead of crashing a scan; local-server tests cover timeouts, refused connections, garbage responses, redirect loops and body truncation.

## Resource limits

Every knob that bounds work against a target, with defaults. All are
validated before any request is sent; out-of-range values exit 2.

| Limit | Flag / config key | Default | Range |
|---|---|---|---|
| Per-request timeout | `--timeout` | 10s | 1–300s |
| Response body cap (per request, truncated beyond) | `--max-response-bytes` | 2,000,000 | 1,024–20,000,000 |
| Check/crawl concurrency | `--concurrency` | 8 | 1–64 |
| Recon + JS/exposed fetch threads | `--threads` | 10 | 1–64 |
| Delay between request starts | `--delay` | 0s | 0–60s |
| Crawl depth / pages | `--crawl-depth` / `--max-pages` | 1 / 20 | 0–3 / 1–100 |

Fixed internal caps (not configurable): at most 15 same-origin JS
files fetched, 9 exposed-file paths probed, 3 sitemap files, 100
discovered endpoints kept, 200 recon hosts probed, custom rules
searched over at most 200k chars per source (max 100 rules), config
files at most 64 KiB, rules files at most 256 KiB. The TLS handshake
check uses the `--timeout` value. Response truncation is silent:
checks only see the first `--max-response-bytes` of a body, so a
secret or form beyond the cap is missed — raise the cap for very
large pages, at the cost of memory (worst case roughly
`threads × max-response-bytes` for parallel fetches).

## Roadmap
- [x] Authenticated crawling profiles (static cookie/headers; no login flow)
- [ ] Parameter discovery + reflected-input checks
- [ ] Subdomain takeover fingerprints
- [x] SARIF output
- [x] Custom check rules from JSON (data only; no plugin code execution)
- [ ] Plugin marketplace format

## Author
**Musab (Erdem Seven X Hex)** — independent security researcher (Android security, CSRF, prompt injection), HackerOne · Gray Swan · Genbounty.

MIT License.
