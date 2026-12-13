# Changelog

All notable changes to APEX. Versions before this file existed were
reconstructed from the release commits and README release notes; where
a change was a behaviour change rather than a pure addition, it is
called out as such.

## v1.6.0 — quality & measured accuracy

- **Synthetic benchmark** (`benchmarks/`): 65 fabricated cases with
  known ground truth (in-memory contexts plus local `127.0.0.1`
  servers, including SPA-fallback, missing security.txt and healthy
  CORS), scored per labeled assertion. First measured run:
  TP=55 FP=9 FN=4 TN=117, precision 85.9%, recall 93.2% — with the
  known false positives/negatives listed, and the limits of the
  measurement stated, in [benchmarks/BENCHMARKS.md](benchmarks/BENCHMARKS.md).
- **Unified finding confidence**: every finding now carries
  `confidence` (`confirmed` / `likely` / `needs-review`),
  `confidence_reason` and `verification` (how to confirm it manually),
  in terminal, JSON, HTML and SARIF output. Confidence is about
  whether the condition is real, not about impact (that stays
  `severity`). Reports written before v1.6.0 are backfilled from the
  finding id when re-emitted, and `--diff` identity is unchanged, so
  old-vs-new diffs keep matching.
- **Resource limits documented and configurable**: new
  `--max-response-bytes` (1024–20000000, default 2000000, also a
  config-file key) caps every response body read; the existing
  timeout/thread/concurrency/delay/page caps are now documented in one
  table in the README, including the fixed internal caps.
- **Edge-case hardening + tests**: checks degrade gracefully on
  malformed parsed data (None/wrong-type fields) instead of crashing;
  new tests cover garbage inputs, slow/refused/garbage local servers,
  redirect loops, body truncation, invalid config/rules and benchmark
  scoring (89 tests total, up from 70).
- README restructured: when to use APEX / when not, quick start, CI
  example and responsible-use guidance up front; architecture doc
  expanded honestly (pipeline, trust boundaries, limits).

Breaking / behaviour changes: JSON findings gain three additive fields
(`schema_version` stays `"1.0"` — additive only); SARIF results/rules
gain `confidence` properties; terminal lines gain a
`(confidence: …)` suffix, so anything parsing terminal text (rather
than JSON/SARIF) may need updating; the `Finding` dataclass gains
three defaulted fields (positional construction is unaffected, but
dataclass equality now includes them).

## v1.5.0 — concurrency, config, custom rules, interactive HTML

- Parallel check modules and crawl fetches (`--concurrency 1–64`,
  default 8; deterministic result order; `--delay` gate, credential
  stripping and the authorization guard unchanged).
- TOML config defaults (`--config`, explicitly named only, CLI wins;
  secrets/authorization rejected in config; strict schema validation;
  `tomllib` on 3.11+, built-in flat-subset parser on 3.10).
- Custom check rules from JSON (`--rules`, data only — never executed;
  content/header/header-missing matches, strict validation,
  nested-quantifier rejection, redacted evidence).
- Versioned JSON reports (`schema_version: "1.0"`; `--diff` still
  accepts older reports without it).
- Interactive standalone HTML report (severity filter + text search,
  inline CSS/JS only, everything escaped/sanitized).

Behaviour changes: checks/crawl now run concurrently by default
(output order is identical; `--concurrency 1` restores sequential
execution); JSON gains the additive `schema_version` field.

## v1.4.0 — authenticated profiles, diff, delay, scope

- Authenticated scans: local JSON profile (`--auth-profile`) and/or
  env vars (`--auth-env`); credentials sent only to the target origin
  and stripped on cross-origin redirects; secret values scrubbed from
  all output and error messages; CORS probes stay unauthenticated.
- Report diff (`--diff previous.json`): new/fixed/remaining by finding
  identity, severity changes noted, embedded in JSON; CI exit code 1
  on new findings (at/above `--fail-on`, or any new finding without it).
- Polite `--delay` (0–60s spacing between request starts, shared
  across threads) and crawl scope (`--include`/`--exclude` path globs).

Behaviour changes: `--diff` makes the exit code depend on *new*
findings, so a scan that previously exited 0 can now exit 1 in CI —
that is the point of the gate, but it is a change.

## v1.3.0 — crawl, sitemap, endpoints, fingerprint, CI/SARIF

- Bounded same-origin crawl (`--crawl-depth 0–3`, `--max-pages 1–100`)
  with sitemap.xml seeding (one index level, `--no-sitemap` to disable).
- JS endpoint discovery (classified api/auth/graphql/admin/websocket,
  informational, endpoints are never probed).
- Tech fingerprinting with per-tech confidence (30+ signatures).
- CI gate (`--fail-on <severity>`) and SARIF 2.1.0 export with
  sanitized messages.

Behaviour changes: `scan` crawls one level by default (more requests
than v1.2.0; `--crawl-depth 0` restores single-page behaviour).

## v1.2.0 — security.txt, robots, CORS reflection, SRI

- security.txt checks (missing / no Contact / no Expires / expired /
  unparseable, RFC 9116; SPA HTML fallbacks not counted as found).
- robots.txt sensitive-path disclosure lead (paths are not probed).
- Active CORS Origin-reflection probes (foreign + `null` origin,
  unauthenticated, root URL only, no preflight).
- Mixed-content and Subresource Integrity checks from page markup;
  directory-listing signatures; version-disclosing header checks.

## v1.1.0 — cookie-leak fix, real PoCs, opt-in AI, honest claims

- Fixed credential leakage: session cookie / auth headers are stripped
  on cross-origin redirects (including https→http downgrades).
- Real PoC files: generated HTML CSRF PoC drafts and markdown report
  drafts with all interpolated values escaped.
- AI planner became strictly opt-in (`--ai`): without it, nothing is
  sent to any external service even if an API key is set, and `demo`
  never uses it. Deterministic planner is the default.
- README/claims toned down to what the checks actually do; findings
  described as leads to verify manually.

Behaviour changes: the AI planner no longer runs just because
`APEX_API_KEY` is set — pass `--ai` explicitly.

## v1.0.0 and earlier

Initial releases: subdomain recon (crt.sh + hackertarget), live
probing, heuristic check modules (headers, cookies, CORS, exposed
files, CSRF, JS secrets, open redirect, TLS), attack-chain
correlation, terminal/JSON/HTML reports and PoC drafts, offline demo,
zero dependencies (Python 3.10+ standard library only), and the
`--i-am-authorized` guard for real targets.
