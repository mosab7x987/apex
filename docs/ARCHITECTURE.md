# APEX Architecture

Zero dependencies: Python 3.10+ standard library only. This document
describes what the code actually does, including where it is heuristic
or deliberately limited. It is not a roadmap.

## Pipeline

```text
CLI (apex/cli.py)
  validate options/config/rules/auth BEFORE any network traffic
  --i-am-authorized guard for scan/recon
        |
        v
Recon (apex/recon.py)  -- only network-touching layer for scan
  fetch() with delay gate, response-size cap, credential stripping
  build_context(): page + bounded same-origin crawl + sitemap seeds
                   + same-origin JS + exposed-file probes (content
                     signatures, SPA fallbacks rejected)
                   + security.txt / robots.txt + CORS Origin probes
                   + TLS handshake + tech fingerprint
        |
        v
TargetContext (apex/models.py)  -- plain data, no behaviour
        |
        v
Check modules (apex/modules/checks.py, registry.py)
  15 pure functions of the context; they send no requests.
  Run in parallel up to --concurrency, results in registry order.
  A failing check is isolated and reported, never sinks the scan.
  Custom JSON rules (apex/rules.py) join as one extra check;
  rules are data, never executed.
        |
        v
Findings (apex/models.py)
  id, title, severity, module, target, evidence, recommendation,
  confidence (confirmed/likely/needs-review) + reason + verification.
  Confidence is classified centrally by finding id in models.py so
  every producer (built-in checks, custom rules, old reports being
  re-emitted) gets the same treatment.
        |
        v
Attack chains (apex/chain.py) -- id/module correlation, priority score
        |
        v
Reports (apex/report.py, apex/diff.py, apex/poc.py)
  terminal, versioned JSON (schema_version), interactive standalone
  HTML, SARIF 2.1.0, --diff vs a previous JSON report, PoC/report
  drafts. Evidence is sanitized (cookies/tokens/sensitive query
  values redacted) and auth secrets are scrubbed before writing.
        |
        v
Planner (apex/agent.py)
  Deterministic by default. The AI planner sends findings to an
  external API and runs only with explicit --ai; demo never uses it.
```

Subdomain recon (`apex recon`) is a separate path in `recon.py`:
crt.sh + hackertarget lookups, DNS resolution, live probing and
fingerprinting. It does not run the check modules.

## Trust boundaries and safety invariants

- **Authorization**: `scan`/`recon` refuse to run without
  `--i-am-authorized`. The flag cannot come from a config file.
- **Credentials**: auth profile/env values are sent only to the target
  origin; Cookie and profile headers are stripped on cross-origin
  redirects (scheme change counts). CORS reflection probes are always
  unauthenticated. Secret values are scrubbed from every output
  format, planner input and error message; validation errors never
  echo file content.
- **Config/rules are data**: `--config` TOML and `--rules` JSON are
  parsed and strictly schema-validated (unknown keys, wrong types,
  out-of-range values, duplicate rule ids and nested-quantifier
  regexes are rejected before any request). Nothing in them is
  executed, imported or evaluated. Config is loaded only when
  explicitly named; CLI options override it.
- **Network politeness**: `--delay` spaces request *starts* across
  threads via a shared gate; crawl scope globs filter discovered
  links/seeds; external links are never followed; discovered JS
  endpoints are reported, never probed.

## Resource limits

Configurable: `--timeout` (1–300s), `--max-response-bytes`
(1024–20,000,000, default 2,000,000; bodies are truncated at the cap),
`--concurrency` (1–64), `--threads` (1–64), `--delay` (0–60s),
`--crawl-depth` (0–3), `--max-pages` (1–100). Fixed internal caps:
15 same-origin JS files, 9 exposed-file paths, 3 sitemap files, 100
endpoints, 200 recon hosts, 200k chars searched per custom-rule
source, 100 rules, 64 KiB config / 256 KiB rules files. See the
README "Resource limits" table.

## Known structural limits (honest list)

- Checks see only what `build_context` fetched: server-rendered HTML
  of the start page plus bounded crawl. No JS-rendered DOM, no form
  submission, no login flow (static credential injection only), so
  client-side-only surface and post-login state changes are missed.
- Most checks are presence/pattern heuristics over that snapshot:
  a present-but-weak CSP passes, a secret split by concatenation is
  missed, a CSRF token is assumed validated. The synthetic benchmark
  in `benchmarks/` measures exactly this class of error; see
  `benchmarks/BENCHMARKS.md` for numbers and their limits.
- CORS probing is two unauthenticated GETs against the root URL (no
  preflight, no per-endpoint probing).
- Confidence is assigned by finding type, not by per-instance
  evidence strength; it is triage guidance, not a probability.
- Score/grade is a simple severity-weighted sum for sorting and
  gating, not a risk model.
- Single-process, in-memory: contexts and reports are held in RAM;
  the caps above are what keep that bounded.
