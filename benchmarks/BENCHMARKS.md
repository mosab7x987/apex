# APEX benchmark (synthetic, local)

APEX ships a small synthetic benchmark so its accuracy claims are
measurable instead of asserted. Every case is fabricated: in-memory
page/response contexts, plus a few throwaway HTTP servers on
`127.0.0.1` for the recon-level checks (SPA fallback, exposed-file
content signatures, security.txt/robots fetching, CORS Origin probes).
No external target is ever contacted.

```bash
python3 benchmarks/run_benchmarks.py            # print the table below
python3 benchmarks/run_benchmarks.py --json results.json
```

## Latest measured run

Measured 2026-12-13 against APEX v1.6.0 (Python 3.12, local run of the
command above; re-run it to reproduce — the numbers below are copied
from that output, not rounded in APEX's favour):

| Metric | Value |
|---|---|
| Cases | 65 |
| Labeled assertions | 185 |
| True positives (TP) | 55 |
| False positives (FP) | 9 |
| False negatives (FN) | 4 |
| True negatives (TN) | 117 |
| **Precision** TP/(TP+FP) | **85.9%** |
| **Recall** TP/(TP+FN) | **93.2%** |
| Accuracy (see caveat below) | 93.0% |
| Findings emitted across all cases | 79 |
| Emitted finding ids no case labeled (ignored by metrics) | 14 |

Precision by the v1.6.0 confidence level attached to each finding
(labeled assertions only):

| Confidence | TP | FP | Precision |
|---|---|---|---|
| `confirmed` | 41 | 3 | 93.2% |
| `likely` | 7 | 4 | 63.6% |
| `needs-review` | 7 | 2 | 77.8% |

That split is the point of the confidence field: `confirmed` findings
are usually right; `likely` findings are leads that need the manual
verification step printed with them.

## How scoring works

Each case in [`cases.py`](cases.py) lists finding ids that must be
reported (`present`) and ids that must not (`absent`), with a note
explaining the ground truth. Scoring is per labeled assertion:
present+reported = TP, present+silent = FN, absent+reported = FP,
absent+silent = TN.

The set deliberately includes cases APEX gets wrong today. The 9 false
positives and 4 false negatives from the run above:

**False positives** — analytics cookie flagged for missing HttpOnly;
public read-only API flagged for CORS `*`; allowlisted credentialed
CORS origin reported as an info lead; blog title `Index of / - …`
matched as directory listing; CSRF form protected by a JS-set header
(no token field); AWS's own documentation example key; public
anonymous-role JWT; internal-only `next=/dashboard` redirect
parameter; public `/admin-login` path in robots.txt.

**False negatives** — CSP present but weak (`unsafe-inline`, `*`):
APEX checks presence only; CSRF token field present but never validated
server-side; live secret split across string concatenation; CORS
reflection that only happens on `/api/data` while APEX probes the root
URL only.

## Limits of this measurement — read before quoting the numbers

- **Synthetic and self-authored.** The cases were written by the same
  project that wrote the checks, so they over-represent behaviour APEX
  already implements and under-represent real-world variety (framework
  quirks, WAFs, JS-rendered DOMs, authenticated flows). Treat the
  numbers as a regression yardstick between APEX versions, not as
  field accuracy on real targets.
- **Assertion-level, not scan-level.** Only labeled ids are scored.
  14 emitted finding ids were unlabeled and ignored; a case can emit
  extra findings without hurting precision here. Conversely, TN is
  inflated by long `absent` lists, which is why accuracy (93.0%) is
  the least meaningful number on this page — precision and recall are
  the headline metrics.
- **Ground truth is a judgement call** for lead-style findings. For
  example the info-level `cors-cred` lead on an allowlisted origin is
  counted as a false positive, while `endpoints-*`/`tech-fingerprint`
  info findings count as true positives when the endpoint/tech really
  is present. Different labeling choices move the percentages.
- **Small sample.** 185 assertions means one case flipping moves
  precision by roughly a point. There are no confidence intervals
  worth computing at this size.
- **No severity weighting.** A missed critical and a spurious info
  lead count the same. Check the FP/FN lists above for what actually
  went wrong.
- Cases run the check modules over fabricated contexts (and
  `build_context` over local servers). Crawling, authentication,
  subdomain recon and the AI planner are not benchmarked.

## Adding cases

Add a `case(...)` entry in `cases.py` with a ground-truth note that
explains *why* the label is what it is, especially for expected
FP/FN cases. Prefer cases that represent a real false-positive or
false-negative pattern you have seen. After adding cases, re-run the
benchmark and update the table above with the real output.
