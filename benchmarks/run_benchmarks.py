#!/usr/bin/env python3
"""Run the synthetic APEX benchmark locally and print precision/recall.

Usage:
    python3 benchmarks/run_benchmarks.py [--json results.json]

Everything is local: in-memory contexts plus throwaway HTTP servers on
127.0.0.1 (ephemeral ports). No external target is ever contacted.

Scoring is per labeled assertion (see cases.py): an id in `present` that
is reported is a TP, missing is an FN; an id in `absent` that is reported
is an FP, correctly silent is a TN. Findings that no case labeled are
ignored by the metrics but counted and printed, so the labeled fraction
is visible. Exit code is 0 when the benchmark ran; this is a measurement
tool, not a CI gate -- known FP/FN cases are part of the set on purpose.
"""
import argparse
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cases import CASES  # noqa: E402  (benchmarks/ is the script dir)
from apex.modules import run_checks  # noqa: E402
from apex.recon import build_context  # noqa: E402


def _serve(routes, options):
    fallback = options.get("fallback", (404, {}, "not found"))
    reflect_all = options.get("reflect_cors", False)
    reflect_paths = options.get("reflect_cors_paths", set())

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            path = urlparse(self.path).path
            status, headers, body = routes.get(path, fallback)
            headers = dict(headers)
            origin = self.headers.get("Origin")
            if origin and (reflect_all or path in reflect_paths):
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            payload = body.encode()
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


def run_case(case):
    made = case["make"]()
    if isinstance(made, tuple) and made and made[0] == "server":
        _, routes, options = made
        server, url = _serve(routes, options)
        try:
            ctx = build_context(url, timeout=5, crawl_depth=0, concurrency=1)
        finally:
            server.shutdown()
            server.server_close()
    else:
        ctx = made
    findings = run_checks(ctx, max_workers=1)
    found = {}
    for finding in findings:
        found.setdefault(finding.id, finding)
    labeled = set(case["present"]) | set(case["absent"])
    result = {"name": case["name"], "tp": [], "fp": [], "fn": [], "tn": [],
              "unlabeled": sorted(set(found) - labeled),
              "findings": len(findings)}
    for fid in case["present"]:
        result["tp" if fid in found else "fn"].append(fid)
    for fid in case["absent"]:
        result["fp" if fid in found else "tn"].append(fid)
    result["fp_confidence"] = {fid: found[fid].confidence
                               for fid in result["fp"]}
    result["tp_confidence"] = {fid: found[fid].confidence
                               for fid in result["tp"]}
    return result


def run_all(cases=None):
    results = [run_case(case) for case in (cases if cases is not None else CASES)]
    totals = {k: sum(len(r[k]) for r in results) for k in ("tp", "fp", "fn", "tn")}
    tp, fp, fn, tn = totals["tp"], totals["fp"], totals["fn"], totals["tn"]
    metrics = {
        "cases": len(results),
        "assertions": tp + fp + fn + tn,
        **totals,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "accuracy": (tp + tn) / (tp + fp + fn + tn) if tp + fp + fn + tn else None,
        "findings_emitted": sum(r["findings"] for r in results),
        "unlabeled_finding_ids": sum(len(r["unlabeled"]) for r in results),
    }
    by_confidence = {}
    for r in results:
        for kind in ("tp", "fp"):
            for fid, level in r[f"{kind}_confidence"].items():
                by_confidence.setdefault(level, {"tp": 0, "fp": 0})[kind] += 1
    return {"metrics": metrics, "by_confidence": by_confidence, "results": results}


def _pct(value):
    return "n/a" if value is None else f"{value * 100:.1f}%"


def print_report(report):
    m = report["metrics"]
    print(f"APEX synthetic benchmark: {m['cases']} cases, "
          f"{m['assertions']} labeled assertions")
    print(f"TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']}")
    print(f"precision={_pct(m['precision'])} recall={_pct(m['recall'])} "
          f"accuracy={_pct(m['accuracy'])}")
    print(f"findings emitted={m['findings_emitted']} "
          f"(unlabeled ids ignored by metrics: {m['unlabeled_finding_ids']})")
    print("\nBy confidence level (labeled assertions only):")
    for level in ("confirmed", "likely", "needs-review"):
        row = report["by_confidence"].get(level, {"tp": 0, "fp": 0})
        denom = row["tp"] + row["fp"]
        print(f"  {level:13} TP={row['tp']:3} FP={row['fp']:3} "
              f"precision={_pct(row['tp'] / denom if denom else None)}")
    print("\nFalse positives (reported, ground truth says absent):")
    for r in report["results"]:
        for fid in r["fp"]:
            print(f"  {r['name']}: {fid} (confidence: {r['fp_confidence'][fid]})")
    print("\nFalse negatives (ground truth says present, not reported):")
    for r in report["results"]:
        for fid in r["fn"]:
            print(f"  {r['name']}: {fid}")
    print("\nPer case (TP/FP/FN/TN):")
    for r in report["results"]:
        print(f"  {r['name']:32} {len(r['tp'])}/{len(r['fp'])}/"
              f"{len(r['fn'])}/{len(r['tn'])}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", metavar="PATH",
                        help="also write the full results as JSON")
    args = parser.parse_args(argv)
    report = run_all()
    print_report(report)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"\nJSON: {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
