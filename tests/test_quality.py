"""v1.6.0 quality tests: confidence, edge cases, local-network simulation,
invalid config/rules, resource limits and the synthetic benchmark.

Everything is local: in-memory contexts and throwaway servers/sockets on
127.0.0.1. No external target is contacted.
"""
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "benchmarks"))

from apex.models import (CONFIDENCE_LEVELS, Finding, TargetContext,
                         classify_confidence)
from apex.modules import run_checks


def ctx(**kw):
    return TargetContext(url="https://x.example/", **kw)


# --- confidence ------------------------------------------------------------

def test_confidence_levels_for_representative_ids():
    expected = {
        "hdr-content-security-policy": "confirmed",
        "clickjacking": "confirmed",
        "cookie-httponly": "confirmed",
        "cors-wildcard-cred": "confirmed",
        "cors-origin-reflection": "confirmed",
        "cors-cred": "likely",
        "exposed/.env": "confirmed",
        "tls-old": "confirmed",
        "tls-error": "likely",
        "mixed-content": "confirmed",
        "sri-missing": "confirmed",
        "security-txt-missing": "confirmed",
        "dir-listing": "confirmed",
        "csrf-missing": "likely",
        "secret-aws-access-key": "likely",
        "secret-generic-api_key": "needs-review",
        "secret-internal-endpoint": "needs-review",
        "open-redirect": "needs-review",
        "robots-sensitive-paths": "needs-review",
        "endpoints-api": "needs-review",
        "tech-fingerprint": "needs-review",
        "custom/my-rule": "needs-review",
        "totally-unknown-id": "needs-review",
        "": "needs-review",
    }
    for fid, level in expected.items():
        got, reason, verification = classify_confidence(fid)
        assert got == level, (fid, got)
        assert reason and verification


def test_finding_confidence_defaults_and_explicit_override():
    f = Finding("csrf-missing", "t", "high", "csrf", "u", "ev", "fix")
    assert f.confidence == "likely" and f.confidence_reason and f.verification
    assert f.to_dict()["confidence"] == "likely"
    g = Finding("csrf-missing", "t", "high", "csrf", "u", "ev", "fix",
                confidence="confirmed")
    assert g.confidence == "confirmed"  # explicit value kept
    assert g.confidence_reason  # missing text still filled
    h = Finding("x", "t", "low", "m", "u", confidence="bogus")
    assert h.confidence in CONFIDENCE_LEVELS  # invalid value replaced


def test_confidence_in_json_html_sarif_terminal():
    from apex.report import summary, terminal, to_html, to_json, to_sarif
    fs = [Finding("csrf-missing", "CSRF", "critical", "csrf", "u", "ev", "fix"),
          Finding("open-redirect", "Redirect", "medium", "open-redirect",
                  "u", "ev", "fix")]
    data = summary("https://x.example/", fs, [])
    by_id = {f["id"]: f for f in data["findings"]}
    assert by_id["csrf-missing"]["confidence"] == "likely"
    assert by_id["open-redirect"]["confidence"] == "needs-review"
    assert all(f["confidence_reason"] and f["verification"]
               for f in data["findings"])
    assert json.loads(to_json(data))["findings"][0]["confidence"]
    page = to_html(data)
    assert "Confidence" in page and 'data-confidence="likely"' in page
    assert "Verify:" in page
    doc = json.loads(to_sarif(data))
    props = [r["properties"] for r in doc["runs"][0]["results"]]
    assert {p["confidence"] for p in props} == {"likely", "needs-review"}
    assert all(p["confidence_reason"] and p["verification"] for p in props)
    assert "(confidence: likely)" in terminal(data)


def test_old_report_without_confidence_is_enriched_not_broken():
    from apex.report import terminal, to_html, to_json, to_sarif
    old = {"target": "https://x.example/", "score": 50, "grade": "D",
           "tech": [], "chains": [],
           "findings": [{"id": "hdr-content-security-policy", "title": "CSP",
                         "severity": "high", "module": "headers",
                         "target": "https://x.example/", "evidence": "absent",
                         "recommendation": "Add CSP", "poc": ""}]}
    enriched = json.loads(to_json(old))
    assert enriched["findings"][0]["confidence"] == "confirmed"
    assert "confidence" not in old["findings"][0]  # input not mutated
    assert 'data-confidence="confirmed"' in to_html(old)
    doc = json.loads(to_sarif(old))
    assert doc["runs"][0]["results"][0]["properties"]["confidence"] == "confirmed"
    assert "(confidence: confirmed)" in terminal(
        {**old, "by_severity": {"high": old["findings"]}})


def test_diff_old_vs_new_report_confidence_not_identity():
    from apex.diff import diff_reports
    base = {"id": "csrf-missing", "title": "CSRF", "severity": "critical",
            "module": "csrf", "target": "u", "evidence": "POST /t",
            "recommendation": "fix", "poc": ""}
    prev = {"target": "u", "findings": [dict(base)]}  # pre-v1.6.0: no confidence
    curr = {"target": "u", "findings": [
        {**base, "confidence": "confirmed",
         "confidence_reason": "manually verified", "verification": "done"}]}
    diff = diff_reports(prev, curr)
    assert diff["counts"] == {"new": 0, "fixed": 0, "remaining": 1}
    assert diff["remaining"][0]["confidence"] == "confirmed"
    # Fixed findings from an old report gain backfilled confidence too.
    diff2 = diff_reports(prev, {"target": "u", "findings": []})
    assert diff2["counts"]["fixed"] == 1
    assert diff2["fixed"][0]["confidence"] == "likely"


# --- malformed inputs --------------------------------------------------------

def test_run_checks_survives_malformed_context():
    bad = TargetContext(
        url="https://x.example/", headers=None, body=None,
        cookies=[None, "", 42], forms=[None, {"action": None, "method": None,
                                              "fields": None}, "junk"],
        links=[None, 5, "https://x.example/?next=/a"],
        js_bodies={"a.js": None, "b.js": 123},
        exposed=None, cors_probes=[None, {"origin": None}, "junk"],
        resources=[None, {"tag": "script", "url": "http://cdn.example/x.js"}],
        endpoints=[None, {"kind": "api", "path": "/api/x"}],
        tech_details=[None, {"name": "nginx", "confidence": "high"}],
        security_txt={"found": True, "body": None},
        robots={"found": True, "body": None}, tls=None)
    ids = {f.id for f in run_checks(bad, max_workers=1)}
    assert "hdr-content-security-policy" in ids  # other checks still ran
    assert "open-redirect" in ids and "mixed-content" in ids
    assert "endpoints-api" in ids and "tech-fingerprint" in ids


def test_parsers_survive_garbage():
    from apex.modules.checks import parse_robots, parse_security_txt
    from apex.recon import parse_html, parse_resources, parse_sitemap
    for junk in ("", None, "\x00\x01<><form", "<a href=", "not xml at all <<<"):
        links, scripts, forms = parse_html(junk)
        assert isinstance(links, list) and isinstance(forms, list)
        assert isinstance(parse_resources(junk), list)
        pages, nested = parse_sitemap(junk)
        assert isinstance(pages, list) and isinstance(nested, list)
    assert parse_security_txt(None) == {}
    assert parse_security_txt("garbage\n: no key\nContact:\n") == {"contact": [""]}
    assert parse_robots(None) == []
    assert parse_robots("Disallow:\nAllow: /x\n# comment\n") == []


def test_security_txt_garbage_expires_is_finding_not_crash():
    from apex.modules.checks import check_security_txt
    out = check_security_txt(ctx(security_txt={
        "found": True, "body": "Contact: mailto:a@b.c\nExpires: \x00soon\n"}))
    assert [f.id for f in out] == ["security-txt-bad-expires"]


# --- local network simulation --------------------------------------------------

def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def _handler(routes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            status, headers, body = routes.get(
                self.path, (404, {}, "not found"))
            if callable(body):
                body = body()
            payload = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
    return Handler


def test_fetch_timeout_against_slow_local_server():
    from apex.recon import fetch

    def slow():
        time.sleep(1.5)
        return "too late"

    server, base = _serve(_handler({"/slow": (200, {}, slow)}))
    try:
        started = time.monotonic()
        try:
            fetch(base + "/slow", timeout=0.2)
            raise AssertionError("expected a timeout")
        except Exception:
            pass
        assert time.monotonic() - started < 1.4
    finally:
        server.shutdown(); server.server_close()


def test_fetch_connection_refused_and_garbage_response():
    from apex.recon import fetch
    # A port that was bound and immediately released: nothing listens there.
    probe = socket.socket(); probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]; probe.close()
    try:
        fetch(f"http://127.0.0.1:{port}/", timeout=2)
        raise AssertionError("expected connection failure")
    except Exception:
        pass
    # Raw socket answering non-HTTP garbage.
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0)); listener.listen(1)
    gport = listener.getsockname()[1]

    def garbage():
        conn, _ = listener.accept()
        conn.recv(4096)
        conn.sendall(b"HELLO THIS IS NOT HTTP\r\n\r\n")
        conn.close(); listener.close()

    threading.Thread(target=garbage, daemon=True).start()
    try:
        fetch(f"http://127.0.0.1:{gport}/", timeout=2)
        raise AssertionError("expected protocol failure")
    except Exception:
        pass


def test_fetch_redirect_loop_and_body_truncation():
    from apex.recon import fetch
    server, base = _serve(_handler({
        "/loop": (302, {"Location": "/loop"}, ""),
        "/big": (200, {}, "x" * 100_000),
        "/error": (500, {}, "e" * 100_000),
    }))
    try:
        status, _, _ = fetch(base + "/loop", timeout=5)
        assert status == 302  # redirect limit reached, surfaced as HTTPError
        status, _, body = fetch(base + "/big", timeout=5, max_bytes=1024)
        assert status == 200 and len(body) == 1024  # truncated at the cap
        status, _, body = fetch(base + "/error", timeout=5, max_bytes=2048)
        assert status == 500 and len(body) == 2048
    finally:
        server.shutdown(); server.server_close()


def test_build_context_spa_fallback_local_server():
    from apex.recon import build_context
    shell = "<!doctype html><html><body><div id=root></div></body></html>"
    server, base = _serve(_handler({}))  # replaced below: fallback handler

    class Spa(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            payload = shell.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server.shutdown(); server.server_close()
    server, base = _serve(Spa)
    try:
        context = build_context(base + "/", timeout=5, crawl_depth=0,
                                concurrency=1)
    finally:
        server.shutdown(); server.server_close()
    ids = {f.id for f in run_checks(context, max_workers=1)}
    assert "security-txt-missing" in ids
    assert not any(i.startswith("exposed/") for i in ids)
    assert "robots-sensitive-paths" not in ids
    assert context.crawl["max_response_bytes"] == 2_000_000


# --- resource limits / invalid config & rules ---------------------------------

def test_validate_max_response_bytes():
    from apex.recon import validate_max_response_bytes
    assert validate_max_response_bytes(1024) == 1024
    assert validate_max_response_bytes(20_000_000) == 20_000_000
    for bad in (0, 1023, 20_000_001, True, "1024", 1.5, None):
        try:
            validate_max_response_bytes(bad)
            raise AssertionError(f"accepted {bad!r}")
        except ValueError:
            pass


def test_config_max_response_bytes_and_invalid_values():
    from apex.config import ConfigError, parse_config_text
    assert parse_config_text("max_response_bytes = 4096") == {
        "max_response_bytes": 4096}
    for text in ("max_response_bytes = 10",
                 "max_response_bytes = 99999999",
                 "max_response_bytes = true",
                 "max_response_bytes = \"4096\"",
                 "unknown_key = 1",
                 "timeout = 0",
                 "concurrency = 65",
                 "delay = -1"):
        try:
            parse_config_text(text)
            raise AssertionError(f"accepted config: {text}")
        except ConfigError:
            pass


def test_rules_invalid_inputs_rejected():
    from apex.rules import RulesError, validate_rules

    def rule(**over):
        base = {"id": "r1", "title": "T", "severity": "low",
                "recommendation": "fix",
                "match": {"type": "content", "pattern": "DEBUG"}}
        base.update(over)
        return base

    bad_files = [
        {"rules": [rule(match={"type": "content", "pattern": "(a+)+$"})]},
        {"rules": [rule(match={"type": "content", "pattern": "([unclosed"})]},
        {"rules": [rule(match={"type": "bogus"})]},
        {"rules": [rule(), rule()]},  # duplicate id
        {"rules": [rule(severity="urgent")]},
        {"rules": [rule(id="Bad Id!")]},
        {"rules": []},
        {"rules": "not-a-list"},
        {"not_rules": []},
        ["not", "a", "dict"],
    ]
    for data in bad_files:
        try:
            validate_rules(data)
            raise AssertionError(f"accepted rules: {data!r}")
        except RulesError:
            pass


def test_cli_invalid_resource_limits_exit_2():
    import apex.cli as cli
    assert cli.main(["demo", "--max-response-bytes", "10"]) == 2
    assert cli.main(["demo", "--max-response-bytes", "99999999"]) == 2
    assert cli.main(["demo", "--timeout", "0"]) == 2
    assert cli.main(["demo", "--concurrency", "0"]) == 2
    assert cli.main(["demo", "--concurrency", "65"]) == 2
    assert cli.main(["demo", "--threads", "0"]) == 2


# --- benchmark ------------------------------------------------------------------

def test_benchmark_metrics_math_on_fake_cases():
    import cases as bench_cases
    import run_benchmarks
    fake = [
        {"name": "hit", "note": "", "make": lambda: bench_cases.clean_ctx(
            headers={}), "present": ["clickjacking"], "absent": ["plain-http"]},
        {"name": "miss", "note": "", "make": lambda: bench_cases.clean_ctx(),
         "present": ["clickjacking"], "absent": ["hdr-referrer-policy"]},
        {"name": "false-alarm", "note": "",
         "make": lambda: bench_cases.clean_ctx(headers={}),
         "present": [], "absent": ["clickjacking"]},
    ]
    report = run_benchmarks.run_all(fake)
    m = report["metrics"]
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 1, 1, 2)
    assert m["precision"] == 0.5 and m["recall"] == 0.5
    assert m["cases"] == 3 and m["assertions"] == 5


def test_benchmark_case_set_covers_known_fp_fn_patterns():
    import cases as bench_cases
    names = {c["name"] for c in bench_cases.CASES}
    # Famous false-positive shapes and honest false negatives must stay in.
    for required in ("server-spa-fallback", "server-healthy",
                     "server-vulnerable", "security-txt-missing",
                     "cors-public-api-wildcard", "cors-allowlisted-origin",
                     "secret-aws-docs-example", "csrf-header-token",
                     "redirect-internal-param", "weak-csp-present",
                     "secret-split-concatenation", "server-cors-api-only"):
        assert required in names, required
    assert len(bench_cases.CASES) >= 60
    for c in bench_cases.CASES:
        assert c["note"] and (c["present"] or c["absent"])
        assert not set(c["present"]) & set(c["absent"])


def test_benchmark_spa_case_scores_as_labeled():
    import cases as bench_cases
    import run_benchmarks
    spa = next(c for c in bench_cases.CASES if c["name"] == "server-spa-fallback")
    result = run_benchmarks.run_case(spa)
    assert result["fp"] == [] and result["fn"] == []
    assert "security-txt-missing" in result["tp"]
