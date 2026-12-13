"""Check-module registry and runner (parallel since v1.5.0).

Checks are pure functions of the already-fetched TargetContext: they send
no requests, so running them concurrently cannot weaken the --delay gate,
the cross-origin credential stripping in recon.fetch(), or the
--i-am-authorized guard (all of those live on the network path, before any
check runs). Results are concatenated in registry order regardless of
completion order, so output is identical to a sequential run. A failing
check is isolated: it is reported and the remaining checks still run.
"""
from concurrent.futures import ThreadPoolExecutor

from . import checks

CHECKS = [checks.check_headers, checks.check_cookies, checks.check_cors,
          checks.check_exposed, checks.check_csrf, checks.check_js_secrets,
          checks.check_open_redirect, checks.check_dir_listing,
          checks.check_tls, checks.check_mixed, checks.check_security_txt,
          checks.check_robots, checks.check_sri, checks.check_endpoints,
          checks.check_tech]

MAX_CONCURRENCY = 64
DEFAULT_CONCURRENCY = 8


def validate_concurrency(value):
    """Return value as a valid worker count (1..64) or raise ValueError."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("--concurrency must be an integer")
    if not 1 <= value <= MAX_CONCURRENCY:
        raise ValueError(f"--concurrency must be between 1 and {MAX_CONCURRENCY}")
    return value


def run_checks(ctx, max_workers=DEFAULT_CONCURRENCY, extra=()):
    """Run every check module (plus optional extra callables, e.g. custom
    rules) with at most `max_workers` running at once. Findings keep
    registry order; extra checks run last, in the order given."""
    workers = validate_concurrency(max_workers)
    fns = list(CHECKS) + list(extra or ())

    def run_one(fn):
        try:
            return list(fn(ctx))
        except Exception as e:  # isolate: one bad check must not sink the scan
            print(f"[!] check {getattr(fn, '__name__', fn)} failed: {e}")
            return []

    if workers == 1 or len(fns) <= 1:
        results = [run_one(fn) for fn in fns]
    else:
        # executor.map preserves input order in its results.
        with ThreadPoolExecutor(max_workers=min(workers, len(fns))) as ex:
            results = list(ex.map(run_one, fns))
    out = []
    for part in results:
        out.extend(part)
    return out
