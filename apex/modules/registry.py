from . import checks
CHECKS=[checks.check_headers,checks.check_cookies,checks.check_cors,checks.check_exposed,checks.check_csrf,
checks.check_js_secrets,checks.check_open_redirect,checks.check_dir_listing,checks.check_tls,checks.check_mixed,
checks.check_security_txt,checks.check_robots,checks.check_sri,checks.check_endpoints,checks.check_tech]
def run_checks(ctx):
    out=[]
    for fn in CHECKS:
        try: out.extend(fn(ctx))
        except Exception as e: print(f"[!] check {fn.__name__} failed: {e}")
    return out
