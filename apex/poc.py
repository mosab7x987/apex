"""Proof-of-concept draft generation. All interpolated values are escaped."""
import html
from urllib.parse import urljoin

def csrf_poc(form, target):
    action = html.escape(urljoin(target or "", form.get("action", "")), quote=True)
    method = form.get("method", "post").lower()
    if method not in ("get", "post"):
        method = "post"
    fields = "".join(
        '<input type="hidden" name="{}" value="attacker-controlled">'.format(
            html.escape(str(f), quote=True))
        for f in form.get("fields", []))
    return f'''<!doctype html><html><body>
<!-- APEX CSRF PoC draft - authorized testing only. Review before use. -->
<form action="{action}" method="{method}">
{fields}<input type="submit" value="Submit">
</form><script>document.forms[0].submit()</script></body></html>'''

def hackerone_report(finding):
    return f"""# {finding.title}

**Severity:** {finding.severity}  
**Confidence:** {getattr(finding,"confidence","needs-review")} — {getattr(finding,"confidence_reason","")}  
**Module:** {finding.module}  
**Target:** {finding.target}

## Summary
APEX identified: {finding.title}. This is a draft generated from automated
checks; verify it manually before submitting anywhere.

## Evidence
```
{finding.evidence}
```

## Impact
See attack-chain correlation in the APEX report for combined impact.

## Recommendation
{finding.recommendation}

## Steps to reproduce
1. Visit the target as an authenticated user (authorized test account).
2. Observe the evidence above.
3. For CSRF findings, host the generated HTML PoC draft and visit it while authenticated.
"""

def chain_report(chain, target):
    return f"# Attack chain: {chain['name']}\n\n**Severity:** {chain['severity']}  \n**Priority:** {chain['priority']}/100  \n**Target:** {target}\n\n## Impact\n{chain['impact']}\n"
