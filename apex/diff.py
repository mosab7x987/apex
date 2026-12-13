"""Report diffing (v1.4.0): compare a scan with a previous APEX JSON report.

Finding identity is (id, module, title, evidence) with whitespace normalized;
severity is excluded so a severity change shows as "remaining" plus a
severity-change note instead of a false new+fixed pair. The trade-off is
honest: if evidence text itself changes (e.g. an endpoint list grows), the
finding counts as fixed+new rather than remaining.
"""
import re
from collections import Counter, defaultdict

from .report import SEV_ORDER, _sanitize, ensure_confidence


class DiffError(ValueError):
    pass


def _key(finding):
    evidence = re.sub(r"\s+", " ", str(finding.get("evidence", ""))).strip()
    return (finding.get("id", ""), finding.get("module", ""),
            finding.get("title", ""), evidence)


def _findings_of(data, label):
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise DiffError(f"{label} report has no findings list (expected an APEX JSON report)")
    out = []
    for f in data["findings"]:
        if not isinstance(f, dict) or "id" not in f:
            raise DiffError(f"{label} report contains a malformed finding")
        out.append(f)
    return out


def _public(finding):
    """Sanitized copy safe to embed in output (no cookies/tokens/query secrets)."""
    # ensure_confidence backfills pre-v1.6.0 reports; confidence is not
    # part of finding identity (_key), so old-vs-new diffs still match.
    return {k: (_sanitize(v) if isinstance(v, str) else v)
            for k, v in ensure_confidence(finding).items()}


def diff_reports(previous, current):
    """Return {counts, new, fixed, remaining, severity_changes, targets...}.

    Duplicate findings (same identity twice) are matched as a multiset."""
    prev = _findings_of(previous, "previous")
    curr = _findings_of(current, "current")
    prev_by_key = defaultdict(list)
    for f in prev:
        prev_by_key[_key(f)].append(f)
    new, remaining, severity_changes = [], [], []
    for f in curr:
        bucket = prev_by_key.get(_key(f))
        if bucket:
            old = bucket.pop(0)
            remaining.append(_public(f))
            if old.get("severity") != f.get("severity"):
                severity_changes.append({
                    "id": f.get("id", ""), "title": _sanitize(f.get("title", "")),
                    "from": old.get("severity", ""), "to": f.get("severity", "")})
        else:
            new.append(_public(f))
    fixed = [_public(f) for bucket in prev_by_key.values() for f in bucket]

    def sort_key(f):
        sev = f.get("severity")
        return (SEV_ORDER.index(sev) if sev in SEV_ORDER else len(SEV_ORDER),
                f.get("module", ""), f.get("id", ""))
    for group in (new, fixed, remaining):
        group.sort(key=sort_key)
    return {
        "previous_target": _sanitize(previous.get("target", "")),
        "target": _sanitize(current.get("target", "")),
        "target_changed": previous.get("target") != current.get("target"),
        "counts": {"new": len(new), "fixed": len(fixed), "remaining": len(remaining)},
        "new": new, "fixed": fixed, "remaining": remaining,
        "severity_changes": severity_changes,
    }


def diff_terminal(diff):
    c = diff["counts"]
    lines = [f"APEX diff vs previous report: new={c['new']} fixed={c['fixed']} "
             f"remaining={c['remaining']}"]
    if diff.get("target_changed"):
        lines.append(f"  note: target changed ({diff['previous_target']} -> {diff['target']})")
    for label, group in (("NEW", diff["new"]), ("FIXED", diff["fixed"]),
                         ("REMAINING", diff["remaining"])):
        if not group:
            continue
        lines.append(f"== {label} ({len(group)}) ==")
        for f in group:
            lines.append(f"[{str(f.get('severity','')).upper():8}] "
                         f"{f.get('module',''):16} {f.get('title','')} — {f.get('evidence','')}")
    for change in diff.get("severity_changes", []):
        lines.append(f"  severity changed: {change['title']} "
                     f"{change['from']} -> {change['to']}")
    return "\n".join(lines)


def diff_has_new(diff, fail_on=None):
    """CI gate for --diff: True when a NEW finding is at/above fail_on,
    or (no fail_on given) when there is any new finding at all."""
    if not diff["new"]:
        return False
    if not fail_on:
        return True
    threshold = SEV_ORDER.index(fail_on)
    return any(f.get("severity") in SEV_ORDER
               and SEV_ORDER.index(f["severity"]) <= threshold
               for f in diff["new"])
