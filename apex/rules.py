"""Custom check rules from a local JSON file (v1.5.0).

Rules are data, never code: the file is parsed with json and matched with
re; nothing in it is executed, imported or evaluated. Validation is strict
(unknown keys, wrong types, duplicate ids and uncompilable or
catastrophic-backtracking-shaped patterns are rejected before any scan),
and error messages never echo file content.

Format (see examples/rules.example.json):
    {"rules": [
      {"id": "debug-flag", "title": "Debug flag in page",
       "severity": "medium", "recommendation": "Remove debug output.",
       "match": {"type": "content", "pattern": "DEBUG\\s*=\\s*true",
                 "where": "body+js", "ignore_case": true}},
      {"id": "no-x-robots", "title": "X-Robots-Tag missing",
       "severity": "info", "recommendation": "Consider X-Robots-Tag.",
       "match": {"type": "header_missing", "name": "X-Robots-Tag"}},
      {"id": "legacy-server", "title": "Legacy Server banner",
       "severity": "low", "recommendation": "Upgrade the server.",
       "match": {"type": "header", "name": "Server",
                 "pattern": "Apache/2\\.2"}}
    ]}

Match types:
  content         regex over the page body and/or same-origin JS bodies
                  ("where": "body" | "js" | "body+js", default "body+js")
  header          response header present, optionally matching "pattern"
  header_missing  response header absent
"ignore_case" (bool, default false) applies to content/header patterns.

Findings use module "custom-rules" and id "custom/<id>", so they flow
through terminal/JSON/HTML/SARIF reports, --fail-on and --diff exactly
like built-in findings. Evidence is redacted (first 6 chars + length for
content matches; sanitized value for headers), never the raw match.
"""
import json
import re

from .models import Finding
from .report import SEV_ORDER, _sanitize

MAX_RULES = 100
MAX_FILE_BYTES = 262144
MAX_PATTERN_LEN = 500
MAX_SEARCH_CHARS = 200000
MAX_SOURCES = 20

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
# Heuristic ReDoS guard: a quantified group that itself contains a
# quantifier, e.g. (\w+)+ or (a*)* — the classic catastrophic shape.
_NESTED_QUANTIFIER = re.compile(r"\([^()]*[+*][^()]*\)\s*(?:[+*]|\{\d)")
_RULE_KEYS = {"id", "title", "severity", "recommendation", "match"}
_MATCH_KEYS = {
    "content": {"type", "pattern", "where", "ignore_case"},
    "header": {"type", "name", "pattern", "ignore_case"},
    "header_missing": {"type", "name"},
}


class RulesError(ValueError):
    """Invalid rules file. Messages never contain file content."""


def _text(rule_id, field, value, limit):
    if not isinstance(value, str) or not value.strip():
        raise RulesError(f"rules: rule {rule_id}: {field} must be a non-empty string")
    if len(value) > limit:
        raise RulesError(f"rules: rule {rule_id}: {field} is too long (max {limit} chars)")
    return value.strip()


def _compile(rule_id, pattern, ignore_case):
    if not isinstance(pattern, str) or not pattern:
        raise RulesError(f"rules: rule {rule_id}: pattern must be a non-empty string")
    if len(pattern) > MAX_PATTERN_LEN:
        raise RulesError(f"rules: rule {rule_id}: pattern is too long (max {MAX_PATTERN_LEN} chars)")
    if _NESTED_QUANTIFIER.search(pattern):
        raise RulesError(f"rules: rule {rule_id}: pattern has nested quantifiers "
                         "(catastrophic-backtracking risk); simplify it")
    try:
        return re.compile(pattern, re.IGNORECASE if ignore_case else 0)
    except re.error:
        raise RulesError(f"rules: rule {rule_id}: pattern is not a valid regex")


def _validate_match(rule_id, match):
    if not isinstance(match, dict):
        raise RulesError(f"rules: rule {rule_id}: match must be an object")
    kind = match.get("type")
    if kind not in _MATCH_KEYS:
        raise RulesError(f"rules: rule {rule_id}: match.type must be one of "
                         + ", ".join(sorted(_MATCH_KEYS)))
    unknown = set(match) - _MATCH_KEYS[kind]
    if unknown:
        raise RulesError(f"rules: rule {rule_id}: unknown match field(s): "
                         + ", ".join(sorted(str(u) for u in unknown)))
    ignore_case = match.get("ignore_case", False)
    if not isinstance(ignore_case, bool):
        raise RulesError(f"rules: rule {rule_id}: ignore_case must be true or false")
    out = {"type": kind, "ignore_case": ignore_case}
    if kind == "content":
        if "pattern" not in match:
            raise RulesError(f"rules: rule {rule_id}: content match needs a pattern")
        where = match.get("where", "body+js")
        if where not in ("body", "js", "body+js"):
            raise RulesError(f"rules: rule {rule_id}: where must be body, js or body+js")
        out["where"] = where
        out["regex"] = _compile(rule_id, match["pattern"], ignore_case)
    else:
        name = match.get("name")
        if not isinstance(name, str) or not _HEADER_NAME_RE.match(name):
            raise RulesError(f"rules: rule {rule_id}: invalid header name")
        out["name"] = name
        if kind == "header" and "pattern" in match:
            out["regex"] = _compile(rule_id, match["pattern"], ignore_case)
    return out


def validate_rules(data):
    """Validate parsed JSON; return a list of normalized rule dicts."""
    if not isinstance(data, dict) or set(data) != {"rules"}:
        raise RulesError('rules: file must be a JSON object with a single "rules" list')
    raw = data["rules"]
    if not isinstance(raw, list) or not raw:
        raise RulesError("rules: rules must be a non-empty list")
    if len(raw) > MAX_RULES:
        raise RulesError(f"rules: too many rules (max {MAX_RULES})")
    rules, seen = [], set()
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            raise RulesError(f"rules: rule #{i + 1} must be an object")
        unknown = set(item) - _RULE_KEYS
        if unknown:
            raise RulesError(f"rules: rule #{i + 1}: unknown field(s): "
                             + ", ".join(sorted(str(u) for u in unknown)))
        missing = _RULE_KEYS - set(item)
        if missing:
            raise RulesError(f"rules: rule #{i + 1}: missing field(s): "
                             + ", ".join(sorted(missing)))
        rule_id = item["id"]
        if not isinstance(rule_id, str) or not _ID_RE.match(rule_id):
            raise RulesError(f"rules: rule #{i + 1}: id must match [a-z0-9][a-z0-9._-]{{0,63}}")
        if rule_id in seen:
            raise RulesError(f"rules: duplicate rule id {rule_id}")
        seen.add(rule_id)
        severity = item["severity"]
        if severity not in SEV_ORDER:
            raise RulesError(f"rules: rule {rule_id}: severity must be one of "
                             + ", ".join(SEV_ORDER))
        rules.append({
            "id": rule_id,
            "title": _text(rule_id, "title", item["title"], 200),
            "severity": severity,
            "recommendation": _text(rule_id, "recommendation", item["recommendation"], 500),
            "match": _validate_match(rule_id, item["match"]),
        })
    return rules


def load_rules(path):
    """Load and validate a rules JSON file. Raises RulesError."""
    try:
        with open(path, "rb") as fh:
            blob = fh.read(MAX_FILE_BYTES + 1)
    except OSError as e:
        raise RulesError(f"rules: cannot read {path}: {e.strerror or 'error'}")
    if len(blob) > MAX_FILE_BYTES:
        raise RulesError(f"rules: {path} is too large (max {MAX_FILE_BYTES} bytes)")
    try:
        data = json.loads(blob.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise RulesError(f"rules: {path} is not valid JSON")
    return validate_rules(data)


def _redact_match(text):
    return text[:6] + "****(len=%d)" % len(text) if len(text) > 6 else "****"


def check_custom_rules(ctx, rules):
    """Evaluate validated rules against the fetched context. One finding
    per rule (first matching source), so a rule cannot flood the report."""
    out = []
    headers = {k.lower(): v for k, v in (ctx.headers or {}).items()}
    for rule in rules or []:
        match = rule["match"]
        evidence = None
        if match["type"] == "header_missing":
            if match["name"].lower() not in headers:
                evidence = f"{match['name']} header absent"
        elif match["type"] == "header":
            value = headers.get(match["name"].lower())
            if value is not None and ("regex" not in match
                                      or match["regex"].search(value[:MAX_SEARCH_CHARS])):
                evidence = _sanitize(f"{match['name']}: {value}")
        else:  # content
            sources = []
            if match["where"] in ("body", "body+js") and ctx.body:
                sources.append((ctx.url, ctx.body))
            if match["where"] in ("js", "body+js"):
                sources.extend(list((ctx.js_bodies or {}).items())[:MAX_SOURCES])
            for src, body in sources:
                m = match["regex"].search((body or "")[:MAX_SEARCH_CHARS])
                if m:
                    evidence = f"{src}: {_redact_match(m.group(0))}"
                    break
        if evidence is not None:
            out.append(Finding("custom/" + rule["id"], rule["title"],
                               rule["severity"], "custom-rules", ctx.url,
                               evidence, rule["recommendation"]))
    return out


def rule_check(rules):
    """Adapt validated rules to the check-module callable shape."""
    def check(ctx):
        return check_custom_rules(ctx, rules)
    check.__name__ = "check_custom_rules"
    return check
