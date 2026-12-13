"""Optional TOML config file (v1.5.0): shared defaults for common options.

Loaded only when explicitly named with --config (never auto-discovered, so
a stray apex.toml in the working directory cannot silently change a scan).
Command-line options always override config values. Validation is strict:
unknown keys, wrong types and out-of-range values are errors, and secrets
or the authorization guard can never come from a file — cookie/auth options
and i_am_authorized are rejected here on purpose (see
examples/apex.example.toml).

Parsing uses tomllib (Python 3.11+). On Python 3.10 a small built-in
parser accepts exactly the documented flat subset (key = string / integer /
float / boolean / array-of-strings, # comments) and rejects everything
else; the same strict schema validation runs either way.
"""
import re

from .report import SEV_ORDER

MAX_FILE_BYTES = 65536

# key -> (kind, low, high) ; kind: int, number, bool, str, strlist, severity
SCHEMA = {
    "threads": ("int", 1, 64),
    "concurrency": ("int", 1, 64),
    "timeout": ("int", 1, 300),
    "max_response_bytes": ("int", 1024, 20000000),
    "delay": ("number", 0, 60),
    "crawl_depth": ("int", 0, 3),
    "max_pages": ("int", 1, 100),
    "fail_on": ("severity", None, None),
    "ai": ("bool", None, None),
    "no_sitemap": ("bool", None, None),
    "include": ("strlist", None, None),
    "exclude": ("strlist", None, None),
    "json": ("str", None, None),
    "html": ("str", None, None),
    "sarif": ("str", None, None),
    "poc_dir": ("str", None, None),
    "rules": ("str", None, None),
}
_FORBIDDEN = {
    "cookie": "secrets never belong in a config file; use --auth-profile/--auth-env",
    "auth_profile": "credentials stay explicit per run; use --auth-profile",
    "auth_env": "credentials stay explicit per run; use --auth-env",
    "i_am_authorized": "authorization must be given explicitly on every run",
    "target": "the target is always named on the command line",
    "diff": "the previous-report path is per-run; use --diff",
    "config": "config files cannot include other config files",
}


class ConfigError(ValueError):
    """Invalid config file. Messages never contain file content values."""


def validate_config(data):
    """Validate a parsed TOML mapping; return normalized {key: value}."""
    if not isinstance(data, dict):
        raise ConfigError("config: file must contain flat key = value pairs")
    out = {}
    for key, value in data.items():
        if key in _FORBIDDEN:
            raise ConfigError(f"config: {key} is not allowed in a config file "
                              f"({_FORBIDDEN[key]})")
        if key not in SCHEMA:
            raise ConfigError(f"config: unknown key {key!r} "
                              "(allowed: " + ", ".join(sorted(SCHEMA)) + ")")
        kind, low, high = SCHEMA[key]
        if kind == "bool":
            if not isinstance(value, bool):
                raise ConfigError(f"config: {key} must be true or false")
        elif kind == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ConfigError(f"config: {key} must be an integer")
            if not low <= value <= high:
                raise ConfigError(f"config: {key} must be between {low} and {high}")
        elif kind == "number":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ConfigError(f"config: {key} must be a number")
            value = float(value)
            if not low <= value <= high:
                raise ConfigError(f"config: {key} must be between {low} and {high}")
        elif kind == "severity":
            if value not in SEV_ORDER:
                raise ConfigError(f"config: {key} must be one of " + ", ".join(SEV_ORDER))
        elif kind == "str":
            if not isinstance(value, str) or not value.strip() or len(value) > 1024:
                raise ConfigError(f"config: {key} must be a non-empty string")
        elif kind == "strlist":
            if (not isinstance(value, list) or len(value) > 50
                    or any(not isinstance(v, str) or not v.strip() for v in value)):
                raise ConfigError(f"config: {key} must be an array of non-empty strings")
            value = list(value)
        out[key] = value
    return out


def _parse_toml_subset(text):
    """Flat-subset TOML parser for Python 3.10 (no tomllib). Supports
    key = "string" | 'string' | integer | float | true/false |
    ["a", "b"] and # comments. Anything else is a ConfigError."""
    data = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*(.+)$", line)
        if not m:
            raise ConfigError(f"config: line {lineno}: expected key = value "
                              "(tables and dotted keys are not supported)")
        key, raw_value = m.group(1), m.group(2).strip()
        if key in data:
            raise ConfigError(f"config: line {lineno}: duplicate key {key}")
        data[key] = _parse_value(raw_value, lineno)
    return data


def _strip_comment(value):
    in_str = None
    for i, ch in enumerate(value):
        if in_str:
            if ch == in_str and value[i - 1] != "\\":
                in_str = None
        elif ch in "\"'":
            in_str = ch
        elif ch == "#":
            return value[:i].rstrip()
    return value


def _parse_value(raw, lineno):
    value = _strip_comment(raw).strip()
    if value in ("true", "false"):
        return value == "true"
    if re.fullmatch(r"[+-]?\d+", value):
        return int(value)
    if re.fullmatch(r"[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?", value):
        return float(value)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        body = value[1:-1]
        if value[0] == "'":
            if "'" in body:
                raise ConfigError(f"config: line {lineno}: invalid string")
            return body
        try:
            import json
            return json.loads(value)  # TOML basic strings ~ JSON strings
        except ValueError:
            raise ConfigError(f"config: line {lineno}: invalid string")
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        items = []
        for part in re.findall(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'', inner):
            items.append(_parse_value(part, lineno))
        # Reject arrays containing anything but quoted strings.
        residue = re.sub(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'', "", inner)
        if residue.replace(",", "").strip():
            raise ConfigError(f"config: line {lineno}: arrays may contain only strings")
        return items
    raise ConfigError(f"config: line {lineno}: unsupported value "
                      "(use a string, number, boolean or array of strings)")


def parse_config_text(text):
    """Parse TOML text (tomllib when available) and validate the schema."""
    try:
        import tomllib
    except ImportError:  # Python 3.10
        return validate_config(_parse_toml_subset(text))
    try:
        data = tomllib.loads(text)
    except ValueError:
        raise ConfigError("config: file is not valid TOML")
    return validate_config(data)


def load_config(path):
    """Load and validate a TOML config file. Raises ConfigError."""
    try:
        with open(path, "rb") as fh:
            blob = fh.read(MAX_FILE_BYTES + 1)
    except OSError as e:
        raise ConfigError(f"config: cannot read {path}: {e.strerror or 'error'}")
    if len(blob) > MAX_FILE_BYTES:
        raise ConfigError(f"config: {path} is too large (max {MAX_FILE_BYTES} bytes)")
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError(f"config: {path} is not valid UTF-8 TOML")
    try:
        return parse_config_text(text)
    except ConfigError as e:
        raise ConfigError(f"{e} (in {path})")
