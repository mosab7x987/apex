"""Authenticated-scan profiles (v1.4.0).

Credentials come from a local JSON file and/or environment variables and are
sent only to the target origin: the redirect handler in recon strips the
Cookie and every profile header on cross-origin redirects. Secret values are
never printed: AuthProfile.__repr__ is redacted, validation errors never echo
values, and redact_secrets() scrubs reports/logs before they are emitted.

File format (keep it out of git; see .gitignore):
    {"cookie": "session=...; csrftoken=...",
     "headers": {"Authorization": "Bearer ...", "X-Api-Key": "..."}}
or  {"cookies": {"session": "..."}, "headers": {...}}

Environment:
    APEX_AUTH_COOKIE   cookie string
    APEX_AUTH_HEADERS  JSON object of header name -> value
Environment values merge over file values (same header name: env wins).
"""
import json
import os
import re
import urllib.parse

MAX_HEADERS = 20
MAX_VALUE_LEN = 8192
_HEADER_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
# Headers a profile must not override: hop-by-hop / framing headers would
# break the request or smuggle a second request line.
_FORBIDDEN = {"host", "content-length", "transfer-encoding", "connection",
              "te", "trailer", "upgrade", "proxy-authorization"}


class AuthProfileError(ValueError):
    """Invalid auth profile. Messages never contain secret values."""


class AuthProfile:
    __slots__ = ("headers", "cookie", "source")

    def __init__(self, headers=None, cookie=None, source=""):
        self.headers = dict(headers or {})
        self.cookie = cookie or None
        self.source = source

    def __repr__(self):
        names = ", ".join(sorted(self.headers)) or "-"
        return (f"AuthProfile(source={self.source!r}, headers=[{names}], "
                f"cookie={'set' if self.cookie else 'unset'})")

    def secret_values(self):
        """Every value that must never appear in output."""
        values = [v for v in self.headers.values() if v]
        # Also scrub the credential part alone: a server reflecting just the
        # token (without "Bearer ") must not leak it either.
        for value in list(values):
            for token in re.split(r"[\s;,]+", value):
                token = token.strip("\"'")
                if token.lower() in ("bearer", "basic", "token", "digest"):
                    continue
                values.append(token)
                if "=" in token:
                    values.append(token.split("=", 1)[1])
        if self.cookie:
            values.append(self.cookie)
            for part in self.cookie.split(";"):
                if "=" in part:
                    values.append(part.split("=", 1)[1].strip())
        # Longest first so a full cookie is scrubbed before its parts.
        return sorted({v for v in values if len(v) >= 4}, key=len, reverse=True)

    def header_names(self):
        names = {k.lower() for k in self.headers}
        if self.cookie:
            names.add("cookie")
        return names


def _check_value(kind, value):
    if not isinstance(value, str) or not value.strip():
        raise AuthProfileError(f"auth profile: {kind} must be a non-empty string")
    if len(value) > MAX_VALUE_LEN:
        raise AuthProfileError(f"auth profile: {kind} is too long (max {MAX_VALUE_LEN} chars)")
    if "\r" in value or "\n" in value or "\x00" in value:
        raise AuthProfileError(f"auth profile: {kind} contains control characters")
    return value.strip()


def _validate_headers(raw, origin):
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise AuthProfileError(f"auth profile: {origin} headers must be a JSON object")
    if len(raw) > MAX_HEADERS:
        raise AuthProfileError(f"auth profile: too many headers (max {MAX_HEADERS})")
    out = {}
    for name, value in raw.items():
        if not isinstance(name, str) or not _HEADER_NAME.match(name):
            raise AuthProfileError("auth profile: invalid header name")
        if name.lower() in _FORBIDDEN:
            raise AuthProfileError(f"auth profile: header {name} is not allowed")
        if name.lower() == "cookie":
            raise AuthProfileError("auth profile: put cookies in the cookie/cookies field, not headers")
        # Case-insensitive dedupe: later spelling wins.
        for existing in [k for k in out if k.lower() == name.lower()]:
            del out[existing]
        out[name] = _check_value(f"header {name}", value)
    return out


def _validate_cookie(raw):
    if raw is None:
        return None
    if isinstance(raw, dict):
        if not raw:
            return None
        parts = []
        for name, value in raw.items():
            if not isinstance(name, str) or not re.match(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$", name):
                raise AuthProfileError("auth profile: invalid cookie name")
            parts.append(f"{name}={_check_value('cookie value', value)}")
        return "; ".join(parts)
    return _check_value("cookie", raw)


def _from_mapping(data, origin):
    if not isinstance(data, dict):
        raise AuthProfileError(f"auth profile: {origin} must be a JSON object")
    unknown = set(data) - {"cookie", "cookies", "headers"}
    if unknown:
        raise AuthProfileError(
            "auth profile: unknown field(s): " + ", ".join(sorted(str(u) for u in unknown)))
    if "cookie" in data and "cookies" in data:
        raise AuthProfileError("auth profile: use cookie or cookies, not both")
    cookie = _validate_cookie(data.get("cookie", data.get("cookies")))
    return _validate_headers(data.get("headers"), origin), cookie


def load_auth_profile(path=None, use_env=False, environ=None):
    """Load a profile from a JSON file and/or APEX_AUTH_* env vars.

    Returns None when nothing was requested/found. Raises AuthProfileError
    with secret-free messages on invalid input."""
    environ = os.environ if environ is None else environ
    headers, cookie, sources = {}, None, []
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read(65536)
        except OSError as e:
            raise AuthProfileError(f"auth profile: cannot read {path}: {e.strerror or 'error'}")
        try:
            data = json.loads(text)
        except ValueError:
            raise AuthProfileError(f"auth profile: {path} is not valid JSON")
        headers, cookie = _from_mapping(data, "file")
        sources.append("file")
    if use_env or path:
        env_headers_raw = environ.get("APEX_AUTH_HEADERS")
        if env_headers_raw:
            try:
                env_data = json.loads(env_headers_raw)
            except ValueError:
                raise AuthProfileError("auth profile: APEX_AUTH_HEADERS is not valid JSON")
            env_headers = _validate_headers(env_data, "env")
            for name, value in env_headers.items():
                for existing in [k for k in headers if k.lower() == name.lower()]:
                    del headers[existing]
                headers[name] = value
            sources.append("env-headers")
        env_cookie = environ.get("APEX_AUTH_COOKIE")
        if env_cookie:
            cookie = _validate_cookie(env_cookie)
            sources.append("env-cookie")
    if not headers and not cookie:
        if path or use_env:
            raise AuthProfileError(
                "auth profile: no cookie or headers found "
                "(file fields cookie/cookies/headers, or APEX_AUTH_COOKIE/APEX_AUTH_HEADERS)")
        return None
    return AuthProfile(headers, cookie, "+".join(sources))


def redact_secrets(text, secrets):
    """Replace every secret occurrence (raw and URL-encoded) with [redacted]."""
    out = str(text if text is not None else "")
    for secret in secrets or []:
        if not secret:
            continue
        out = out.replace(secret, "[redacted]")
        encoded = urllib.parse.quote(secret, safe="")
        if encoded != secret:
            out = out.replace(encoded, "[redacted]")
    return out


def scrub(obj, secrets):
    """Deep-copy a report structure with secrets scrubbed from every string."""
    if not secrets:
        return obj
    if isinstance(obj, str):
        return redact_secrets(obj, secrets)
    if isinstance(obj, dict):
        return {k: scrub(v, secrets) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub(v, secrets) for v in obj]
    return obj
