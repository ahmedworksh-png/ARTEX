"""Log-safe PostgreSQL DSN and URL redaction.

The implementation deliberately fails closed for malformed PostgreSQL URLs and
ambiguous split user-info passwords. It also understands libpq keyword DSNs and
secret query/fragment names, rather than relying on a single password= regex.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, quote, unquote_plus, urlencode, urlsplit, urlunsplit

_KEYWORD_PASSWORD = re.compile(r"(?i)\b((?:ssl|pg)?password|passwd|auth)\s*=\s*")
_SECRET_NAMES = {
    "auth", "token", "apikey", "secret", "passwd", "api_key", "api-key",
    "password", "id_token", "auth_token", "auth-token", "pgpassword",
    "sslpassword", "access_token", "access-token", "refresh_token",
    "client_secret", "client-secret",
}
_PERCENT_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")


def _secret_param(key: str) -> bool:
    return key.lower() in _SECRET_NAMES


def _valid_percent_escapes(value: str) -> bool:
    return _PERCENT_ESCAPE.search(value) is None


def _redact_params(raw: str) -> tuple[str, bool]:
    """Mask secret values in an escaped k=v list, preserving & and ; delimiters."""
    output: list[str] = []
    matched = False
    start = 0
    for index in range(len(raw) + 1):
        if index < len(raw) and raw[index] not in "&;":
            continue
        pair = raw[start:index]
        key = pair.split("=", 1)[0]
        invalid = not _valid_percent_escapes(key)
        try:
            decoded_key = unquote_plus(key, encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, ValueError):
            decoded_key = ""
            invalid = True
        if invalid or _secret_param(decoded_key):
            output.append(key + "=****")
            matched = True
        else:
            output.append(pair)
        if index < len(raw):
            output.append(raw[index])
        start = index + 1
    return "".join(output), matched


def redact_params(raw: str) -> str:
    return _redact_params(raw)[0]


def _redact_fragment(query_has_secret: bool, fragment: str) -> str:
    if query_has_secret:
        return "****"
    return redact_params(fragment)


def _redact_keyword_passwords(value: str) -> str:
    cursor = 0
    output: list[str] = []
    while True:
        match = _KEYWORD_PASSWORD.search(value, cursor)
        if match is None:
            output.append(value[cursor:])
            return "".join(output)
        output.append(value[cursor:match.start()])
        key = match.group(1).lower()
        output.append(key + "=****")
        index = match.end()
        quote_char = value[index] if index < len(value) and value[index] in "'\"" else ""
        if quote_char:
            index += 1
        while index < len(value):
            char = value[index]
            if char == "\\":
                index += 1
                if index < len(value):
                    index += 1
                continue
            if quote_char:
                index += 1
                if char == quote_char:
                    break
            else:
                if char in " \t\r\n\v\f":
                    break
                index += 1
        cursor = index


def _split_authority(raw: str) -> tuple[str, int, int] | None:
    """Return (scheme, scheme_end, authority_end) for text containing ://."""
    marker = raw.find("://")
    if marker < 0:
        return None
    scheme = raw[:marker]
    authority_start = marker + 3
    relative_end = re.search(r"[/?#]", raw[authority_start:])
    authority_end = authority_start + relative_end.start() if relative_end else len(raw)
    return scheme, marker, authority_end


def _redact_malformed_url(value: str) -> str:
    parts = _split_authority(value)
    if parts is None:
        return _redact_keyword_passwords(value)
    scheme, marker, authority_end = parts
    authority_start = marker + 3
    tail = value[authority_end:]
    if "@" in tail:
        return _redact_keyword_passwords(value[:marker].strip() + "://[redacted]")

    authority = value[authority_start:authority_end]
    user_at = authority.rfind("@")
    prefix = value[:authority_start]
    if user_at >= 0:
        userinfo = authority[:user_at]
        host_suffix = authority[user_at:]
        if ":" in userinfo:
            username, _password = userinfo.split(":", 1)
            username = unquote_plus(username)
            safe_user = quote(username, safe="")
            prefix += safe_user + ":%2A%2A%2A%2A" + host_suffix
        else:
            prefix += "%2A%2A%2A%2A" + host_suffix
    else:
        prefix += authority

    before_fragment, sep_fragment, fragment = tail.partition("#")
    base, sep_query, query = before_fragment.partition("?")
    output = [prefix, base]
    query_has_secret = False
    if sep_query:
        redacted, query_has_secret = _redact_params(query)
        output.extend(("?", redacted))
    if sep_fragment:
        output.extend(("#", _redact_fragment(query_has_secret, fragment)))
    return _redact_keyword_passwords("".join(output))


def redact(value: str) -> str:
    """Return a log-safe view of a DSN or URL; malformed PostgreSQL URLs fail closed."""
    if not value:
        return value
    if not _valid_percent_escapes(value):
        stripped = value.strip()
        if stripped[:len("postgres://")].lower() == "postgres://" or stripped[:len("postgresql://")].lower() == "postgresql://":
            return "postgres://[redacted]"
        return _redact_malformed_url(value)
    try:
        parsed = urlsplit(value)
    except ValueError:
        stripped = value.strip()
        if stripped[:len("postgres://")].lower() == "postgres://" or stripped[:len("postgresql://")].lower() == "postgresql://":
            return "postgres://[redacted]"
        return _redact_malformed_url(value)
    scheme = parsed.scheme
    if scheme:
        if not parsed.netloc:
            return f"{scheme}:[redacted]"
        if "@" in parsed.path or "@" in parsed.query or "@" in parsed.fragment:
            return f"{scheme}://[redacted]"
        try:
            _ = parsed.port
        except ValueError:
            if scheme.lower() in ("postgres", "postgresql"):
                return "postgres://[redacted]"
            return _redact_malformed_url(value)

        netloc = parsed.netloc
        if "@" in netloc:
            userinfo, hostpart = netloc.rsplit("@", 1)
            if ":" in userinfo:
                username, _password = userinfo.split(":", 1)
                username = quote(unquote_plus(username), safe="")
                netloc = f"{username}:%2A%2A%2A%2A@{hostpart}"
            elif userinfo:
                netloc = f"%2A%2A%2A%2A@{hostpart}"

        query_has_secret = False
        query = parsed.query
        if query:
            if not _valid_percent_escapes(query):
                return f"{scheme}://[redacted]"
            try:
                pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=False)
            except ValueError:
                return f"{scheme}://[redacted]"
            normalized: list[tuple[str, str]] = []
            seen: set[str] = set()
            for key, val in pairs:
                if _secret_param(key):
                    if key not in seen:
                        normalized.append((key, "****"))
                        seen.add(key)
                    query_has_secret = True
                else:
                    normalized.append((key, val))
            # Go's url.Values.Encode sorts keys and uses one masked value per secret key.
            if query_has_secret:
                normalized.sort(key=lambda pair: pair[0])
                query = urlencode(normalized, doseq=True)
            else:
                # The Go implementation preserves a benign RawQuery byte-for-byte;
                # only url.Values.Encode is used once a secret key needs masking.
                query = parsed.query

        fragment = parsed.fragment
        safe_fragment = _redact_fragment(query_has_secret, fragment) if fragment else ""
        return urlunsplit((scheme, netloc, parsed.path, query, safe_fragment))

    return _redact_malformed_url(value)
