"""Reject cross-origin requests to a service that listens on loopback.

A local HTTP API has no login, because it is only reachable from your machine.
That reasoning is wrong: any web page you visit can send requests to
``http://127.0.0.1:<port>/`` — the browser will happily POST there, and the
service cannot tell the difference from a request its own UI made. Attackers
call it "drive-by localhost": the page probes a list of common ports and issues
``POST /api/quit``, ``/api/shutdown``, ``/api/export`` and so on.

The port is not secret (the attacker can scan), so the defence has to be a
header check the browser will not let the page forge:

* ``Host`` — the service only answers to loopback names, which stops DNS
  rebinding;
* ``Sec-Fetch-Site`` — ``cross-site`` is what another page's request looks like,
  and pages cannot set it;
* ``Origin`` — for requests that carry it, refuse anything that is not loopback;
* ``Content-Type`` — a cross-origin HTML form can only send urlencoded,
  multipart or text/plain. A service that demands ``application/json`` is not
  reachable that way, because that media type requires a CORS preflight.

No single check is sufficient on its own, which is why all four are here: older
browsers omit ``Sec-Fetch-*``, and ``Origin`` is missing from same-origin GETs.

``Origin`` wins when it is present. ``Sec-Fetch-Site`` describes the *site*
relationship, and a site is scheme plus registrable domain — the port is not part
of it. Your UI on ``http://localhost:5173`` talking to the service on
``http://127.0.0.1:8765`` is therefore ``cross-site`` (different host names) and
``http://127.0.0.1:3000`` talking to ``http://127.0.0.1:8765`` is ``same-site``,
while the ``Origin`` check judges both the same way. Checking ``Sec-Fetch-Site``
first would reject every origin you deliberately allow, so it is only consulted
for requests that carry no ``Origin`` at all.

Parsing is strict on purpose. A duplicated ``Host``/``Origin``/
``Sec-Fetch-Site``/``Content-Type`` header, a malformed authority (bad port,
junk after ``[::1]``), or an ``Origin`` with userinfo, a path, or a non-http(s)
scheme is refused rather than guessed at: if this library and whatever sits in
front of it disagree about which value won, the check is decoration.
"""

from __future__ import annotations

__version__ = "0.1.7"

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable, Mapping, Optional

__all__ = ["Decision", "check", "LoopbackOnly"]

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]"})
SAFE_SITES = frozenset({"same-origin", "same-site", "none"})
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
JSON_CONTENT_TYPE = "application/json"

#: Headers whose duplication is a refusal, not a coin flip. A browser cannot
#: send two of any of these; a proxy or framework that merges or forwards both
#: leaves "which one did the guard see?" to dict ordering.
_CRITICAL_HEADERS = frozenset({"host", "origin", "sec-fetch-site", "content-type"})

_METHOD_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HOST_CHARS = re.compile(r"^[a-z0-9.\-]+$")

#: Longest reason echoed back in ``X-Guard-Reason``. The value contains the
#: attacker's own header text; a cap keeps one request from producing a
#: multi-megabyte response header.
MAX_REASON = 200

#: Stand-in for anything that cannot go back out verbatim. The reason is written
#: with :meth:`BaseHTTPRequestHandler.send_header`, which encodes with latin-1 and
#: *strict*: a single ``…`` or a non-ASCII host in the echoed value raised
#: ``UnicodeEncodeError`` in the middle of the refusal, so the client got no
#: response at all and the connection hung until it timed out. ASCII-only output
#: is the fix; the cap and the control-character scrub both stay.
_NON_ASCII = "?"


@dataclass(frozen=True)
class Decision:
    """Outcome of a check: allowed, or refused with a reason for the log.

    Immutable, with value equality and hashing: the allow outcome is a shared
    module-level instance, so a caller mutating a returned ``Decision`` must
    not be able to rewrite every later allow (or corrupt a set it sits in).
    """

    allowed: bool
    status: int = 200
    reason: str = ""

    def __bool__(self) -> bool:
        return self.allowed


_ALLOW = Decision(True)


def _parse_authority(value: str) -> Optional[str]:
    """Strictly parse ``host[:port]`` / ``[ipv6][:port]``; return the host.

    ``None`` means malformed: empty host, a port that is not 1-65535, junk
    after the closing bracket, userinfo, or a bare (unbracketed) IPv6 literal.
    The old split-on-first-colon parse accepted ``127.0.0.1:evil``,
    ``[::1]@evil.example`` and ``:8080`` as loopback; a browser never sends
    those, but a guard that guesses is a guard a proxy can disagree with.
    """
    text = value.strip().lower()
    if not text or any(ch.isspace() or ord(ch) < 0x20 for ch in text):
        return None
    if any(ch in text for ch in "@/\\?#"):
        return None
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return None
        inside, rest = text[1:end], text[end + 1:]
        try:
            addr = ipaddress.ip_address(inside)
        except ValueError:
            return None
        if not isinstance(addr, ipaddress.IPv6Address):
            return None
        host = f"[{addr.compressed}]"
    else:
        if text.count(":") > 1:            # bare IPv6, or host:port:extra
            return None
        host, _, rest = text.partition(":")
        rest = f":{rest}" if rest or ":" in text else ""
        if not host or not _HOST_CHARS.match(host):
            return None
        if host.startswith((".", "-")) or host.endswith("-") or ".." in host:
            return None
    if rest:
        if not rest.startswith(":"):
            return None
        port = rest[1:]
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            return None
    return host


def _host_port(host_header: str) -> str:
    """Host part of a ``Host`` header, or ``""`` when malformed/missing."""
    return _parse_authority(host_header) or ""


def _origin_host(origin: str) -> Optional[str]:
    """Host part of a serialized ``Origin``, or ``None`` when malformed.

    A serialized origin is ``scheme://host[:port]`` and nothing else: no
    userinfo, no path/query/fragment, and the scheme is http or https. The
    one concession is a single trailing ``/`` (some clients send it) and a
    bare ``host[:port]`` with no scheme at all, which older browsers shipped
    and which is still judged by its host. Anything else is refused rather
    than trimmed into shape — trimming is how ``http://evil@127.0.0.1`` used
    to pass as loopback.
    """
    value = origin.strip()
    if "://" in value:
        scheme, _, rest = value.partition("://")
        if scheme.lower() not in ("http", "https"):
            return None
        if rest.endswith("/") and rest.count("/") == 1:
            rest = rest[:-1]
        if any(ch in rest for ch in "/?#@"):
            return None
        return _parse_authority(rest)
    if any(ch in value for ch in "/?#@"):
        return None
    return _parse_authority(value)


def _normalise_origin_value(value: str) -> str:
    """Canonical form for trusted-origin comparison, both sides alike.

    Strip, lower-case, drop trailing slashes, and drop a default port, so
    ``HTTPS://DEMO.EXAMPLE:443/`` and ``https://demo.example`` are the same
    entry whichever side of the comparison they arrive on. (Previously only
    the allow-list was lower-cased, so the README's "regardless of case"
    held in one direction only.)
    """
    text = value.strip().lower().rstrip("/")
    for scheme, port in (("https://", ":443"), ("http://", ":80")):
        if text.startswith(scheme) and text.endswith(port):
            text = text[: -len(port)]
            break
    return text


def _normalise_origins(trusted_origins: Iterable[str]) -> frozenset:
    """Validate and canonicalise the allow-list.

    A single string is the classic misconfiguration — it would iterate into
    one-character "origins" and silently never match — so it is a
    ``TypeError``, as is any non-string entry. Entries that are not a
    serialized origin (userinfo, path, non-http(s) scheme, bad authority)
    raise ``ValueError`` at configuration time instead of failing open or
    closed per-request.
    """
    if isinstance(trusted_origins, (str, bytes)):
        raise TypeError(
            "trusted_origins must be an iterable of origin strings, "
            f"not a single {type(trusted_origins).__name__}: "
            f"pass ({trusted_origins!r},) if you meant one origin")
    normalised = set()
    for entry in trusted_origins:
        if not isinstance(entry, str):
            raise TypeError(f"trusted_origins entries must be str, got {type(entry).__name__}")
        if _origin_host(entry) is None or "://" not in entry:
            raise ValueError(f"not a serialized origin: {entry!r}")
        normalised.add(_normalise_origin_value(entry))
    return frozenset(normalised)


def check(method: str,
          headers: Mapping[str, str],
          *,
          trusted_origins: Iterable[str] = (),
          require_json: bool = True,
          require_signal: bool = False,
          write: Optional[bool] = None) -> Decision:
    """Decide whether a request may touch the service.

    ``headers`` keys and values must be ``str``; lookup is case-insensitive.
    A mapping whose ``items()`` yields a critical header twice (as
    ``email.message.Message`` does for a request that really carried two
    ``Host`` lines) is refused rather than resolved last-wins.

    ``write`` overrides the method-based guess: pass ``True`` from a GET handler
    that mutates state, so the write rules (Host and Content-Type) apply to it.

    ``require_signal`` closes the fail-open gap: by default a write carrying
    neither ``Origin`` nor ``Sec-Fetch-Site`` is allowed (curl and other
    non-browser clients send neither, and with ``require_json`` on, a form
    post still cannot reach you). That default is wrong wherever the JSON
    check is off — uploads, state-changing GETs — because then *no* check
    distinguishes a drive-by request. Pass ``require_signal=True`` there:
    a write must then carry an ``Origin`` we accept or a safe
    ``Sec-Fetch-Site``, or it is refused.
    """
    if not isinstance(method, str):
        raise TypeError(f"method must be str, got {type(method).__name__}")
    method = method.strip().upper()
    if not _METHOD_TOKEN.match(method):
        return Decision(False, 403, f"malformed method: {_clip(method)!r}")
    trusted = _normalise_origins(trusted_origins)

    lowered: dict = {}
    try:
        items = headers.items()
    except AttributeError:
        raise TypeError("headers must be a mapping of str to str") from None
    for key, value in items:
        if not isinstance(key, str) or not isinstance(value, str):
            raise TypeError("headers must map str to str, got "
                            f"{type(key).__name__} to {type(value).__name__}")
        name = key.strip().lower()
        if name in lowered and name in _CRITICAL_HEADERS:
            return Decision(False, 403, f"duplicate {name} header")
        lowered.setdefault(name, value)

    is_write = method in WRITE_METHODS if write is None else write

    raw_host = lowered.get("host")
    if raw_host is None:
        # No Host at all: HTTP/1.0, or something in the middle stripped it. A
        # browser always sends one, so a write without it is not a browser we
        # want to serve. A read may proceed — but only through the remaining
        # checks below, not around them: an evil Origin does not become
        # harmless because the Host went missing.
        if is_write:
            return Decision(False, 403, "write without a Host header")
    else:
        host = _parse_authority(raw_host)
        if host is None:
            return Decision(False, 403, f"malformed Host header: {_clip(raw_host)!r}")
        if host not in LOOPBACK_HOSTS:
            return Decision(False, 403, f"host not loopback: {_clip(raw_host)!r}")

    origin = lowered.get("origin", "").strip()
    site = lowered.get("sec-fetch-site", "").strip().lower()
    if origin:
        # A page loaded from file:// (or a sandboxed frame) sends "null"; treat it
        # like any other stranger. Everything else only counts when it is loopback
        # or explicitly trusted, and malformed values count as neither.
        if origin == "null":
            return Decision(False, 403, "opaque origin")
        origin_host = _origin_host(origin)
        if origin_host is None:
            return Decision(False, 403, f"malformed origin: {_clip(origin)!r}")
        if (_normalise_origin_value(origin) not in trusted
                and origin_host not in LOOPBACK_HOSTS):
            return Decision(False, 403, f"untrusted origin: {_clip(origin)!r}")
    elif site:
        if site not in SAFE_SITES:
            # No Origin to judge by, so fall back to the coarse site
            # relationship. Browsers send Sec-Fetch-Site on every request
            # they make; a cross-site one without an Origin is a GET
            # (subresource, image, navigation).
            return Decision(False, 403, f"cross-site request: sec-fetch-site={_clip(site)!r}")
    elif require_signal and is_write:
        return Decision(False, 403,
                        "write without Origin or Sec-Fetch-Site (require_signal)")

    if require_json and is_write:
        ctype = lowered.get("content-type", "").split(";", 1)[0].strip().lower()
        if ctype != JSON_CONTENT_TYPE:
            return Decision(False, 415, f"write requires application/json, got {_clip(ctype)!r}")

    return _ALLOW


def _clip(value: object) -> str:
    """Shorten attacker-controlled text before it reaches a log line or header.

    Two things have to be true of the result: it must be short, and it must
    survive ``send_header``. That method encodes latin-1 strictly, so the
    original ``text[:MAX_REASON] + "…"`` raised ``UnicodeEncodeError`` for *every*
    refusal whose reason was longer than the cap — the ellipsis itself was the
    unencodable character. The client saw no response and the connection hung.
    A non-ASCII ``Origin`` (``http://中文.example``) did the same at any length.

    Control characters are scrubbed as well: the reason is logged, and a folded
    header line (``\\r\\n``) turns one log entry into two, the second of which the
    attacker wrote. Nothing outside printable ASCII is kept.
    """
    text = value if isinstance(value, str) else (
        value.decode("latin-1", "replace") if isinstance(value, (bytes, bytearray))
        else str(value))
    # Drop CR/LF first: truncating before scrubbing could leave a lone "\r" at
    # the cap boundary, and the scrub below would turn it into "?" — harmless,
    # but it hides the fact that the input was a header-injection attempt.
    text = text.replace("\r", "").replace("\n", "")
    if len(text) > MAX_REASON:
        text = text[:MAX_REASON] + "..."
    # Encode the *whole* result, not just the tail: the cap can cut in the middle
    # of a multi-byte character, and half of one is still unencodable.
    return "".join(
        ch if " " <= ch <= "~" else _NON_ASCII
        for ch in text
    )


class LoopbackOnly:
    """Mixin for :class:`http.server.BaseHTTPRequestHandler` subclasses.

    Subclass it first, then call :meth:`guard` at the top of ``do_GET`` and
    ``do_POST``::

        class Handler(LoopbackOnly, BaseHTTPRequestHandler):
            def do_POST(self):
                if not self.guard():
                    return
                ...

    When the request is refused, ``guard`` has already written the response.
    Set ``require_signal = True`` on handlers where ``require_json`` is off
    (uploads, state-changing GETs) so a write with no browser signal at all
    is refused instead of waved through.
    """

    trusted_origins: tuple[str, ...] = ()
    require_json: bool = True
    require_signal: bool = False

    def guard(self, *, write: Optional[bool] = None) -> bool:
        method = getattr(self, "command", "GET")
        if write is None:
            write = isinstance(method, str) and method.strip().upper() in WRITE_METHODS
        decision = check(method, self.headers, trusted_origins=self.trusted_origins,
                         require_json=self.require_json,
                         require_signal=self.require_signal, write=write)
        if decision.allowed:
            return True
        body = decision.reason.encode("utf-8", "replace")
        try:
            self.send_response(decision.status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Guard-Reason", decision.reason)
            # The body has a length, so say so: without Content-Length a
            # keep-alive connection has no way to know where the refusal
            # ends, and the client (or a proxy) waits for a response that
            # will never be completed. Sending it also lets us close the
            # connection afterwards, which drops whatever request body the
            # refused POST was still uploading. HEAD keeps the length a GET
            # would have had, but carries no body.
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if not (isinstance(method, str) and method.strip().upper() == "HEAD"):
                self.wfile.write(body)
                self.wfile.flush()
        except Exception:                    # peer already gone
            pass
        finally:
            self.close_connection = True
        return False
