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
"""

from __future__ import annotations

__version__ = "0.1.6"

from typing import Iterable, Mapping, Optional

__all__ = ["Decision", "check", "LoopbackOnly"]

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]", "::1"})
SAFE_SITES = frozenset({"same-origin", "same-site", "none"})
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
JSON_CONTENT_TYPE = "application/json"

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


class Decision:
    """Outcome of a check: allowed, or refused with a reason for the log."""

    __slots__ = ("allowed", "status", "reason")

    def __init__(self, allowed: bool, status: int = 200, reason: str = "") -> None:
        self.allowed = allowed
        self.status = status
        self.reason = reason

    def __bool__(self) -> bool:
        return self.allowed

    def __eq__(self, other: object) -> bool:
        # Value semantics, because the only two interesting outcomes are the
        # module-level _ALLOW and "refused". Without this, ``check(...) ==
        # check(...)`` was False for two identical refusals, which made the
        # natural assertion in a test (and any dedup in a caller) silently
        # wrong.
        if not isinstance(other, Decision):
            return NotImplemented
        return (self.allowed, self.status, self.reason) == (
            other.allowed, other.status, other.reason)

    def __hash__(self) -> int:
        return hash((self.allowed, self.status, self.reason))

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Decision(allowed={self.allowed!r}, status={self.status!r}, reason={self.reason!r})"


_ALLOW = Decision(True)


def _host_port(host_header: str) -> str:
    host = host_header.strip().lower()
    if host.startswith("["):                 # [::1]:8080
        end = host.find("]")
        return host[: end + 1] if end != -1 else host
    return host.split(":", 1)[0]


def _origin_host(origin: str) -> str:
    """Host part of an ``Origin`` header value.

    ``Origin`` is a serialized origin — ``scheme://host[:port]`` — but browsers
    have shipped bare hosts, and a hostile page controls the string it sends.
    A value with no ``://`` is therefore read as a bare host rather than passed
    through whole, so ``Origin: 127.0.0.1`` cannot smuggle a path or a userinfo
    section past the loopback test.
    """
    value = origin.strip()
    if "://" in value:
        value = value.split("://", 1)[1]
    # Drop userinfo and any path/query/fragment: only the authority matters.
    value = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in value:
        value = value.rsplit("@", 1)[1]
    return _host_port(value)


def _normalise_origins(trusted_origins: Iterable[str]) -> frozenset:
    """Lower-case and de-slash the allow-list once per call.

    ``check`` used to rebuild this set inside the ``if origin:`` branch, i.e. on
    every request that carried an Origin. The common case is an empty allow-list,
    and that is answered without touching the iterable at all.
    """
    if not trusted_origins:
        return frozenset()
    return frozenset(o.strip().lower().rstrip("/") for o in trusted_origins)


def check(method: str,
          headers: Mapping[str, str],
          *,
          trusted_origins: Iterable[str] = (),
          require_json: bool = True,
          write: Optional[bool] = None) -> Decision:
    """Decide whether a request may touch the service.

    ``headers`` is case-insensitive in practice; pass the request headers as a
    plain mapping and the lookup below lower-cases both sides.

    ``write`` overrides the method-based guess: pass ``True`` from a GET handler
    that mutates state, so the write rules (Host and Content-Type) apply to it.
    """
    is_write = method.upper() in WRITE_METHODS if write is None else write
    lowered = {k.lower(): v for k, v in headers.items()}
    host = _host_port(lowered.get("host", ""))
    if not host:
        # No Host at all: HTTP/1.0, or something in the middle stripped it. A
        # browser always sends one, so a write without it is not a browser we
        # want to serve; a read is harmless and keeps old clients working.
        if is_write:
            return Decision(False, 403, "write without a Host header")
        return _ALLOW
    if host not in LOOPBACK_HOSTS:
        return Decision(False, 403, f"host not loopback: {_clip(lowered.get('host'))!r}")

    origin = lowered.get("origin", "")
    site = lowered.get("sec-fetch-site", "")
    if origin:
        # A page loaded from file:// (or a sandboxed frame) sends "null"; treat it
        # like any other stranger. Everything else only counts when it is loopback.
        if origin == "null":
            return Decision(False, 403, "opaque origin")
        if origin.rstrip("/") not in _normalise_origins(trusted_origins):
            origin_host = _origin_host(origin)
            if origin_host not in LOOPBACK_HOSTS:
                return Decision(False, 403, f"untrusted origin: {_clip(origin)!r}")
    elif site and site not in SAFE_SITES:
        # No Origin to judge by, so fall back to the coarse site relationship.
        # Browsers send Sec-Fetch-Site on every request they make; a cross-site
        # one without an Origin is a GET (subresource, image, navigation).
        return Decision(False, 403, f"cross-site request: sec-fetch-site={_clip(site)!r}")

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
    """

    trusted_origins: tuple[str, ...] = ()
    require_json: bool = True

    def guard(self, *, write: Optional[bool] = None) -> bool:
        method = getattr(self, "command", "GET")
        if write is None:
            write = method.upper() in WRITE_METHODS
        decision = check(method, self.headers, trusted_origins=self.trusted_origins,
                         require_json=self.require_json, write=write)
        if decision.allowed:
            return True
        self.send_response(decision.status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("X-Guard-Reason", decision.reason)
        # The body has a length, so say so: without Content-Length a keep-alive
        # connection has no way to know where the refusal ends, and the client
        # (or a proxy) waits for a response that will never be completed. Sending
        # it also lets us close the connection afterwards, which drops whatever
        # request body the refused POST was still uploading.
        self.send_header("Content-Length", str(len(decision.reason.encode("utf-8", "replace"))))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(decision.reason.encode("utf-8", "replace"))
            self.wfile.flush()
        except Exception:                    # peer already gone
            pass
        self.close_connection = True
        return False
