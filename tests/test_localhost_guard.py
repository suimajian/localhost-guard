from __future__ import annotations

import http.client
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from localhost_guard import Decision, LoopbackOnly, check


def test_plain_loopback_get_is_allowed():
    assert check("GET", {"Host": "127.0.0.1:8080"}).allowed


def test_localhost_and_empty_host_allowed():
    assert check("GET", {"Host": "localhost:9"}).allowed
    assert check("GET", {}).allowed


def test_rebinding_host_is_rejected():
    d = check("GET", {"Host": "evil.example:8080"})
    assert not d.allowed and d.status == 403


def test_cross_site_post_is_rejected():
    d = check("POST", {"Host": "127.0.0.1:8080", "Sec-Fetch-Site": "cross-site",
                       "Content-Type": "application/json"})
    assert not d.allowed and "cross-site" in d.reason


def test_same_origin_post_with_json_is_allowed():
    d = check("POST", {"Host": "127.0.0.1:8080", "Sec-Fetch-Site": "same-origin",
                       "Content-Type": "application/json"})
    assert d.allowed


def test_foreign_origin_is_rejected():
    d = check("POST", {"Host": "127.0.0.1:8080", "Origin": "https://evil.example",
                       "Content-Type": "application/json"})
    assert not d.allowed and d.status == 403


def test_loopback_origin_allowed_and_trusted_origin_can_be_added():
    assert check("POST", {"Host": "127.0.0.1:8080", "Origin": "http://localhost:5173",
                          "Content-Type": "application/json"}).allowed
    assert check("POST", {"Host": "127.0.0.1:8080", "Origin": "https://demo.example",
                          "Content-Type": "application/json"},
                 trusted_origins=("https://demo.example",)).allowed


def test_opaque_origin_rejected():
    assert not check("POST", {"Host": "127.0.0.1:1", "Origin": "null",
                              "Content-Type": "application/json"}).allowed


def test_form_encoded_post_rejected():
    d = check("POST", {"Host": "127.0.0.1:8080", "Content-Type": "application/x-www-form-urlencoded"})
    assert not d.allowed and d.status == 415


def test_form_encoded_post_allowed_when_json_not_required():
    assert check("POST", {"Host": "127.0.0.1:8080",
                          "Content-Type": "application/x-www-form-urlencoded"},
                 require_json=False).allowed


def test_json_with_charset_is_accepted():
    assert check("POST", {"Host": "127.0.0.1:8080",
                          "Content-Type": "application/json; charset=utf-8"}).allowed


def test_decision_is_falsy_when_denied():
    assert not Decision(False)
    assert Decision(True)


# --- end to end: a real server behind the mixin -------------------------------


class _Handler(LoopbackOnly, BaseHTTPRequestHandler):
    def do_GET(self):
        if not self.guard():
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        if not self.guard():
            return
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):  # keep test output clean
        pass


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()


def _request(port, method, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, "/api", body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read(), dict(response.getheaders())
    finally:
        conn.close()


def test_server_allows_same_origin_post(server):
    status, body, _ = _request(server, "POST",
                               {"Content-Type": "application/json",
                                "Sec-Fetch-Site": "same-origin"}, b"{}")
    assert status == 200 and body == b"ok"


def test_server_refuses_cross_site_post(server):
    status, body, headers = _request(server, "POST",
                                     {"Content-Type": "application/json",
                                      "Sec-Fetch-Site": "cross-site"}, b"{}")
    assert status == 403
    assert "cross-site" in headers.get("X-Guard-Reason", "")
    assert body  # the reason is written to the client too


def test_server_refuses_form_post(server):
    status, _, headers = _request(server, "POST",
                                  {"Content-Type": "application/x-www-form-urlencoded"},
                                  b"a=1")
    assert status == 415
    assert "application/json" in headers.get("X-Guard-Reason", "")


def test_server_allows_plain_get(server):
    status, body, _ = _request(server, "GET")
    assert status == 200 and body == b"ok"

def test_write_without_host_header_is_refused():
    d = check("POST", {"content-type": "application/json"}, )
    assert not d and d.status == 403
    assert "Host" in d.reason


def test_read_without_host_header_is_allowed():
    assert check("GET", {})


def test_empty_host_string_is_not_loopback():
    d = check("POST", {"host": "", "content-type": "application/json"})
    assert not d and d.status == 403


def test_write_flag_applies_write_rules_to_get():
    """README promises guard(write=True) makes a GET obey the write rules."""
    denied = check("GET", {}, write=True)
    assert not denied.allowed and denied.status == 403
    assert check("GET", {}).allowed          # a plain read stays allowed


def test_write_flag_requires_json_on_get():
    decision = check("GET", {"Host": "127.0.0.1:8080",
                             "Content-Type": "application/x-www-form-urlencoded"}, write=True)
    assert not decision.allowed and decision.status == 415


def _guarded_get(headers, write):
    class Request(LoopbackOnly):
        command = "GET"

        def __init__(self):
            self.headers = headers
            self.sent = None

        def send_response(self, code, message=None):
            self.sent = code

        def send_header(self, *args):
            pass

        def end_headers(self):
            pass

        @property
        def wfile(self):
            import io
            return io.BytesIO()

    request = Request()
    return request.guard(write=write), request.sent


def test_guard_write_flag_reaches_the_handler():
    allowed, status = _guarded_get({}, write=True)
    assert (allowed, status) == (False, 403)
    allowed, status = _guarded_get({}, write=False)
    assert (allowed, status) == (True, None)


def test_version_matches_pyproject():
    import pathlib
    import re

    import localhost_guard

    repo = pathlib.Path(__file__).resolve().parents[1]
    declared = re.search(r'^version = "([^"]+)"', (repo / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    assert declared, "version missing from pyproject.toml"
    assert declared.group(1) == localhost_guard.__version__


def test_navigation_get_needs_require_json_off():
    """A link carries no Content-Type: write=True alone would 415 it."""
    headers = {"Host": "127.0.0.1:8080"}
    assert check("GET", headers, write=True).status == 415
    assert check("GET", headers, write=True, require_json=False).allowed


def test_guard_write_flag_with_require_json_off():
    class Request(LoopbackOnly):
        command = "GET"
        require_json = False

        def __init__(self):
            self.headers = {"Host": "127.0.0.1:8080"}
            self.sent = None

        def send_response(self, code, message=None):
            self.sent = code

        def send_header(self, *args):
            pass

        def end_headers(self):
            pass

        @property
        def wfile(self):
            import io
            return io.BytesIO()

    assert Request().guard(write=True) is True


def test_readme_status_names_the_current_version():
    """The Status paragraph is hand-edited; keep it honest."""
    import pathlib
    import re

    import localhost_guard as mod

    repo = pathlib.Path(__file__).resolve().parents[1]
    readme = (repo / "README.md").read_text(encoding="utf-8")
    status = re.search(r"^## Status\n\n(.+?)(?:\n\n|\Z)", readme, re.S | re.M)
    assert status, "README has no Status paragraph"
    assert mod.__version__ in status.group(1), (
        f"README Status does not mention {mod.__version__}: {status.group(1)[:80]!r}"
    )


# --- regressions -------------------------------------------------------------


def test_trusted_origin_survives_cross_site_sec_fetch():
    """A dev UI on another port is cross-site, but is still the origin we allow.

    Sec-Fetch-Site is scheme + registrable domain, so localhost:5173 calling
    127.0.0.1:8765 is "cross-site" even though both are loopback. Judging it
    before Origin made trusted_origins unreachable from a real browser.
    """
    d = check("POST", {"Host": "127.0.0.1:8765",
                       "Origin": "http://localhost:5173",
                       "Sec-Fetch-Site": "cross-site",
                       "Content-Type": "application/json"},
              trusted_origins=("http://localhost:5173",))
    assert d.allowed, d


def test_loopback_origin_survives_cross_site_sec_fetch():
    d = check("POST", {"Host": "127.0.0.1:8765",
                       "Origin": "http://127.0.0.1:5173",
                       "Sec-Fetch-Site": "cross-site",
                       "Content-Type": "application/json"})
    assert d.allowed, d


def test_cross_site_still_rejected_when_origin_is_absent():
    """No Origin to judge by: the site header is the remaining signal."""
    d = check("GET", {"Host": "127.0.0.1:8080", "Sec-Fetch-Site": "cross-site"})
    assert not d.allowed and d.status == 403


def test_evil_origin_is_rejected_even_with_same_site_sec_fetch():
    """Same-site says nothing about the origin; a rebinding page proves why."""
    d = check("POST", {"Host": "127.0.0.1:8080",
                       "Origin": "https://evil.example",
                       "Sec-Fetch-Site": "same-site",
                       "Content-Type": "application/json"})
    assert not d.allowed and "untrusted origin" in d.reason


def test_reason_is_capped():
    huge = "https://" + "a" * 5000 + ".example"
    d = check("GET", {"Host": "127.0.0.1:8080", "Origin": huge})
    assert not d.allowed
    assert len(d.reason) < 400, "the reason is echoed in a header; it must not grow with input"


def test_capped_reason_stays_latin1_encodable():
    """The cap must not introduce a character ``send_header`` cannot encode.

    The old truncation appended ``…`` (U+2026). ``send_header`` encodes latin-1
    strictly, so *every* refusal with an over-long reason raised
    ``UnicodeEncodeError`` inside ``guard()``: no response reached the client and
    the connection hung. Capping the length is not enough; the result has to be
    encodable.
    """
    huge = "https://" + "a" * 5000 + ".example"
    d = check("GET", {"Host": "127.0.0.1:8080", "Origin": huge})
    d.reason.encode("latin-1")           # raises if the fix regresses
    assert all(" " <= ch <= "~" for ch in d.reason), d.reason[-40:]


def test_non_ascii_origin_does_not_break_the_refusal():
    """A non-ASCII Origin is still a stranger, and refusing it must not throw."""
    for origin in ("http://\u4e2d\u6587.example", "http://evil.example/\u4e2d\u6587"):
        d = check("GET", {"Host": "127.0.0.1:8080", "Origin": origin})
        assert not d.allowed
        d.reason.encode("latin-1")


def test_reason_has_no_control_characters():
    """A folded header line must not smuggle a second entry into the log.

    ``Origin: http://evil.example/\\r\\n X-Injected: yes`` arrives as one header
    value; echoing it verbatim puts the attacker's text at the start of a line in
    whatever log consumes the reason.
    """
    d = check("GET", {"Host": "127.0.0.1:8080",
                      "Origin": "http://evil.example/\r\n X-Injected: yes"})
    assert not d.allowed
    assert "\r" not in d.reason and "\n" not in d.reason, d.reason
    d.reason.encode("latin-1")


def test_server_answers_an_over_long_origin(server):
    """End to end: the client gets a 403, not a hung connection."""
    import socket

    sock = socket.create_connection(("127.0.0.1", server), timeout=5)
    try:
        sock.sendall(b"POST /api HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                     b"Origin: http://evil.example/%s\r\n"
                     b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
                     % (server, b"a" * 400))
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        sock.close()
    raw = b"".join(chunks)
    assert raw.startswith(b"HTTP/1.") and b" 403 " in raw[:40], raw[:120]
    head = raw.partition(b"\r\n\r\n")[0]
    assert b"x-guard-reason:" in head.lower(), head


def test_server_refusal_is_delimited(server):
    """A refusal must not leave a keep-alive client waiting for a body.

    Without Content-Length the client reads until the connection closes; the
    server kept it open, so the request hung instead of returning 415.
    """
    import socket

    sock = socket.create_connection(("127.0.0.1", server), timeout=5)
    try:
        sock.sendall(b"POST /api HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                     b"Content-Type: text/plain\r\nContent-Length: 4\r\n\r\nabcd" % server)
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        sock.close()
    raw = b"".join(chunks)
    assert raw.startswith(b"HTTP/1.") and b" 415 " in raw[:40], raw[:120]
    head, _, body = raw.partition(b"\r\n\r\n")
    assert b"content-length:" in head.lower(), head
    assert body == b"write requires application/json, got 'text/plain'"


# --- regressions found while reviewing 0.1.5 ---------------------------------


def test_decision_compares_by_value():
    assert Decision(False, 403, "x") == Decision(False, 403, "x")
    assert Decision(False, 403, "x") != Decision(False, 403, "y")
    assert Decision(True) != Decision(False)
    assert Decision(True) != "allowed"          # no cross-type equality


def test_decision_is_hashable():
    assert len({Decision(True), Decision(True), Decision(False, 403, "x")}) == 2


def test_origin_without_scheme_is_judged_by_its_host():
    # A hostile page can send any Origin string. Without a "://" this used to be
    # treated as a single opaque host token, so the whole value had to match
    # LOOPBACK_HOSTS verbatim -- but a bare loopback host must still be allowed.
    assert check("POST", {"Host": "127.0.0.1:8080", "Origin": "127.0.0.1",
                          "Content-Type": "application/json"}).allowed
    d = check("POST", {"Host": "127.0.0.1:8080", "Origin": "evil.example:80",
                       "Content-Type": "application/json"})
    assert not d.allowed


def test_origin_userinfo_does_not_count_as_loopback():
    d = check("POST", {"Host": "127.0.0.1:8080",
                       "Origin": "http://127.0.0.1@evil.example",
                       "Content-Type": "application/json"})
    assert not d.allowed and d.status == 403


def test_origin_with_path_is_malformed():
    # A serialized Origin has no path. 0.1.6 trimmed it and judged the host;
    # strict parsing refuses instead of guessing which part was meant.
    d = check("POST", {"Host": "127.0.0.1:8080",
                       "Origin": "http://localhost:5173/some/page",
                       "Content-Type": "application/json"})
    assert not d.allowed and d.status == 403
    # ...but the single trailing slash some clients send still works.
    assert check("POST", {"Host": "127.0.0.1:8080",
                          "Origin": "http://localhost:5173/",
                          "Content-Type": "application/json"}).allowed


def test_trusted_origin_match_is_case_and_slash_insensitive():
    assert check("POST", {"Host": "127.0.0.1:8080", "Origin": "https://demo.example/",
                          "Content-Type": "application/json"},
                 trusted_origins=("HTTPS://DEMO.EXAMPLE",)).allowed


def test_clip_never_emits_a_header_break():
    from localhost_guard import _clip
    out = _clip("evil\r\nX-Injected: 1")
    assert "\r" not in out and "\n" not in out


def test_clip_accepts_bytes():
    from localhost_guard import _clip
    assert _clip(b"evil.example") == "evil.example"


# --- regressions fixed in 0.1.7 ---------------------------------------------


class _DupHeaders:
    """Mapping whose items() yields a critical header twice, like
    email.message.Message does for a request that carried two Host lines."""

    def __init__(self, pairs):
        self._pairs = pairs

    def items(self):
        return list(self._pairs)


def test_duplicate_critical_headers_are_refused():
    for pairs in (
        [("Host", "evil.example"), ("host", "127.0.0.1")],
        [("Host", "127.0.0.1"), ("Origin", "https://evil.example"),
         ("origin", "http://127.0.0.1")],
        [("Host", "127.0.0.1"), ("Content-Type", "text/plain"),
         ("content-type", "application/json")],
        [("Host", "127.0.0.1"), ("Sec-Fetch-Site", "cross-site"),
         ("sec-fetch-site", "same-origin")],
    ):
        d = check("POST", _DupHeaders(pairs))
        assert not d.allowed and d.status == 403, pairs
        assert "duplicate" in d.reason


def test_duplicate_non_critical_headers_are_tolerated():
    d = check("GET", _DupHeaders([("Host", "127.0.0.1"),
                                  ("X-Trace", "1"), ("x-trace", "2")]))
    assert d.allowed


def test_read_without_host_still_checks_origin_and_site():
    assert not check("GET", {"Origin": "https://evil.example"}).allowed
    assert not check("GET", {"Sec-Fetch-Site": "cross-site"}).allowed
    assert check("GET", {"Origin": "http://127.0.0.1:5173"}).allowed
    assert check("GET", {"Sec-Fetch-Site": "same-origin"}).allowed
    assert check("GET", {}).allowed          # plain old client still works


def test_malformed_host_is_refused_for_reads_and_writes():
    for host in ("::1", ":8080", "", "  ", "127.0.0.1:evil", "127.0.0.1:0",
                 "127.0.0.1:65536", "127.0.0.1:8080:extra", "[::1]evil",
                 "[::1]@evil.example", "[::1", "user@127.0.0.1", "127.0.0.1/x"):
        for method in ("GET", "POST"):
            d = check(method, {"Host": host, "Content-Type": "application/json"})
            assert not d.allowed and d.status == 403, (method, host, d)


def test_ipv6_loopback_forms():
    assert check("GET", {"Host": "[::1]:8080"}).allowed
    assert check("GET", {"Host": "[0:0:0:0:0:0:0:1]"}).allowed
    assert not check("GET", {"Host": "[::2]"}).allowed


def test_require_signal_closes_the_fail_open_gap():
    headers = {"Host": "127.0.0.1:8080", "Content-Type": "multipart/form-data"}
    # Default stays fail-open (curl sends no signal) ...
    assert check("POST", headers, require_json=False).allowed
    # ... but strict mode refuses a signal-less write.
    d = check("POST", headers, require_json=False, require_signal=True)
    assert not d.allowed and d.status == 403
    # A safe signal satisfies it; reads are unaffected.
    assert check("POST", {**headers, "Sec-Fetch-Site": "same-origin"},
                 require_json=False, require_signal=True).allowed
    assert check("POST", {**headers, "Origin": "http://127.0.0.1:5173"},
                 require_json=False, require_signal=True).allowed
    assert check("GET", {"Host": "127.0.0.1:8080"}, require_signal=True).allowed
    # State-changing GET: write=True + require_signal is the documented combo.
    assert not check("GET", {"Host": "127.0.0.1:8080"}, write=True,
                     require_json=False, require_signal=True).allowed


def test_decision_is_immutable():
    import dataclasses

    d = check("GET", {"Host": "127.0.0.1"})
    with pytest.raises(dataclasses.FrozenInstanceError):
        d.allowed = False
    # The shared allow instance cannot be poisoned for later calls.
    assert check("GET", {"Host": "127.0.0.1"}).allowed


def test_malformed_origin_is_refused():
    for origin in ("foo://127.0.0.1", "http://evil@127.0.0.1",
                   "http://127.0.0.1:80:80", "http://[::1]evil",
                   "http://127.0.0.1?x=1", "http://127.0.0.1#frag",
                   "127.0.0.1/path", "http://127.0.0.1:evil"):
        d = check("POST", {"Host": "127.0.0.1:8080", "Origin": origin,
                           "Content-Type": "application/json"})
        assert not d.allowed and d.status == 403, (origin, d)


def test_trusted_origin_normalisation_is_symmetric():
    headers = {"Host": "127.0.0.1:8080", "Content-Type": "application/json"}
    # Upper-case request Origin against a lower-case entry (the old asymmetry).
    assert check("POST", {**headers, "Origin": "HTTPS://DEMO.EXAMPLE"},
                 trusted_origins=("https://demo.example",)).allowed
    # Default port is the same origin on either side.
    assert check("POST", {**headers, "Origin": "https://demo.example:443"},
                 trusted_origins=("https://demo.example",)).allowed
    assert check("POST", {**headers, "Origin": "https://demo.example"},
                 trusted_origins=("https://demo.example:443/",)).allowed


def test_trusted_origins_single_string_is_a_type_error():
    with pytest.raises(TypeError):
        check("POST", {"Host": "127.0.0.1", "Origin": "https://demo.example",
                       "Content-Type": "application/json"},
              trusted_origins="https://demo.example")


def test_trusted_origins_bad_entry_is_a_value_error():
    for bad in ("demo.example", "https://demo.example/path",
                "ftp://demo.example", "https://user@demo.example"):
        with pytest.raises(ValueError):
            check("GET", {"Host": "127.0.0.1"}, trusted_origins=(bad,))


def test_method_is_stripped_and_validated():
    headers = {"Host": "127.0.0.1:8080", "Content-Type": "text/plain"}
    assert check(" POST ", headers).status == 415     # judged as a write
    assert check("post", headers).status == 415
    for bad in ("", "PO ST", "POST\r\nX: y", "P@ST"):
        d = check(bad, {"Host": "127.0.0.1"})
        assert not d.allowed and d.status == 403, bad
    with pytest.raises(TypeError):
        check(None, {"Host": "127.0.0.1"})


def test_header_input_types_are_enforced():
    with pytest.raises(TypeError):
        check("GET", {"Host": b"127.0.0.1"})
    with pytest.raises(TypeError):
        check("GET", {b"Host": "127.0.0.1"})
    with pytest.raises(TypeError):
        check("GET", None)


def test_sec_fetch_site_is_case_and_space_insensitive():
    assert check("GET", {"Host": "127.0.0.1",
                         "Sec-Fetch-Site": " Same-Origin "}).allowed
    assert not check("GET", {"Host": "127.0.0.1",
                             "Sec-Fetch-Site": "CROSS-SITE"}).allowed


def _refusal(method="POST"):
    import io

    class Request(LoopbackOnly):
        command = method

        def __init__(self):
            self.headers = {"Host": "evil.example"}
            self.sent = None
            self.response_headers = {}
            self.body = io.BytesIO()
            self.close_connection = False

        def send_response(self, code, message=None):
            self.sent = code

        def send_header(self, name, value):
            self.response_headers[name] = value

        def end_headers(self):
            pass

        @property
        def wfile(self):
            return self.body

    request = Request()
    assert request.guard() is False
    return request


def test_refusal_response_is_hardened():
    request = _refusal()
    assert request.response_headers["X-Content-Type-Options"] == "nosniff"
    assert request.response_headers["Cache-Control"] == "no-store"
    assert int(request.response_headers["Content-Length"]) == len(request.body.getvalue())
    assert request.close_connection is True


def test_refusal_to_head_has_no_body():
    request = _refusal(method="HEAD")
    assert request.body.getvalue() == b""
    # Length still advertises what a GET would have carried.
    assert int(request.response_headers["Content-Length"]) > 0


def test_server_refuses_duplicate_host(server):
    import socket

    sock = socket.create_connection(("127.0.0.1", server), timeout=5)
    try:
        sock.sendall(b"GET /api HTTP/1.1\r\nHost: evil.example\r\n"
                     b"Host: 127.0.0.1:%d\r\nConnection: close\r\n\r\n" % server)
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        sock.close()
    raw = b"".join(chunks)
    assert raw.startswith(b"HTTP/1.") and b" 403 " in raw[:40], raw[:120]
