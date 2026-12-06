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


def test_origin_path_is_ignored_when_judging_the_host():
    assert check("POST", {"Host": "127.0.0.1:8080",
                          "Origin": "http://localhost:5173/some/page",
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
