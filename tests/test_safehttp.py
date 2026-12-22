import pytest
from backend import safehttp, targets as t
from tests.conftest import Quiet, serve


def test_fetch_pins_validated_ip_and_keeps_host_header(monkeypatch):
    seen = {}
    class H(Quiet):
        def do_GET(self): seen["host"] = self.headers["Host"]; self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    s = serve(H); monkeypatch.setattr(t, "_getaddrinfo", lambda h: ["127.0.0.1"])
    try:
        r = safehttp.fetch(f"http://lab.test:{s.server_port}/", {"lab.test"})  # lab.test is in ALLOWED_TARGETS -> may be local
        assert r.text == "ok" and seen["host"].startswith("lab.test")
    finally: s.shutdown()


def test_dns_rebinding_blocked_at_connect_time(monkeypatch):
    """Hostname passes first (validation), then flips to loopback: the connect-time guard must refuse."""
    answers = iter([["93.184.216.34"], ["127.0.0.1"], ["127.0.0.1"]])
    monkeypatch.setattr(t, "_getaddrinfo", lambda h: next(answers))
    assert t.resolve_validated("rebind.example") == ["93.184.216.34"]          # validation time: public
    with pytest.raises(t.TargetError): safehttp.fetch("http://rebind.example:9/", {"rebind.example"})   # connect time: loopback -> blocked


def test_external_loopback_blocked(web):
    # an external (non-lab) name resolving to loopback is refused
    import backend.targets as tg
    orig = tg._getaddrinfo; tg._getaddrinfo = lambda h: ["127.0.0.1"]
    try:
        with pytest.raises(t.TargetError): safehttp.fetch("http://evil.test:80/", {"evil.test"})
    finally: tg._getaddrinfo = orig


def test_redirect_out_of_scope_blocked():
    class H(Quiet):
        def do_GET(self): self.send_response(302); self.send_header("Location", "http://169.254.169.254/latest/meta-data/"); self.send_header("Content-Length", "0"); self.end_headers()
    s = serve(H)
    try:
        with pytest.raises(safehttp.OutOfScope): safehttp.fetch(f"http://127.0.0.1:{s.server_port}/", {"127.0.0.1"})
    finally: s.shutdown()


def test_redirect_within_scope_followed():
    class H(Quiet):
        def do_GET(self):
            if self.path == "/": self.send_response(302); self.send_header("Location", "/final"); self.send_header("Content-Length", "0"); self.end_headers()
            else: self.send_response(200); self.send_header("Content-Length", "4"); self.end_headers(); self.wfile.write(b"done")
    s = serve(H)
    try: assert safehttp.fetch(f"http://127.0.0.1:{s.server_port}/", {"127.0.0.1"}).text == "done"
    finally: s.shutdown()


def test_redirect_loop_and_response_size_cap():
    class H(Quiet):
        def do_GET(self): self.send_response(302); self.send_header("Location", "/"); self.send_header("Content-Length", "0"); self.end_headers()
    s = serve(H)
    try:
        with pytest.raises(safehttp.OutOfScope): safehttp.fetch(f"http://127.0.0.1:{s.server_port}/", {"127.0.0.1"})
    finally: s.shutdown()
    class B(Quiet):
        def do_GET(self): self.send_response(200); self.send_header("Content-Length", "5000000"); self.end_headers(); self.wfile.write(b"x" * 5000000)
    s = serve(B)
    try: assert len(safehttp.fetch(f"http://127.0.0.1:{s.server_port}/", {"127.0.0.1"}, max_bytes=100000).content) < 200000
    finally: s.shutdown()
