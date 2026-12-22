import ipaddress, pytest
from backend import targets as t


@pytest.mark.parametrize("bad", ["http://169.254.169.254/latest/meta-data", "http://[fe80::1]/", "http://224.0.0.1/", "http://0.0.0.0/", "http://100.100.100.200/",
                                 "http://10.0.0.5", "http://192.168.1.1", "http://172.16.0.1", "http://[fd00:ec2::254]/", "http://[::ffff:10.0.0.1]/", "http://[::ffff:169.254.169.254]/", "http://[64:ff9b::a00:1]/"])
def test_literal_ips_blocked_for_external(bad):
    h = t.parse_url(bad)["host"]
    if t.is_lab_host(h): pytest.skip("lab")
    with pytest.raises(t.TargetError): t.resolve_validated(h)


@pytest.mark.parametrize("bad", ["ftp://x.com", "file:///etc/passwd", "gopher://x", "http://user:pw@example.com", "http://0x7f.1", "http://2130706433", "http://017700000001", "http://exa mple.com", "javascript:alert(1)", "//example.com"])
def test_malformed_or_obfuscated_rejected(bad):
    with pytest.raises(t.TargetError): t.parse_url(bad)


def test_loopback_literals_are_lab_only():
    assert t.parse_url("http://127.0.0.1:3000")["lab"] and t.parse_url("http://localhost")["lab"] and t.parse_url("http://juice-shop:3000")["lab"]
    assert not t.parse_url("http://example.com")["lab"]


def fake_dns(monkeypatch, table):
    monkeypatch.setattr(t, "_getaddrinfo", lambda h: table[h])


def test_public_resolution_ok_private_blocked_mixed_blocked(monkeypatch):
    fake_dns(monkeypatch, {"good.test": ["93.184.216.34"], "priv.test": ["10.1.2.3"], "mixed.test": ["93.184.216.34", "127.0.0.1"], "meta.test": ["169.254.169.254"], "v6.test": ["::1"]})
    assert t.resolve_validated("good.test") == ["93.184.216.34"]
    for h in ("priv.test", "mixed.test", "meta.test", "v6.test"):
        with pytest.raises(t.TargetError) as e: t.resolve_validated(h)
        assert e.value.status == 403


def test_lab_host_may_be_private_but_never_metadata(monkeypatch):
    fake_dns(monkeypatch, {"juice-shop": ["172.18.0.3"], "lab.test": ["169.254.169.254"]})
    assert t.resolve_validated("juice-shop") == ["172.18.0.3"]
    with pytest.raises(t.TargetError): t.resolve_validated("lab.test")


def test_unresolvable(monkeypatch):
    import socket
    monkeypatch.setattr(t, "_getaddrinfo", lambda h: (_ for _ in ()).throw(socket.gaierror()))
    with pytest.raises(t.TargetError): t.resolve_validated("nope.invalid")


def test_scope_matching():
    sc = [{"kind": "domain", "value": "example.com", "include_subdomains": 0, "verified": 1}, {"kind": "domain", "value": "other.org", "include_subdomains": 1, "verified": 1}, {"kind": "domain", "value": "unverified.io", "include_subdomains": 1, "verified": 0}]
    assert t.host_in_scope("example.com", sc) and not t.host_in_scope("www.example.com", sc)
    assert t.host_in_scope("a.b.other.org", sc) and not t.host_in_scope("evilother.org", sc)
    assert not t.host_in_scope("unverified.io", sc) and not t.host_in_scope("example.com.evil.com", sc)


def test_dns_txt_verification(monkeypatch):
    tok = t.new_token(); monkeypatch.setattr(t, "_txt_lookup", lambda n: [f'"{tok}"'] if n == "_vulnsense-verify.example.com" else [])
    assert t.verify_entry({"kind": "domain", "value": "example.com", "token": tok}) == (True, "dns-txt")
    assert t.verify_entry({"kind": "domain", "value": "other.com", "token": tok}) == (False, None)
    monkeypatch.setattr(t, "_txt_lookup", lambda n: ["vulnsense-verify=wrongtoken"])
    assert t.verify_entry({"kind": "domain", "value": "example.com", "token": tok})[0] is False


def test_http_verification_file(monkeypatch, web):
    from tests.conftest import Quiet, serve
    tok = t.new_token()
    class H(Quiet):
        def do_GET(self):
            ok = self.path == t.WELL_KNOWN; b = tok.encode() if ok else b"no"; self.send_response(200 if ok else 404); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    s = serve(H)
    try:
        assert t.check_http_token("127.0.0.1", tok, port=s.server_port) is True
        assert t.check_http_token("127.0.0.1", "wrong", port=s.server_port) is False
    finally: s.shutdown()


def test_rate_limiter():
    r = t.RateLimiter(); assert all(r.check("a", 3) for _ in range(3)) and not r.check("a", 3) and r.check("b", 3)
