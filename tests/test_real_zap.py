"""Runs against a REAL ZAP daemon when REAL_ZAP_URL and REAL_ZAP_KEY are set (skipped otherwise).
Start one with:  zap.sh -daemon -host 127.0.0.1 -port 8090 -config api.key=KEY -config api.addrs.addr.name=.* -config api.addrs.addr.regex=true"""
import os, time
import pytest
from backend.scanners import zap
from backend.scanners.base import ScanContext, Unavailable
from tests.conftest import Quiet, serve

URL, KEY = os.environ.get("REAL_ZAP_URL"), os.environ.get("REAL_ZAP_KEY")
pytestmark = pytest.mark.skipif(not (URL and KEY), reason="REAL_ZAP_URL / REAL_ZAP_KEY not set")


def ctx(port, profile="quick"):
    return ScanContext(1, {}, {}, profile, {"primary_url": f"http://127.0.0.1:{port}", "host": "127.0.0.1", "include_subdomains": False, "lab": True}, {"allow_active": False}, deadline=time.time() + 280)


@pytest.fixture
def site():
    class H(Quiet):
        def do_GET(self):
            b = b'<html><a href="/a">a</a><form action="/f" method="post"><input name="q"></form></html>' if self.path in ("/", "/a") else b""
            self.send_response(200 if b else 404); self.send_header("Content-Type", "text/html"); self.send_header("Set-Cookie", "sid=1; Path=/"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    s = serve(H); yield s.server_port; s.shutdown()


def test_correct_key_connects(monkeypatch):
    monkeypatch.setenv("ZAP_URL", URL); monkeypatch.setenv("ZAP_API_KEY", KEY)
    assert zap.Zap().call("core/view/version")["version"]


def test_wrong_key_reported_as_key_problem_not_as_down(monkeypatch, site):
    monkeypatch.setenv("ZAP_URL", URL); monkeypatch.setenv("ZAP_API_KEY", "definitely-wrong")
    with pytest.raises(Unavailable) as e: zap.scan_zap(ctx(site))
    assert "ZAP_API_KEY" in str(e.value) and "not reachable" not in str(e.value)


def test_unreachable_zap_reported_as_not_reachable(monkeypatch, site):
    monkeypatch.setenv("ZAP_URL", "http://127.0.0.1:9"); monkeypatch.setenv("ZAP_API_KEY", KEY)
    with pytest.raises(Unavailable) as e: zap.scan_zap(ctx(site))
    assert "not reachable" in str(e.value)


def test_real_quick_scan_returns_normalised_findings(monkeypatch, site):
    monkeypatch.setenv("ZAP_URL", URL); monkeypatch.setenv("ZAP_API_KEY", KEY); c = ctx(site)
    fs = zap.scan_zap(c)
    assert fs and all(f["tool"] == "zap" and f["severity"] in ("info", "low", "medium", "high", "critical") for f in fs)
    assert any("127.0.0.1" in f["file"] for f in fs) and all(f["file"].startswith(f"http://127.0.0.1:{site}") for f in fs if f["file"])     # context kept ZAP in scope
    assert c.discovery.get("zap_urls") and "no-active" in c.discovery["zap_mode"]
