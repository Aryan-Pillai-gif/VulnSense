import os, tempfile, threading, json, pytest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
_d = tempfile.mkdtemp()
os.environ.update(VULNSENSE_DB=f"{_d}/test.db", SCAN_ROOT=f"{_d}/ws", ALLOWED_TARGETS="juice-shop,lab.test", GEMINI_API_KEY="", LOG_LEVEL="WARNING", ZAP_API_KEY="k")
os.makedirs(f"{_d}/ws/app", exist_ok=True)
from backend import targets  # noqa: E402


@pytest.fixture(autouse=True)
def _reset():
    targets.limiter.hits.clear(); yield


def serve(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *a): pass


@pytest.fixture
def web():
    """A tiny deliberately-weak website standing in for Juice Shop: no security headers, a bad cookie, an exposed .env, a few links."""
    class H(Quiet):
        def do_GET(self):
            if self.path == "/.env": body, ct = b"DB_PASSWORD=hunter2\nAPI_KEY=abc123\n", "text/plain"
            elif self.path == "/.git/HEAD": body, ct = b"ref: refs/heads/main\n", "text/plain"
            elif self.path == "/robots.txt": body, ct = b"User-agent: *\nDisallow: /secret/\n", "text/plain"
            elif self.path in ("/", "/a", "/b"): body, ct = b'<html><a href="/a">a</a><a href="/b">b</a><a href="https://elsewhere.example/x">x</a></html>', "text/html"
            else: self.send_response(404); self.end_headers(); return
            self.send_response(200); self.send_header("Content-Type", ct); self.send_header("Server", "Apache/2.4.49")
            if self.path == "/": self.send_header("Set-Cookie", "sid=abc123; Path=/")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def do_OPTIONS(self): self.send_response(200); self.send_header("Allow", "GET, POST, PUT, DELETE"); self.send_header("Content-Length", "0"); self.end_headers()
    s = serve(H); yield f"http://127.0.0.1:{s.server_port}"; s.shutdown()


@pytest.fixture
def fakezap(monkeypatch):
    calls, delay = [], {"spider": 0}
    ALERTS = [{"pluginId": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "risk": "Medium", "riskcode": "2", "confidence": "High", "url": "", "evidence": "", "cweid": "693", "description": "CSP not set", "solution": "Set a CSP"},
              {"pluginId": "10202", "alert": "Absence of Anti-CSRF Tokens", "risk": "Low", "riskcode": "1", "confidence": "Medium", "url": "", "cweid": "352", "description": "d", "solution": "s"},
              {"pluginId": "1", "alert": "FP", "risk": "High", "confidence": "False Positive", "url": "", "cweid": "-1"}]
    class H(Quiet):
        def do_GET(self):
            from urllib.parse import urlparse, parse_qs
            u = urlparse(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}; calls.append((u.path.replace("/JSON/", "").strip("/"), q))
            path = u.path.replace("/JSON/", "").strip("/")
            if path == "spider/view/status" and delay["spider"]: import time; time.sleep(delay["spider"]); r = {"status": "50"}
            elif path == "spider/view/status": r = {"status": "100"}
            elif path == "core/view/version": r = {"version": "2.15"}
            elif path in ("spider/action/scan", "ascan/action/scan"): r = {"scan": "0"}
            elif path == "pscan/view/recordsToScan": r = {"recordsToScan": "0"}
            elif path == "ascan/view/status": r = {"status": "100"}
            elif path == "ajaxSpider/view/status": r = {"status": "stopped"}
            elif path == "core/view/alerts":
                base = q["baseurl"]; r = {"alerts": [dict(a, url=base + "/") for a in ALERTS] if q.get("start") == "0" else []}
            elif path == "core/view/urls": r = {"urls": [q["baseurl"] + "/", q["baseurl"] + "/a"]}
            else: r = {"Result": "OK"}
            b = json.dumps(r).encode(); self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    s = serve(H); monkeypatch.setenv("ZAP_URL", f"http://127.0.0.1:{s.server_port}"); yield {"calls": calls, "delay": delay}; s.shutdown()
