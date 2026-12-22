"""Runs the REAL scanner binaries when they are installed (skipped otherwise). Docker image has them all; CI sandboxes may not."""
import json, os, shutil, socket, threading, time
import pytest
from backend.scanners import code, nmap, nuclei
from backend.scanners.base import ScanContext
from tests.conftest import Quiet, serve

TEMPLATES = os.environ.get("REAL_NUCLEI_TEMPLATES", "/tmp/tools/nuclei-templates-main/http/exposures/configs")


def ctx(profile="professional", **scope):
    return ScanContext(1, {}, {}, profile, scope, {"allow_active": False}, deadline=time.time() + 250)


@pytest.mark.skipif(not (shutil.which("nuclei") and os.path.isdir(TEMPLATES)), reason="nuclei or templates not installed")
def test_real_nuclei(monkeypatch):
    monkeypatch.setenv("NUCLEI_TEMPLATES", TEMPLATES)
    class H(Quiet):
        def do_GET(self):
            b = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://x/y.git\n" if self.path == "/.git/config" else b""
            self.send_response(200 if b else 404); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    s = serve(H)
    try: fs = nuclei.scan_nuclei(ctx(primary_url=f"http://127.0.0.1:{s.server_port}"))
    finally: s.shutdown()
    assert [f["template_id"] for f in fs] == ["git-config"] and fs[0]["severity"] == "medium" and fs[0]["tool"] == "nuclei"


@pytest.mark.skipif(not shutil.which("nmap"), reason="nmap not installed")
def test_real_nmap_service_detection_and_scope():
    class H(Quiet):
        def do_GET(self): self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    try: srv = __import__("http.server", fromlist=["x"]).ThreadingHTTPServer(("127.0.0.1", 8080), H)
    except OSError: pytest.skip("port 8080 busy")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = ctx(network_ips=["127.0.0.1", "169.254.169.254", "224.0.0.1"], lab=True); fs = nmap.scan_nmap(c)
    finally: srv.shutdown()
    ports = {f["rule"] for f in fs}; assert "open-8080" in ports and all("169.254" not in f["file"] and "224.0" not in f["file"] for f in fs)   # forbidden addresses never scanned
    assert next(x for x in c.discovery["services"] if x["port"] == 8080)["service"].startswith("http")


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks not installed")
def test_real_gitleaks(tmp_path):
    (tmp_path / "app.py").write_text('GITHUB_TOKEN = "ghp_x7Kq2LmN9vRt4WzB8cYd3FhJ6pSa1UeGo5Xi"\n')
    fs = code.scan_gitleaks(ctx(source_dir=str(tmp_path))); assert fs and fs[0]["file"] == "app.py" and fs[0]["cwe"] == "CWE-798" and "ghp_" not in json.dumps(fs)


@pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep not installed")
def test_real_semgrep_with_local_rule(tmp_path, monkeypatch):
    (tmp_path / "rule.yml").write_text("rules:\n- id: shell-true\n  languages: [python]\n  severity: ERROR\n  message: subprocess call with shell=True allows command injection\n  pattern: subprocess.check_output(..., shell=True)\n  metadata: {cwe: ['CWE-78: OS Command Injection'], confidence: HIGH}\n")
    src = tmp_path / "src"; src.mkdir(); (src / "a.py").write_text("import subprocess\ndef ping(h):\n    return subprocess.check_output('ping ' + h, shell=True)\n")
    monkeypatch.setattr(code, "SEMGREP_CONFIGS", {"professional": [str(tmp_path / "rule.yml")]})
    fs = code.scan_semgrep(ctx(source_dir=str(src))); assert len(fs) == 1 and fs[0]["cwe"] == "CWE-78" and fs[0]["line"] == 3 and fs[0]["file"] == "a.py" and "shell=True" in fs[0]["snippet"]
