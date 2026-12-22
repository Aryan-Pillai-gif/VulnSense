import os, shutil, socket, subprocess, sys, time, tempfile, pathlib, urllib.request, json
import pytest
from tests.helpers import client, mkproj, insert_finding

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_real_uvicorn_startup_and_endpoints():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close(); d = tempfile.mkdtemp()
    env = {**os.environ, "VULNSENSE_DB": f"{d}/s.db", "SCAN_ROOT": f"{d}/ws", "LOG_LEVEL": "INFO"}
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(port)], cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(60):
            try: urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1); break
            except Exception: time.sleep(0.25)
        else: pytest.fail("server did not start: " + p.stdout.read(2000))
        get = lambda path: json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}{path}"))
        assert get("/api/health") == {"ok": True} and get("/api/projects") == [] and get("/api/dashboard")["score"] is None and "quick" in get("/api/profiles")
        assert b"VulnSense" in urllib.request.urlopen(f"http://127.0.0.1:{port}/").read()
        assert (pathlib.Path(d) / "s.db").exists()
    finally:
        p.terminate(); out = p.communicate(timeout=10)[0]
    assert '"migration_applied"' in out                                    # structured JSON logging is active


def test_docker_compose_security_properties():
    import yaml
    c = yaml.safe_load((ROOT / "docker-compose.yml").read_text()); sv = c["services"]
    assert set(sv) == {"vulnsense", "zap", "juice-shop"}
    assert "ports" not in sv["zap"], "ZAP must not be published"
    assert all(p.startswith("127.0.0.1:") for p in sv["vulnsense"]["ports"] + sv["juice-shop"]["ports"])
    assert any(v.endswith(":ro") for v in sv["vulnsense"]["volumes"]) and "vs-data" in str(c["volumes"])
    assert sv["vulnsense"]["env_file"] == ".env" and "${ZAP_API_KEY}" in sv["zap"]["command"]


def test_no_secrets_or_anthropic_in_deliverable_files():
    env = (ROOT / ".env.example").read_text()
    for line in env.splitlines():
        if line.startswith(("GEMINI_API_KEY=", "ZAP_API_KEY=")): assert "AIza" not in line and len(line.split("=", 1)[1]) < 50
    assert "ANTHROPIC" not in env


@pytest.mark.skipif(not shutil.which("pdftotext"), reason="pdftotext not available")
def test_pdf_contains_required_sections_and_escapes_markup(tmp_path):
    pid = mkproj(name="Acme <b>Corp</b>"); sid, fid = insert_finding(pid, severity="high", title="Reflected XSS <img src=x onerror=alert(1)>", cwe="CWE-79", cve="CVE-2024-0001", remediation="Encode output", impact="Account takeover possible",
                                                                       verification="Re-test", ai_json=json.dumps({"what_it_is": "XSS explained", "why_it_matters": "w", "exploitation_conditions": "needs a victim click", "confidence_and_limitations": "headers only",
                                                                       "possible_false_positive": {"likelihood": "low", "reason": "seen"}, "evidence": {"scanner_confirmed": [], "assumptions": ["assume A"]}, "example_fix": "escape(x)"}))
    f = tmp_path / "r.pdf"; f.write_bytes(client.get(f"/api/scans/{sid}/report.pdf").content)
    txt = subprocess.run(["pdftotext", "-layout", str(f), "-"], capture_output=True, text=True).stdout
    for needle in ("Security Assessment Report", "Executive summary", "Verified scope", "Scope, methodology and limitations", "Severity breakdown", "Detailed findings", "Business impact", "Recommended remediation", "How to verify the fix",
                   "AI explanation", "Limitations and disclaimer", "CWE-79", "CVE-2024-0001", "XSS explained", "Assumption: assume A", "Confidential"):
        assert needle in txt, needle
    assert "<img src=x" in txt and "Acme <b>Corp</b>" in txt          # shown literally, never interpreted as markup


@pytest.mark.skipif(not (os.environ.get("COMPOSE_BIN") or shutil.which("docker")), reason="docker compose not available (set COMPOSE_BIN to a compose binary)")
def test_docker_compose_config_validates(tmp_path):
    """`docker compose config` only parses the file (no daemon needed). Runs in a temp copy with a DUMMY .env, never your real one."""
    import yaml
    shutil.copy(ROOT / "docker-compose.yml", tmp_path / "docker-compose.yml"); (tmp_path / ".env").write_text("ZAP_API_KEY=dummy\nGEMINI_API_KEY=\n")
    cmd = [os.environ["COMPOSE_BIN"]] if os.environ.get("COMPOSE_BIN") else ["docker", "compose"]
    r = subprocess.run(cmd + ["config"], cwd=tmp_path, capture_output=True, text=True); assert r.returncode == 0, r.stderr
    c = yaml.safe_load(r.stdout); sv = c["services"]
    assert sv["zap"].get("ports") is None and sv["vulnsense"]["ports"][0]["host_ip"] == "127.0.0.1" and sv["vulnsense"]["ports"][0]["published"] == "8000" and sv["juice-shop"]["ports"][0]["published"] == "3000"
    assert "vs-data" in c["volumes"] and "healthcheck" in sv["zap"]
