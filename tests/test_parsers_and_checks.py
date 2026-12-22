import json, os, socket, ssl, subprocess, threading, tempfile, time, warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)
import pytest
from backend.scanners import code, nmap, nuclei, webchecks, zap
from backend.scanners.base import ScanContext

NUCLEI = [json.dumps({"template-id": "git-config", "info": {"name": "Git Config File", "severity": "medium", "description": "Git config exposed", "reference": ["https://x"], "remediation": "Remove it",
                      "classification": {"cwe-id": ["CWE-200"], "cve-id": None}}, "matcher-name": "word", "matched-at": "http://t/.git/config", "extracted-results": ["[core]"], "host": "http://t"}),
          json.dumps({"template-id": "CVE-2021-41773", "info": {"name": "Apache 2.4.49 Path Traversal", "severity": "critical", "classification": {"cve-id": ["CVE-2021-41773"], "cwe-id": ["CWE-22"]}}, "matched-at": "http://t/cgi-bin/x"}), "not json", ""]
NMAP = """<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2"/></port>
<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL" version="5.7"/></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
<port protocol="tcp" portid="8080"><state state="closed"/><service name="http"/></port></ports></host></nmaprun>"""


def test_nuclei_parser_and_normalisation():
    fs = nuclei.parse_nuclei(NUCLEI); assert len(fs) == 2
    a, b = fs; assert a["severity"] == "medium" and a["template_id"] == "git-config" and a["cwe"] == "CWE-200" and "template: git-config" in a["evidence"] and a["tool"] == "nuclei"
    assert b["severity"] == "critical" and b["cve"] == "CVE-2021-41773" and b["file"] == "http://t/cgi-bin/x"


def test_nuclei_command_is_safe_by_default(monkeypatch):
    for prof in ("quick", "professional", "deep"):
        for active in (False, True):
            cmd = nuclei.build_cmd("http://t", prof, active, "/tmp/o")
            assert "-ni" in cmd and "-duc" in cmd and cmd[cmd.index("-etags") + 1] == nuclei.ALWAYS_EXCLUDE
            assert all(x in nuclei.ALWAYS_EXCLUDE for x in ("dos", "intrusive", "fuzz", "bruteforce", "destructive", "default-login", "oast"))
    assert "cve" not in nuclei.build_cmd("http://t", "professional", False, "/o")[nuclei.build_cmd("http://t", "professional", False, "/o").index("-tags") + 1]
    assert "cve" in nuclei.build_cmd("http://t", "professional", True, "/o")[nuclei.build_cmd("http://t", "professional", True, "/o").index("-tags") + 1]
    assert ["-H", "Authorization: Bearer x"] == nuclei.build_cmd("http://t", "deep", True, "/o", {"Authorization": "Bearer x"})[-2:]


def test_nmap_parser_flags_risky_services_without_exploiting():
    fs, svc = nmap.parse_nmap_xml(NMAP); by = {f["rule"]: f for f in fs}
    assert len(svc) == 3 and by["exposed-3306"]["severity"] == "high" and by["exposed-23"]["severity"] == "high" and by["open-22"]["severity"] == "info" and "8080" not in str(by)
    assert "OpenSSH 8.2" in by["open-22"]["title"] and by["exposed-3306"]["confidence"] == "confirmed"


def test_nmap_only_scans_authorised_ips():
    class Ctx: scope = {"network_ips": ["8.8.8.8", "10.0.0.5", "169.254.169.254", "224.0.0.1", "garbage", "127.0.0.1"], "lab": False}
    assert nmap.authorised_ips(Ctx) == ["8.8.8.8"]
    class Lab: scope = {"network_ips": ["10.0.0.5", "169.254.169.254", "127.0.0.1"], "lab": True}
    assert nmap.authorised_ips(Lab) == ["10.0.0.5", "127.0.0.1"]


def test_zap_alert_parser():
    fs = zap.parse_alerts([{"pluginId": "10038", "alert": "CSP", "risk": "Medium", "confidence": "High", "url": "http://t/", "cweid": "693", "description": "d", "solution": "s", "param": "q", "attack": "x'"},
                           {"pluginId": "9", "alert": "FP", "risk": "High", "confidence": "False Positive"}, {"pluginId": "3", "alert": "Info", "riskcode": "0", "confidence": "Low", "cweid": "-1"}])
    assert len(fs) == 2 and fs[0]["severity"] == "medium" and fs[0]["confidence"] == "high" and fs[0]["cwe"] == "CWE-693" and "parameter: q" in fs[0]["evidence"] and fs[1]["severity"] == "info" and fs[1]["cwe"] == ""


def test_code_parsers(tmp_path):
    (tmp_path / "app.py").write_text("a\nb\nc = 1\n")
    sg = code.parse_semgrep({"results": [{"check_id": "r", "path": str(tmp_path / "app.py"), "start": {"line": 3}, "extra": {"message": "SQL injection\nmore", "severity": "ERROR", "metadata": {"cwe": ["CWE-89: SQLi"], "confidence": "HIGH"}}}]}, tmp_path)
    assert sg[0]["severity"] == "high" and sg[0]["cwe"] == "CWE-89" and sg[0]["confidence"] == "high" and "c = 1" in sg[0]["snippet"] and sg[0]["file"] == "app.py"
    gl = code.parse_gitleaks([{"RuleID": "github-pat", "Description": "GitHub PAT", "File": f"{tmp_path}/app.py", "StartLine": 2}], tmp_path)
    assert gl[0]["cwe"] == "CWE-798" and gl[0]["confidence"] == "high" and "redacted" in gl[0]["evidence"] and gl[0]["file"] == "app.py"
    osv = code.parse_osv({"results": [{"source": {"path": str(tmp_path / "requirements.txt")}, "packages": [{"package": {"name": "flask", "version": "0.12.2"}, "vulnerabilities": [
        {"id": "GHSA-x", "summary": "DoS", "aliases": ["CVE-2018-1000656"], "database_specific": {"severity": "HIGH"}, "details": "d"}]}]}]}, tmp_path)
    assert osv[0]["cve"] == "CVE-2018-1000656" and osv[0]["severity"] == "high" and osv[0]["file"] == "requirements.txt"


def test_security_header_analysis():
    weak = webchecks.analyse_headers("https://x/", {"Server": "nginx/1.14.0"}, ["sid=1; Path=/"], True, False); rules = {f["rule"] for f in weak}
    assert {"hdr-hsts-missing", "hdr-csp-missing", "hdr-clickjacking", "hdr-nosniff", "hdr-referrer", "hdr-version-disclosure", "cookie-flags-sid"} <= rules
    good = {"Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Permissions-Policy": "x=()"}
    assert webchecks.analyse_headers("https://x/", good, ["sid=1; Secure; HttpOnly; SameSite=Lax"], True, False) == []
    assert "hdr-hsts-missing" not in {f["rule"] for f in webchecks.analyse_headers("http://localhost/", {}, [], False, True)}


def _selfsigned(tmp):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{tmp}/k.pem", "-out", f"{tmp}/c.pem", "-days", "30", "-subj", "/CN=localhost"], check=True, capture_output=True)
    return f"{tmp}/c.pem", f"{tmp}/k.pem"


def test_tls_probe_detects_untrusted_certificate(tmp_path):
    cert, key = _selfsigned(tmp_path); ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]; stop = threading.Event()
    def loop():
        srv.settimeout(0.3)
        while not stop.is_set():
            try: c, _ = srv.accept()
            except OSError: continue
            try: ctx.wrap_socket(c, server_side=True).close()
            except Exception: pass
    threading.Thread(target=loop, daemon=True).start()
    try:
        r = webchecks.tls_probe("localhost", port)
        assert r["verified"] is False and r["version"] in ("TLSv1.3", "TLSv1.2") and "self" in r["error"].lower()
        fs = webchecks.tls_findings(f"https://localhost:{port}/", "localhost", r); assert fs[0]["rule"] == "tls-cert-invalid" and fs[0]["severity"] == "medium"
    finally: stop.set(); srv.close()


def test_tls_findings_expiry_and_legacy():
    base = dict(verified=True, error=None, version="TLSv1.2", days_left=5, legacy=["TLSv1"], legacy_tested=True)
    assert {f["rule"] for f in webchecks.tls_findings("https://x/", "x", base)} == {"tls-cert-expiring", "tls-legacy-protocol"}
    assert webchecks.tls_findings("https://x/", "x", dict(base, verified=False, error="certificate has expired", days_left=None, legacy=[]))[0]["severity"] == "high"
    assert webchecks.tls_findings("https://x/", "x", dict(base, days_left=200, legacy=[])) == []


def test_nuclei_timeout_keeps_partial_results_and_lab_rate(tmp_path, monkeypatch):
    import stat
    from backend.scanners.base import Partial
    d = tmp_path / "bin"; d.mkdir(); p = d / "nuclei"
    p.write_text('#!/usr/bin/env python3\nimport sys, time\nout = sys.argv[sys.argv.index("-o") + 1]\nrate = sys.argv[sys.argv.index("-rl") + 1]\n'
                 'open(out, "w").write(\'{"template-id":"git-config","info":{"name":"Git Config","severity":"medium"},"matched-at":"http://t/.git/config"}\\n\')\nopen(out + ".rate", "w").write(rate)\ntime.sleep(60)\n')
    p.chmod(p.stat().st_mode | stat.S_IEXEC); monkeypatch.setenv("PATH", f"{d}:{os.environ['PATH']}")
    c = ScanContext(1, {}, {}, "professional", {"primary_url": "http://t", "lab": True}, {}, deadline=time.time() + 7)
    with pytest.raises(Partial) as e: nuclei.scan_nuclei(c)
    assert [f["template_id"] for f in e.value.findings] == ["git-config"] and "partial" in e.value.note
    assert nuclei.build_cmd("http://t", "quick", False, "/o", None, 100)[nuclei.build_cmd("http://t", "quick", False, "/o", None, 100).index("-rl") + 1] == "100"
    assert nuclei.QUICK_CAP_S == 300
