import pytest
from backend import targets as t
from tests.helpers import client, mkproj, insert_finding


def test_health_status_profiles():
    assert client.get("/api/health").json() == {"ok": True}
    s = client.get("/api/status").json(); assert "juice-shop" in s["allowed_targets"] and set(s["tools"]) >= {"zap", "nuclei", "nmap", "semgrep", "gitleaks", "osv-scanner"} and s["model"]
    p = client.get("/api/profiles").json(); assert set(p) == {"quick", "professional", "deep"} and all(p[k]["tests"] and p[k]["not_covered"] for k in p)


def test_authorisation_required():
    assert client.post("/api/projects", json=dict(name="x", kind="web", target="http://localhost:3000", authorized=False)).status_code == 400


@pytest.mark.parametrize("bad", ["http://169.254.169.254/", "http://10.0.0.1/", "ftp://x.com", "http://0x7f.1/", "http://user:p@example.com", "file:///etc/passwd"])
def test_project_creation_blocks_ssrf_targets(bad):
    r = client.post("/api/projects", json=dict(name="x", kind="web", target=bad, authorized=True)); assert r.status_code in (400, 403), (bad, r.text)


def test_repo_path_traversal_blocked():
    for bad in ("../etc", "/etc", "app/../../x"):
        assert client.post("/api/projects", json=dict(name="x", kind="repo", target=bad, authorized=True)).status_code == 400
    assert client.post("/api/projects", json=dict(name="x", kind="repo", target="app", authorized=True)).status_code == 200


def test_external_domain_needs_verification(monkeypatch):
    monkeypatch.setattr(t, "_getaddrinfo", lambda h: ["93.184.216.34"])
    pid = mkproj(target="https://shop.example.com/"); p = client.get(f"/api/projects/{pid}").json()
    sc = p["scope"][0]; assert not p["verified"] and sc["value"] == "shop.example.com" and sc["instructions"]["dns_txt"]["name"] == "_vulnsense-verify.shop.example.com" and sc["instructions"]["dns_txt"]["value"].startswith("vulnsense-verify=")
    r = client.post(f"/api/projects/{pid}/scan", json={"profile": "quick"}); assert r.status_code == 403 and "verified" in r.json()["detail"].lower()
    monkeypatch.setattr(t, "_txt_lookup", lambda n: [])
    assert client.post(f"/api/projects/{pid}/scope/{sc['id']}/verify").json()["verified"] is False
    monkeypatch.setattr(t, "_txt_lookup", lambda n: [sc["instructions"]["dns_txt"]["value"]])
    assert client.post(f"/api/projects/{pid}/scope/{sc['id']}/verify").json() == {"verified": True, "method": "dns-txt", "message": "Ownership verified."}
    assert client.get(f"/api/projects/{pid}").json()["verified"] is True
    audit = client.get(f"/api/audit?project_id={pid}").json(); acts = [a["action"] for a in audit]; assert "scan_blocked" in acts and "scope_verify" in acts and "project_create" in acts


def test_verification_is_rechecked_at_scan_time(monkeypatch):
    """Ownership that was proven once but later disappears must block scanning."""
    from backend import engine
    monkeypatch.setattr(t, "_getaddrinfo", lambda h: ["93.184.216.34"]); pid = mkproj(target="https://later.example.org/"); sc = client.get(f"/api/projects/{pid}").json()["scope"][0]
    monkeypatch.setattr(t, "_txt_lookup", lambda n: [sc["instructions"]["dns_txt"]["value"]]); client.post(f"/api/projects/{pid}/scope/{sc['id']}/verify")
    monkeypatch.setattr(engine, "webchecks_probe", lambda s: 200); monkeypatch.setattr(engine, "run_scan", lambda ctx, steps: engine.REGISTRY.pop(ctx.scan_id, None))
    assert client.post(f"/api/projects/{pid}/scan", json={"profile": "quick"}).status_code == 200     # still proven -> allowed
    monkeypatch.setattr(t, "_txt_lookup", lambda n: [])
    assert client.post(f"/api/projects/{pid}/scan", json={"profile": "quick"}).status_code == 403    # record removed -> blocked
    monkeypatch.setattr(t, "_txt_lookup", lambda n: [sc["instructions"]["dns_txt"]["value"]]); monkeypatch.setattr(t, "_getaddrinfo", lambda h: ["127.0.0.1"])
    assert client.post(f"/api/projects/{pid}/scan", json={"profile": "quick"}).status_code == 403    # DNS now points at loopback -> blocked (rebinding)


def test_ip_and_cidr_scope_rules(monkeypatch):
    monkeypatch.setattr(t, "_getaddrinfo", lambda h: ["93.184.216.34"]); pid = mkproj(target="https://ip.example.net/")
    for bad in ("10.0.0.1", "169.254.169.254", "224.0.0.1", "127.0.0.1", "not-an-ip"):
        assert client.post(f"/api/projects/{pid}/scope", json={"kind": "ip", "value": bad}).status_code in (400, 403), bad
    assert client.post(f"/api/projects/{pid}/scope", json={"kind": "ip", "value": "198.51.100.7"}).status_code in (400, 403)   # TEST-NET is not public
    assert client.post(f"/api/projects/{pid}/scope", json={"kind": "cidr", "value": "8.8.8.0/24"}).status_code == 403          # CIDR only via admin allow-list
    r = client.post(f"/api/projects/{pid}/scope", json={"kind": "ip", "value": "93.184.216.34", "network_confirm": True}).json(); assert r["verified"] is False   # domain not verified yet
    monkeypatch.setenv("NMAP_ALLOWED_RANGES", "172.30.0.0/24"); assert client.post(f"/api/projects/{pid}/scope", json={"kind": "cidr", "value": "172.30.0.0/28"}).json()["verified"] is True


def test_finding_status_workflow_and_filters():
    pid = mkproj(name="wf"); sid, fid = insert_finding(pid)
    assert client.patch(f"/api/findings/{fid}/status", json={"status": "bogus"}).status_code == 400
    assert client.patch(f"/api/findings/{fid}/status", json={"status": "accepted_risk", "note": "ok for now"}).status_code == 200
    f = client.get(f"/api/findings/{fid}").json(); assert f["status"] == "accepted_risk" and f["status_note"] == "ok for now" and f["finding_id"] == f"VS-{fid:05d}" and f["status_label"] == "Accepted Risk"
    assert [x["id"] for x in client.get(f"/api/findings?scan_id={sid}&status=accepted_risk").json()] == [fid] and client.get(f"/api/findings?scan_id={sid}&status=open").json() == []
    assert client.get(f"/api/findings?scan_id={sid}&severity=high").json() == [] and len(client.get(f"/api/findings?scan_id={sid}&q=Test").json()) == 1
    assert client.get(f"/api/scans/{sid}").json()["score"] == 100                    # the only finding is now Accepted Risk, so it no longer reduces the score
    d = client.get(f"/api/dashboard?project_id={pid}").json(); assert d["status"]["accepted_risk"] == 1 and d["counts"]["medium"] == 0


def test_dashboard_and_pdf_report():
    pid = mkproj(name="dash"); sid, fid = insert_finding(pid, severity="high", title="Open redirect <script>alert(1)</script>", cwe="CWE-601")
    d = client.get(f"/api/dashboard?project_id={pid}").json(); assert d["counts"]["high"] == 1 and d["total"] == 1 and d["top"][0]["id"] == fid and d["score"] is not None
    r = client.get(f"/api/scans/{sid}/report.pdf"); assert r.status_code == 200 and r.content[:4] == b"%PDF" and len(r.content) > 3000 and "pdf" in r.headers["content-type"]
    assert client.get("/api/scans/99999/report.pdf").status_code == 404


def test_unknown_and_validation_errors_are_clean():
    assert client.get("/api/findings/99999").status_code == 404 and client.post("/api/projects/99999/scan", json={}).status_code == 404
    assert client.post("/api/scans/99999/cancel").status_code == 404


def test_static_frontend_served():
    assert "VulnSense" in client.get("/").text and client.get("/static/app.js").status_code == 200 and client.get("/static/app.css").status_code == 200


def test_status_reports_zap_state_clearly(monkeypatch):
    monkeypatch.setenv("ZAP_URL", "http://127.0.0.1:9")
    s = client.get("/api/status").json(); assert s["tools"]["zap"] is False and "not reachable" in s["zap_message"]
