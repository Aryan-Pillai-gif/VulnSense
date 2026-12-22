"""Manual authorization: creation, validation, scope matching, expiry, revocation, enforcement and preservation of existing protections."""
import datetime as dt, json, shutil, subprocess, threading, time
import pytest
from backend import authorization as A, engine, targets as t
from backend.db import db
from tests.helpers import client, insert_finding


def day(n): return (dt.date.today() + dt.timedelta(days=n)).isoformat()
def body(**kw):
    d = dict(person_name="Jane Doe", organization="Acme Ltd", contact_email="jane@acme-example.com", permission_confirmed=True, expires_at=day(30), include_subdomains=False)
    d.update(kw); return d
def pub(monkeypatch, ip="93.184.216.34"): monkeypatch.setattr(t, "_getaddrinfo", lambda h: [ip])
def proj_manual(monkeypatch, target="https://shop.acme-example.com", name="m", manual=None, **kw):
    pub(monkeypatch)
    r = client.post("/api/projects", json=dict(name=name, kind="web", target=target, authorized=True, auth_method="manual", manual=manual if manual is not None else body(), **kw))
    assert r.status_code == 200, r.text; return r.json()
def proj_verify(monkeypatch, target="https://other.acme-example.org", name="v"):
    pub(monkeypatch); r = client.post("/api/projects", json=dict(name=name, kind="web", target=target, authorized=True)); assert r.status_code == 200; return r.json()["id"]
def scan(pid, **b): return client.post(f"/api/projects/{pid}/scan", json=dict(profile="quick", **b))
def authz(pid): return client.get(f"/api/authorizations?project_id={pid}").json()
def set_db(sql, *a):
    with db() as c: c.execute(sql, a)


@pytest.fixture
def stub(monkeypatch):
    """Accept the scan up to the point of launching scanners (no network): lets us inspect what the engine decided."""
    cap = []
    monkeypatch.setattr(engine, "webchecks_probe", lambda s: 200)
    def fake_run(ctx, steps):
        cap.append(ctx); engine.REGISTRY.pop(ctx.scan_id, None); engine._set(ctx.scan_id, status="cancelled", finished=time.time())
    monkeypatch.setattr(engine, "run_scan", fake_run); return cap


# ---------- creation ----------
def test_create_project_with_manual_authorization(monkeypatch):
    r = proj_manual(monkeypatch); pid = r["id"]; assert r["authorization_id"] and r["verified"] is False
    p = client.get(f"/api/projects/{pid}").json(); a = p["manual_authorizations"][0]
    assert p["authorized"] is True and p["authorization_label"] == "manual" and "manual authorization" in p["authorization_basis"]
    assert a["status"] == "active" and a["domain"] == "shop.acme-example.com" and a["scope_text"] == "shop.acme-example.com only" and a["person_name"] == "Jane Doe" and a["organization"] == "Acme Ltd"
    assert a["contact_email"] == "jane@acme-example.com" and a["days_left"] in (29, 30) and a["permission_confirmed_at"] and a["starts_at"] <= time.time() < a["expires_at"]
    assert p["scope"][0]["instructions"]["dns_txt"]["name"] == "_vulnsense-verify.shop.acme-example.com"     # DNS / HTTP alternatives remain available


def test_organization_is_optional_and_domain_defaults_to_target(monkeypatch):
    r = proj_manual(monkeypatch, name="noorg", manual=body(organization="")); a = authz(r["id"])[0]; assert a["organization"] == "" and a["domain"] == "shop.acme-example.com"


def test_add_authorization_to_existing_project_and_subdomain_scope(monkeypatch):
    pid = proj_verify(monkeypatch); assert client.get(f"/api/projects/{pid}").json()["authorized"] is False
    r = client.post(f"/api/projects/{pid}/authorizations", json=body(domain="acme-example.org", include_subdomains=True)); assert r.status_code == 200
    p = client.get(f"/api/projects/{pid}").json(); assert p["authorized"] is True and p["manual_authorizations"][0]["scope_text"] == "acme-example.org and all subdomains"


@pytest.mark.parametrize("patch,msg", [
    ({"permission_confirmed": False}, "permission"), ({"person_name": "J"}, "full name"), ({"person_name": "Jane <script>"}, "full name"), ({"person_name": ""}, "full name"),
    ({"contact_email": "not-an-email"}, "email"), ({"contact_email": ""}, "email"), ({"contact_email": "a@b"}, "email"), ({"organization": "x" * 200}, "Organization"),
    ({"expires_at": ""}, "expiration"), ({"expires_at": day(-1)}, "future"), ({"expires_at": "garbage"}, "Invalid"), ({"expires_at": day(500)}, "at most"),
    ({"starts_at": day(10), "expires_at": day(5)}, "after the start"), ({"starts_at": day(-400)}, "year in the past"),
    ({"domain": "8.8.8.8"}, "domain names only"), ({"domain": "10.0.0.0/24"}, "Enter only a domain"), ({"domain": "[::1]"}, "domain names only"),
    ({"domain": "co.uk"}, "public suffix"), ({"domain": "com"}, "full domain"), ({"domain": "github.io"}, "shared hosting"), ({"domain": "intranet.local"}, "public domain suffix"),
    ({"domain": "localhost"}, "pre-approved"), ({"domain": "juice-shop"}, "pre-approved"), ({"domain": "acme.com/path?x=1"}, "Enter only"), ({"domain": "acme.com:8080"}, "Enter only")])
def test_validation_rejects_bad_input_without_creating_anything(monkeypatch, patch, msg):
    n = len(client.get("/api/projects").json()); pub(monkeypatch)
    r = client.post("/api/projects", json=dict(name="bad", kind="web", target="https://shop.acme-example.com", authorized=True, auth_method="manual", manual=body(**patch)))
    assert r.status_code == 400 and msg.lower() in r.json()["detail"].lower(), r.text
    assert len(client.get("/api/projects").json()) == n          # atomic: no half-created project


def test_manual_rejected_for_lab_repo_and_non_covering_domain(monkeypatch):
    assert client.post("/api/projects", json=dict(name="x", kind="web", target="http://localhost:3000", authorized=True, auth_method="manual", manual=body())).status_code == 400
    assert client.post("/api/projects", json=dict(name="x", kind="repo", target="app", authorized=True, auth_method="manual", manual=body())).status_code == 400
    assert client.post("/api/projects", json=dict(name="x", kind="web", target="https://a.example.com", authorized=True, auth_method="manual")).status_code == 400      # details missing
    pub(monkeypatch); r = client.post("/api/projects", json=dict(name="x", kind="web", target="https://shop.acme-example.com", authorized=True, auth_method="manual", manual=body(domain="other-example.com")))
    assert r.status_code == 400 and "does not cover" in r.json()["detail"]
    assert client.post("/api/projects", json=dict(name="x", kind="web", target="http://169.254.169.254/", authorized=True, auth_method="manual", manual=body())).status_code in (400, 403)


def test_wildcard_prefix_means_subdomains():
    assert A.normalise_domain("*.Acme-Example.com") == ("acme-example.com", True) and A.normalise_domain("https://WWW.acme-example.com/x") == ("www.acme-example.com", False)


# ---------- status model ----------
def test_status_boundaries():
    a = dict(starts_at=100.0, expires_at=200.0, revoked_at=None)
    assert [A.status_of(a, n) for n in (99.9, 100.0, 150, 200.0, 200.1)] == ["pending", "active", "active", "active", "expired"]
    assert A.status_of(dict(a, revoked_at=150.0), 150) == "revoked" and A.status_of(dict(a, revoked_at=150.0), 99) == "revoked"


def test_date_parsing_expiry_is_end_of_day_utc():
    assert A.parse_when("2030-05-01", end_of_day=True) - A.parse_when("2030-05-01") == 86399
    assert A.parse_when("2030-05-01T10:00:00Z") == A.parse_when("2030-05-01T12:00:00+02:00") == A.parse_when("2030-05-01T10:00:00")


def test_max_duration_is_configurable(monkeypatch):
    monkeypatch.setenv("MANUAL_AUTH_MAX_DAYS", "10"); pub(monkeypatch)
    r = client.post("/api/projects", json=dict(name="d", kind="web", target="https://shop.acme-example.com", authorized=True, auth_method="manual", manual=body(expires_at=day(20))))
    assert r.status_code == 400 and "at most 10 days" in r.json()["detail"]


@pytest.mark.parametrize("host,sub,expect", [("example.com", 0, True), ("www.example.com", 0, False), ("www.example.com", 1, True), ("a.b.example.com", 1, True), ("evilexample.com", 1, False),
                                             ("example.com.evil.com", 1, False), ("EXAMPLE.com.", 0, True), ("example.org", 1, False), ("com", 1, False)])
def test_scope_matching(host, sub, expect): assert A.covers(dict(domain="example.com", include_subdomains=sub), host) is expect


# ---------- enforcement ----------
def test_authorized_scan_accepted_and_recorded(monkeypatch, stub):
    pid = proj_manual(monkeypatch, name="ok")["id"]
    monkeypatch.setattr(t, "_txt_lookup", lambda n: (_ for _ in ()).throw(AssertionError("DNS must not be needed for a manual authorization")))
    r = scan(pid); assert r.status_code == 200, r.text; sid = r.json()["id"]; ctx = stub[-1]; a = authz(pid)[0]
    assert ctx.scope["authorization"]["method"] == "manual" and ctx.scope["authorization"]["id"] == a["id"] and ctx.deadline <= a["expires_at"] + 1
    assert ctx.scope["network_ips"] == []                                                  # no network/IP expansion from a domain authorization
    s = client.get(f"/api/scans/{sid}").json(); assert s["scope"]["authorization"]["person"] == "Jane Doe" and s["options"]["authorization"] == {"method": "manual", "id": a["id"]}
    assert any(e["event"] == "used_for_scan" and e["detail"]["scan_id"] == sid for e in client.get(f"/api/authorizations/history?authorization_id={a['id']}").json())
    au = [x for x in client.get(f"/api/audit?project_id={pid}").json() if x["action"] == "scan_start"][0]; assert au["detail"]["authorization_method"] == "manual" and au["detail"]["authorization_id"] == a["id"]


def test_unauthorized_scan_rejected_server_side(monkeypatch, stub):
    pid = proj_verify(monkeypatch); monkeypatch.setattr(t, "_txt_lookup", lambda n: [])
    r = scan(pid); assert r.status_code == 403 and "manual authorization" in r.json()["detail"].lower() and not stub
    assert "scan_blocked" in [x["action"] for x in client.get(f"/api/audit?project_id={pid}").json()]


def test_expired_authorization_cannot_start_scans(monkeypatch, stub):
    pid = proj_manual(monkeypatch, name="exp")["id"]; monkeypatch.setattr(t, "_txt_lookup", lambda n: [])
    assert scan(pid).status_code == 200
    set_db("UPDATE authorizations SET expires_at=? WHERE project_id=?", time.time() - 5, pid)
    r = scan(pid); assert r.status_code == 403 and "expired" in r.json()["detail"] and len(stub) == 1
    a = authz(pid)[0]; assert a["status"] == "expired" and client.get(f"/api/projects/{pid}").json()["authorized"] is False
    assert any(e["event"] == "scan_blocked" and e["detail"]["status"] == "expired" for e in client.get(f"/api/authorizations/history?project_id={pid}").json())


def test_not_yet_started_authorization_cannot_scan(monkeypatch, stub):
    r = proj_manual(monkeypatch, name="pend", manual=body(starts_at=day(3), expires_at=day(30))); pid = r["id"]; monkeypatch.setattr(t, "_txt_lookup", lambda n: [])
    assert authz(pid)[0]["status"] == "pending"
    x = scan(pid); assert x.status_code == 403 and "pending" in x.json()["detail"] and not stub


def test_revocation_blocks_scans_and_is_permanent(monkeypatch, stub):
    pid = proj_manual(monkeypatch, name="rev")["id"]; a = authz(pid)[0]; monkeypatch.setattr(t, "_txt_lookup", lambda n: [])
    assert scan(pid).status_code == 200
    assert client.post(f"/api/authorizations/{a['id']}/revoke", json={"reason": "contract ended"}).json()["ok"] is True
    a2 = authz(pid)[0]; assert a2["status"] == "revoked" and a2["revoke_reason"] == "contract ended" and a2["revoked_at"] and client.get(f"/api/projects/{pid}").json()["authorized"] is False
    r = scan(pid); assert r.status_code == 403 and "revoked" in r.json()["detail"] and len(stub) == 1
    assert client.post(f"/api/authorizations/{a['id']}/revoke", json={}).status_code == 409 and client.post("/api/authorizations/99999/revoke", json={}).status_code == 404
    assert client.patch(f"/api/authorizations/{a['id']}", json={"expires_at": day(5)}).status_code in (404, 405)       # no way to reactivate
    ev = [e["event"] for e in client.get(f"/api/authorizations/history?authorization_id={a['id']}").json()]; assert {"created", "used_for_scan", "revoked", "scan_blocked"} <= set(ev)
    assert "authorization_revoke" in [x["action"] for x in client.get(f"/api/audit?project_id={pid}").json()]


def test_revoking_cancels_running_scan(monkeypatch):
    pid = proj_manual(monkeypatch, name="revrun")["id"]; a = authz(pid)[0]; seen = {}
    monkeypatch.setattr(engine, "webchecks_probe", lambda s: 200)
    def slow(ctx, steps):
        seen["ctx"] = ctx; seen["cancelled"] = ctx.cancel.wait(10); engine.REGISTRY.pop(ctx.scan_id, None); engine._set(ctx.scan_id, status="cancelled", finished=time.time())
    monkeypatch.setattr(engine, "run_scan", slow); sid = scan(pid).json()["id"]
    for _ in range(50):
        if "ctx" in seen: break
        time.sleep(0.05)
    r = client.post(f"/api/authorizations/{a['id']}/revoke", json={"reason": "stop"}).json(); time.sleep(0.3)
    assert r["cancelled_scans"] == [sid] and seen["cancelled"] is True


def test_authorization_is_bound_to_its_project(monkeypatch, stub):
    p1 = proj_manual(monkeypatch, name="own")["id"]; pub(monkeypatch); monkeypatch.setattr(t, "_txt_lookup", lambda n: [])
    p2 = client.post("/api/projects", json=dict(name="clone", kind="web", target="https://shop.acme-example.com", authorized=True)).json()["id"]    # same domain, no authorization of its own
    assert scan(p1).status_code == 200 and scan(p2).status_code == 403


def test_authorization_for_other_domain_or_missing_subdomain_scope_does_not_apply(monkeypatch, stub):
    pid = proj_verify(monkeypatch, target="https://app.acme-example.org", name="scope"); monkeypatch.setattr(t, "_txt_lookup", lambda n: [])
    client.post(f"/api/projects/{pid}/authorizations", json=body(domain="acme-example.org", include_subdomains=False))
    assert scan(pid).status_code == 403                                                    # subdomain not authorised
    client.post(f"/api/projects/{pid}/authorizations", json=body(domain="unrelated-example.net", include_subdomains=True))
    assert scan(pid).status_code == 403                                                    # other domain does not help
    client.post(f"/api/projects/{pid}/authorizations", json=body(domain="acme-example.org", include_subdomains=True))
    assert scan(pid).status_code == 200                                                    # explicit subdomain scope does


def test_engine_scope_only_contains_authorised_hosts(monkeypatch):
    pid = proj_manual(monkeypatch, name="hosts", manual=body(include_subdomains=False))["id"]
    with db() as c: sc = engine.build_scope(dict(c.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()), c)
    f = sc["in_scope"]; assert f("shop.acme-example.com") and not f("acme-example.com") and not f("evil.com") and not f("169.254.169.254") and not f("x.shop.acme-example.com") and sc["network_ips"] == []
    assert sc["hosts"] == ["shop.acme-example.com"] and sc["authorization"]["method"] == "manual"


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "::1"])
def test_ssrf_and_dns_rebinding_protection_still_applies_with_manual_authorization(monkeypatch, stub, ip):
    pid = proj_manual(monkeypatch, name="rebind")["id"]
    pub(monkeypatch, ip)                                                                   # DNS now points somewhere forbidden
    r = scan(pid); assert r.status_code == 403 and "ssrf" in r.json()["detail"].lower() and not stub


def test_redirects_cannot_leave_authorised_scope(monkeypatch):
    from backend import safehttp
    pid = proj_manual(monkeypatch, name="redir")["id"]
    with db() as c: sc = engine.build_scope(dict(c.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()), c)
    assert not sc["in_scope"]("evil.example")
    class FakeSession:
        def request(self, *a, **k): raise AssertionError("must not connect to an out-of-scope host")
    with pytest.raises(safehttp.OutOfScope): safehttp.fetch("http://evil.example/", sc["in_scope"], sess=FakeSession())


def test_no_ip_or_range_authorization(monkeypatch):
    pid = proj_verify(monkeypatch)
    for d in ("93.184.216.34", "93.184.216.0/24", "0.0.0.0/0", "*.com", "*"):
        assert client.post(f"/api/projects/{pid}/authorizations", json=body(domain=d, include_subdomains=True)).status_code == 400, d
    assert authz(pid) == []


def test_dns_verification_still_works_alongside_and_after_manual_expiry(monkeypatch, stub):
    pid = proj_manual(monkeypatch, name="both")["id"]; tok = client.get(f"/api/projects/{pid}").json()["scope"][0]["instructions"]["dns_txt"]["value"]
    monkeypatch.setattr(t, "_txt_lookup", lambda n: [tok])
    assert scan(pid).status_code == 200 and stub[-1].scope["authorization"]["method"] == "manual"          # manual wins while active
    set_db("UPDATE authorizations SET expires_at=? WHERE project_id=?", time.time() - 5, pid)
    assert scan(pid).status_code == 200 and stub[-1].scope["authorization"]["method"] == "dns-txt"          # falls back to DNS ownership proof


def test_rate_limits_preserved(monkeypatch, stub):
    pid = proj_manual(monkeypatch, name="rl")["id"]; monkeypatch.setenv("SCAN_STARTS_PER_HOUR", "1")
    assert scan(pid).status_code == 200 and scan(pid).status_code == 429
    t.limiter.hits.clear(); monkeypatch.setenv("VERIFY_ATTEMPTS_PER_HOUR", "2"); pub(monkeypatch)
    codes = [client.post(f"/api/projects/{pid}/authorizations", json=body()).status_code for _ in range(3)]; assert codes == [200, 200, 429]


def test_concurrency_limit_preserved(monkeypatch):
    pid = proj_manual(monkeypatch, name="cc")["id"]; monkeypatch.setenv("MAX_CONCURRENT_SCANS", "1"); monkeypatch.setattr(engine, "webchecks_probe", lambda s: 200); started = []
    def hold(ctx, steps): started.append(ctx); ctx.cancel.wait(5); engine.REGISTRY.pop(ctx.scan_id, None); engine._set(ctx.scan_id, status="cancelled", finished=time.time())
    monkeypatch.setattr(engine, "run_scan", hold); r1 = scan(pid); r2 = scan(pid)
    assert r1.status_code == 200 and r2.status_code == 429 and "concurrent" in r2.json()["detail"]
    started[0].cancel.set(); time.sleep(0.3)


def test_audit_log_and_privacy(monkeypatch, stub):
    pid = proj_manual(monkeypatch, name="aud")["id"]; a = authz(pid)[0]; scan(pid); client.post(f"/api/authorizations/{a['id']}/revoke", json={"reason": "done"})
    log = client.get(f"/api/audit?project_id={pid}&limit=100").json(); acts = [x["action"] for x in log]
    assert {"project_create", "authorization_create", "scan_start", "authorization_revoke"} <= set(acts)
    assert "jane@acme-example.com" not in json.dumps(log)          # personal contact details stay in the authorization record, not the general audit log


def test_history_endpoints_and_listing(monkeypatch):
    pid = proj_manual(monkeypatch, name="hist")["id"]; a = authz(pid)[0]
    allv = client.get("/api/authorizations").json(); assert any(x["id"] == a["id"] and x["project"] == "hist" for x in allv)
    h = client.get(f"/api/authorizations/history?project_id={pid}").json(); assert h[-1]["event"] == "created" and h[-1]["detail"]["person"] == "Jane Doe" and h[-1]["domain"] == "shop.acme-example.com"


def test_deleting_project_removes_its_authorizations_but_keeps_audit(monkeypatch):
    pid = proj_manual(monkeypatch, name="del")["id"]; client.delete(f"/api/projects/{pid}")
    assert authz(pid) == [] and client.get(f"/api/authorizations/history?project_id={pid}").json() == [] and "authorization_create" in [x["action"] for x in client.get(f"/api/audit?project_id={pid}").json()]


@pytest.mark.skipif(not shutil.which("pdftotext"), reason="pdftotext not available")
def test_pdf_report_states_authorization_basis(monkeypatch, tmp_path):
    pid = proj_manual(monkeypatch, name="pdf")["id"]; a = authz(pid)[0]; sid, _ = insert_finding(pid)
    snap = {"hosts": ["shop.acme-example.com"], "network_ips": [], "has_source": False, "lab": False, "profile": "quick",
            "authorization": {"method": "manual", "id": a["id"], "person": a["person_name"], "organization": a["organization"], "starts_at": a["starts_at"], "expires_at": a["expires_at"], "domain": a["domain"], "include_subdomains": False}}
    set_db("UPDATE scans SET scope=? WHERE id=?", json.dumps(snap), sid)
    f = tmp_path / "r.pdf"; f.write_bytes(client.get(f"/api/scans/{sid}/report.pdf").content)
    txt = subprocess.run(["pdftotext", "-layout", str(f), "-"], capture_output=True, text=True).stdout.replace("\n", " ")
    assert "Manual authorization" in txt and "Jane Doe" in txt and "Acme Ltd" in txt and "shop.acme-example.com" in txt and "Authorised external target" in txt


def test_frontend_files_reference_authorization_ui():
    import pathlib
    js = (pathlib.Path(__file__).resolve().parents[1] / "static" / "app.js").read_text()
    for needle in ("Authorizations", "revokeAuth", "/authorizations", "auth_method", "permission_confirmed"): assert needle in js, needle
