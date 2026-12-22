"""End-to-end scans against a local stand-in website, a fake ZAP API and fake scanner binaries. Real Juice Shop / ZAP / Nuclei / Nmap are NOT used here."""
import json, os, stat, time
import pytest
from backend import engine, targets as t
from tests.helpers import client, mkproj, wait

NMAP_XML = '<nmaprun><host><address addr="127.0.0.1"/><ports><port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL" version="5.7"/></port></ports></host></nmaprun>'
PY = "#!/usr/bin/env python3\nimport sys, json, os\n"
FAKES = {
    "nmap": PY + f"print({NMAP_XML!r})\n",
    "semgrep": PY + 'root=sys.argv[-1]\nprint(json.dumps({"results":[{"check_id":"python.sqli","path":os.path.join(root,"app.py"),"start":{"line":2},"extra":{"message":"SQL injection via string concat","severity":"ERROR","metadata":{"cwe":["CWE-89: SQLi"],"confidence":"HIGH"}}}]}))\n',
    "gitleaks": PY + 'p=sys.argv[sys.argv.index("--report-path")+1]; src=sys.argv[sys.argv.index("--source")+1]\njson.dump([{"RuleID":"github-pat","Description":"GitHub PAT","File":src+"/app.py","StartLine":1}],open(p,"w"))\nsys.exit(1)\n',
    "osv-scanner": PY + 'root=sys.argv[-1]\nprint(json.dumps({"results":[{"source":{"path":os.path.join(root,"requirements.txt")},"packages":[{"package":{"name":"flask","version":"0.12.2"},"vulnerabilities":[{"id":"GHSA-1","summary":"DoS","aliases":["CVE-2018-1000656"],"database_specific":{"severity":"HIGH"},"details":"d"}]}]}]}))\nsys.exit(1)\n',
}


@pytest.fixture
def fakebin(tmp_path, monkeypatch):
    d = tmp_path / "bin"; d.mkdir()
    for n, src in FAKES.items():
        p = d / n; p.write_text(src); p.chmod(p.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{d}:{os.environ['PATH']}"); return d


def scan(pid, **b):
    r = client.post(f"/api/projects/{pid}/scan", json=b); assert r.status_code == 200, r.text; return r.json()["id"]
def rules(sid): return {f["rule"]: f for f in client.get(f"/api/findings?scan_id={sid}").json()}


def test_quick_scan_regression_juice_shop_stand_in(web, fakezap, tmp_path, monkeypatch):
    """Original demo flow (web project -> scan -> findings -> score -> PDF) still works."""
    (tmp_path / "empty").mkdir(); monkeypatch.setenv("NUCLEI_TEMPLATES", str(tmp_path / "empty"))   # no templates: nuclei is either absent or fails loudly
    pid = mkproj(target=web, name="quick"); sid = scan(pid, profile="quick"); s = wait(sid, 60)
    assert s["status"] == "complete" and s["progress"] == 100 and s["profile"] == "quick" and s["score"] is not None and s["score"] < 100
    assert s["tools"]["discovery"].startswith("ok") and s["tools"]["headers"].startswith("ok") and s["tools"]["zap"].startswith("ok")
    assert s["tools"]["tls"].startswith("skipped") and s["tools"]["nuclei"].startswith(("unavailable", "failed"))   # missing binary or missing templates: reported, never silently "ok"
    r = rules(sid); assert "cookie-flags-sid" in r and "hdr-version-disclosure" in r and "10202" in r                    # native + ZAP findings
    assert "exp-env" not in r                                                                                           # exposed-file checks are not part of Quick
    merged = r["10038"]; assert "hdr-csp-missing" not in r; assert sorted(merged["sources"]) == ["vulnsense-web", "zap"] and merged["aliases"]       # cross-scanner duplicate correlated
    assert "1" not in {f["rule"] for f in r.values()}                                                                   # ZAP false-positive alert dropped
    assert client.get(f"/api/scans/{sid}").json()["discovery"]["pages"] >= 3 and not any("elsewhere.example" in u for u in client.get(f"/api/scans/{sid}").json()["discovery"]["urls"])
    host = web.split("//")[1].split(":")[0]; ctxcalls = [c for c in fakezap["calls"] if c[0] == "context/action/includeInContext"]
    assert ctxcalls and host.replace(".", "\\.") in ctxcalls[0][1]["regex"] and not any(c[0] == "ascan/action/scan" for c in fakezap["calls"])      # no active scan in Quick
    assert any(c[0] == "context/action/removeContext" for c in fakezap["calls"])
    assert client.get(f"/api/scans/{sid}/report.pdf").content[:4] == b"%PDF"
    acts = [a["action"] for a in client.get(f"/api/audit?project_id={pid}").json()]; assert {"scan_start", "scan_complete"} <= set(acts)


def test_professional_scan_with_active_nmap_and_exposed_files(web, fakezap, fakebin):
    pid = mkproj(target=web, name="pro"); assert client.post(f"/api/projects/{pid}/scan", json={"profile": "professional", "allow_active": True}).status_code == 400    # needs explicit confirmation
    sid = scan(pid, profile="professional", allow_active=True, active_confirmed=True); s = wait(sid, 40)
    assert s["status"] == "complete" and s["options"]["allow_active"] is True and s["tools"]["nmap"].startswith("ok") and s["tools"]["exposed_files"].startswith("ok")
    r = rules(sid); assert r["exp-env"]["severity"] == "high" and r["exp-git"]["severity"] == "high" and r["exposed-3306"]["severity"] == "high" and "http-no-redirect" not in r
    assert "DB_PASSWORD" not in json.dumps(list(r.values()))                                   # secret values from the exposed file are never stored
    c = fakezap["calls"]; assert any(x[0] == "ascan/action/scan" for x in c) and any(x[0] == "ascan/action/disableScanners" and "30001" in x[1]["ids"] for x in c)
    assert any(x[0] == "ascan/action/setOptionMaxScanDurationInMins" for x in c)
    assert s["scope"]["network_ips"] == ["127.0.0.1"]


def test_professional_without_active_confirmation_runs_no_active_scan(web, fakezap, fakebin):
    sid = scan(mkproj(target=web, name="noact"), profile="professional"); s = wait(sid, 40)
    assert s["status"] == "complete" and s["options"]["allow_active"] is False and not any(x[0] == "ascan/action/scan" for x in fakezap["calls"])


def test_deep_scan_auth_headers_in_memory_only(web, fakezap, fakebin):
    pid = mkproj(target=web, name="deep"); assert client.post(f"/api/projects/{pid}/scan", json={"profile": "quick", "auth": {"type": "bearer", "token": "S3CRET"}}).status_code == 400
    for bad in ({"type": "header", "headers": {"X-A": "a\r\nInjected: 1"}}, {"type": "header", "headers": {"bad name": "x"}}, {"type": "nope"}, {"type": "bearer"}):
        assert client.post(f"/api/projects/{pid}/scan", json={"profile": "deep", "auth": bad}).status_code == 400, bad
    sid = scan(pid, profile="deep", auth={"type": "bearer", "token": "S3CRET-TOKEN-123"}); s = wait(sid, 60)
    assert s["status"] == "complete" and s["options"]["authenticated"] is True and s["tools"]["admin_methods"].startswith("ok")
    assert any(c[0] == "replacer/action/addRule" and c[1]["matchString"] == "Authorization" for c in fakezap["calls"]) and any(c[0] == "replacer/action/removeRule" for c in fakezap["calls"])
    from backend.db import db
    with db() as c:
        dump = json.dumps([list(map(str, r)) for r in c.execute("SELECT * FROM scans")] + [list(map(str, r)) for r in c.execute("SELECT * FROM audit_log")] + [list(map(str, r)) for r in c.execute("SELECT * FROM findings")])
    assert "S3CRET-TOKEN-123" not in dump                                                       # credentials never persisted or audited
    assert rules(sid)["http-methods"]["severity"] == "low"


def test_repo_scan_with_code_tools(fakebin):
    from backend.config import cfg
    (cfg.scan_root / "app" / "app.py").write_text("token='x'\nq='select'+x\n"); (cfg.scan_root / "app" / "requirements.txt").write_text("flask==0.12.2\n")
    pid = mkproj("repo", "app", name="repo"); sid = scan(pid); s = wait(sid)
    assert s["status"] == "complete" and set(s["tools"]) == {"semgrep", "gitleaks", "osv-scanner"} and all(v.startswith("ok") for v in s["tools"].values())
    r = rules(sid); assert r["python.sqli"]["cwe"] == "CWE-89" and r["github-pat"]["severity"] == "high" and r["GHSA-1"]["cve"] == "CVE-2018-1000656"
    pid2 = scan(pid); s2 = wait(pid2); cmp = client.get(f"/api/projects/{pid}/compare").json(); assert len(cmp["remaining"]) == 3 and cmp["resolved"] == [] and cmp["new"] == [] and cmp["score_change"] == 0


def test_missing_tools_reported_not_faked(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent"); (tmp_path / "x").mkdir()
    pid = mkproj("repo", "app", name="notools"); s = wait(scan(pid))
    assert s["status"] == "failed" and all(v.startswith("unavailable") for v in s["tools"].values()) and s["score"] is None


def test_cancel_running_scan_stops_zap(web, fakezap):
    fakezap["delay"]["spider"] = 1; sid = scan(mkproj(target=web, name="cancel"), profile="quick")
    time.sleep(1.2); assert client.post(f"/api/scans/{sid}/cancel").json() == {"ok": True}; s = wait(sid, 15)
    assert s["status"] == "cancelled" and s["score"] is None and any(c[0] == "spider/action/stop" for c in fakezap["calls"]) and sid not in engine.REGISTRY
    assert client.post(f"/api/scans/{sid}/cancel").status_code == 409
    assert "scan_cancel" in [a["action"] for a in client.get("/api/audit").json()]


def test_concurrency_and_rate_limits(web, fakezap, monkeypatch):
    fakezap["delay"]["spider"] = 1; monkeypatch.setenv("MAX_CONCURRENT_SCANS", "1"); pid = mkproj(target=web, name="conc")
    sid = scan(pid, profile="quick"); r = client.post(f"/api/projects/{pid}/scan", json={"profile": "quick"}); assert r.status_code == 429 and "concurrent" in r.json()["detail"]
    client.post(f"/api/scans/{sid}/cancel"); wait(sid, 15); monkeypatch.setenv("SCAN_STARTS_PER_HOUR", "1")
    assert client.post(f"/api/projects/{pid}/scan", json={"profile": "quick"}).status_code == 429


def test_unreachable_target_and_failed_zap_are_graceful(monkeypatch):
    pid = mkproj(target="http://127.0.0.1:9", name="down"); r = client.post(f"/api/projects/{pid}/scan", json={"profile": "quick"}); assert r.status_code == 502


def test_zap_down_is_reported_per_step(web, monkeypatch):
    monkeypatch.setenv("ZAP_URL", "http://127.0.0.1:9"); s = wait(scan(mkproj(target=web, name="zapdown"), profile="quick"))
    assert s["status"] == "complete" and s["tools"]["zap"].startswith("unavailable") and s["tools"]["headers"].startswith("ok")      # other scanners still deliver results


def test_rescan_status_tracking_through_api(web, fakezap):
    pid = mkproj(target=web, name="track"); s1 = wait(scan(pid, profile="quick"))
    from backend.db import db
    with db() as c: c.execute("UPDATE finding_state SET status='fixed' WHERE project_id=? AND fp IN (SELECT fp FROM findings WHERE scan_id=? AND rule='cookie-flags-sid')", (pid, s1["id"]))
    s2 = wait(scan(pid, profile="quick")); f = rules(s2["id"])["cookie-flags-sid"]
    assert f["status"] == "open" and f["reappeared"] == 1 and f["times_seen"] == 2                    # reappearance detected
    cmp = client.get(f"/api/projects/{pid}/compare").json(); assert any(x["rule"] == "cookie-flags-sid" for x in cmp["reappeared"]) and cmp["new"] == []


def test_stale_running_scans_marked_failed_on_restart():
    from backend.db import db
    with db() as c: sid = c.execute("INSERT INTO scans(project_id,started,status) VALUES(1,?, 'running')", (time.time(),)).lastrowid
    engine.mark_interrupted(); s = client.get(f"/api/scans/{sid}").json(); assert s["status"] == "failed" and "restart" in s["error"]


def test_partial_scanner_results_are_kept_and_never_trigger_auto_fix(web, fakezap, monkeypatch):
    """A scanner that times out keeps what it found, is labelled 'partial', and cannot cause open findings to be marked Fixed."""
    from backend.scanners.base import Partial
    from backend import findings as F
    pid = mkproj(target=web, name="partial"); s1 = wait(scan(pid, profile="quick"), 60)
    from backend.db import db
    nf = F.make("nuclei", "t1", "Old nuclei finding", "medium", "medium", "high", web + "/x"); 
    with db() as c:
        c.execute("INSERT INTO findings(scan_id,tool,rule,title,severity,fp,sources,aliases,priority,file) VALUES(?,?,?,?,?,?,?,?,?,?)", (s1["id"], "nuclei", "t1", nf["title"], "medium", nf["fp"], '["nuclei"]', "[]", 40, nf["file"]))
        c.execute("INSERT OR REPLACE INTO finding_state(project_id,fp,tool,status,first_detected,last_detected,first_scan,last_scan,last_profile) VALUES(?,?,?,?,?,?,?,?,?)", (pid, nf["fp"], "nuclei", "open", 1, 2, s1["id"], s1["id"], "quick"))
    kept = F.make("nuclei", "t2", "Found before timeout", "low", "low", "high", web + "/y")
    def partial(ctx): raise Partial([kept], "timed out before all templates ran; results are partial")
    monkeypatch.setitem(engine.STEP_FN, "nuclei", partial)
    s2 = wait(scan(pid, profile="quick"), 60)
    assert s2["status"] == "complete" and s2["tools"]["nuclei"].startswith("partial (1)") and "Found before timeout" in {f["title"] for f in client.get(f"/api/findings?scan_id={s2['id']}").json()}
    old = [f for f in client.get(f"/api/findings?scan_id={s1['id']}").json() if f["rule"] == "t1"][0]; assert old["status"] == "open"      # not auto-fixed by an incomplete run
