import json, pytest
from backend import db as dbm, findings as F
from backend.config import cfg


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNSENSE_DB", str(tmp_path / "f.db")); dbm.migrate()
    with dbm.db() as c:
        c.execute("INSERT INTO projects(id,name,kind,target,created) VALUES(1,'p','web','http://x',0)"); yield c


def mk(tool="zap", rule="r1", sev="medium", file="http://x/a", cwe="", conf="medium"): return F.make(tool, rule, f"t-{rule}", sev, sev, conf, file, cwe=cwe)
def scan(c, i, profile="quick"): c.execute("INSERT INTO scans(id,project_id,started,status,profile) VALUES(?,?,?,?,?)", (i, 1, i * 100, "complete", profile))
def state(c, fp): return dict(c.execute("SELECT * FROM finding_state WHERE fp=?", (fp,)).fetchone())


def test_lifecycle_open_fixed_reappeared(conn):
    a, b = mk(rule="A"), mk(rule="B")
    scan(conn, 1); F.update_state(conn, 1, 1, "quick", 100, [a, b], {"zap"})
    scan(conn, 2); F.update_state(conn, 1, 2, "quick", 200, [b], {"zap"})
    assert state(conn, a["fp"])["status"] == "fixed" and state(conn, b["fp"])["status"] == "open" and state(conn, b["fp"])["times_seen"] == 2
    scan(conn, 3); F.update_state(conn, 1, 3, "quick", 300, [a, b], {"zap"})
    s = state(conn, a["fp"]); assert s["status"] == "open" and s["reappeared"] == 1 and s["first_detected"] == 100 and s["last_detected"] == 300


def test_not_fixed_when_tool_did_not_run_or_coverage_lower(conn):
    a = mk(rule="A"); scan(conn, 1, "professional"); F.update_state(conn, 1, 1, "professional", 100, [a], {"zap"})
    scan(conn, 2, "professional"); F.update_state(conn, 1, 2, "professional", 200, [], {"nuclei"})          # zap did not run successfully
    assert state(conn, a["fp"])["status"] == "open"
    scan(conn, 3, "quick"); F.update_state(conn, 1, 3, "quick", 300, [], {"zap"})                            # quick scan covers less than professional
    assert state(conn, a["fp"])["status"] == "open"
    scan(conn, 4, "deep"); F.update_state(conn, 1, 4, "deep", 400, [], {"zap"})
    assert state(conn, a["fp"])["status"] == "fixed"


def test_accepted_risk_and_false_positive_never_auto_changed(conn):
    a, b = mk(rule="A"), mk(rule="B"); scan(conn, 1); F.update_state(conn, 1, 1, "quick", 100, [a, b], {"zap"})
    conn.execute("UPDATE finding_state SET status='accepted_risk' WHERE fp=?", (a["fp"],)); conn.execute("UPDATE finding_state SET status='false_positive' WHERE fp=?", (b["fp"],))
    scan(conn, 2); F.update_state(conn, 1, 2, "quick", 200, [], {"zap"}); scan(conn, 3); F.update_state(conn, 1, 3, "quick", 300, [a, b], {"zap"})
    assert state(conn, a["fp"])["status"] == "accepted_risk" and state(conn, b["fp"])["status"] == "false_positive"


def test_score_ignores_suppressed():
    rows = [{"severity": "high", "status": "open"}, {"severity": "high", "status": "accepted_risk"}, {"severity": "critical", "status": "false_positive"}, {"severity": "low", "status": "fixed"}]
    assert F.compute_score(rows) == 100 - 8 and F.compute_score([{"severity": "critical", "status": "open"}] * 10) == 0


def test_correlation_merges_cross_scanner_duplicates_only():
    z, n = mk("zap", "10038", "medium", "http://x/a?q=1", "693"), mk("nuclei", "csp", "low", "http://x/a", "CWE-693", "high")
    z2 = mk("zap", "10038", "medium", "http://x/b", "693"); z3 = mk("zap", "10038b", "medium", "http://x/b?p=2", "693")
    out = F.correlate([z, n, z2, z3]); assert len(out) == 3
    m = [o for o in out if len(o["sources"]) == 2][0]; assert m["tool"] == "zap" and m["aliases"] == [n["fp"]] and "Also reported by" in m["detail"]


def test_priority_orders_sensibly():
    p = F.compute_priority
    assert p("critical", "confirmed") > p("high", "confirmed") > p("high", "suspected") > p("medium", "confirmed") > p("info", "confirmed")
    assert p("high", "medium", 2) > p("high", "medium", 1) and p("low", "high", 1, reappeared=1) > p("low", "high", 1) and p("critical", "confirmed", 9, 1) <= 100


def test_fingerprint_compatible_with_original_formula():
    import hashlib
    assert F.fingerprint("zap", "10038", "http://x/", "CSP") == hashlib.sha1(b"zap|10038|http://x/|CSP").hexdigest()[:16]
    assert F.fingerprint("semgrep", "r", "a.py", "anything") == hashlib.sha1(b"semgrep|r|a.py|").hexdigest()[:16]


def test_compare_scans(conn):
    a, b, c_ = mk(rule="A"), mk(rule="B"), mk(rule="C")
    for sid, fs in ((1, [a, b]), (2, [b, c_])):
        scan(conn, sid)
        for f in fs: conn.execute("INSERT INTO findings(scan_id,tool,rule,title,severity,fp,sources,aliases) VALUES(?,?,?,?,?,?,'[]','[]')", (sid, f["tool"], f["rule"], f["title"], f["severity"], f["fp"]))
        F.update_state(conn, 1, sid, "quick", sid * 100, fs, {"zap"})
    conn.execute("UPDATE scans SET score=90 WHERE id=1"); conn.execute("UPDATE scans SET score=95 WHERE id=2")
    r = F.compare_scans(conn, 1)
    assert [x["rule"] for x in r["resolved"]] == ["A"] and [x["rule"] for x in r["new"]] == ["C"] and [x["rule"] for x in r["remaining"]] == ["B"] and r["score_change"] == 5
    assert F.compare_scans(conn, 1, 2, 1)["latest"] == 2 and F.compare_scans(conn, 99) is None


@pytest.mark.parametrize("raw,exp", [(79, "CWE-79"), ("CWE-79: XSS", "CWE-79"), (["CWE-89: SQLi", "CWE-564"], "CWE-89,CWE-564"), ("-1", ""), ("0", ""), ("", ""), (None, "")])
def test_cwe_normalisation(raw, exp): assert F.norm_cwe(raw) == exp
