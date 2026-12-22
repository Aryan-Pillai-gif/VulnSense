import json, sqlite3, glob, os, pytest
from backend import db as dbm
from backend.config import cfg

LEGACY = """
CREATE TABLE projects(id INTEGER PRIMARY KEY, name TEXT, kind TEXT, target TEXT, created REAL);
CREATE TABLE scans(id INTEGER PRIMARY KEY, project_id INT, started REAL, finished REAL, status TEXT, tools TEXT, score INT);
CREATE TABLE findings(id INTEGER PRIMARY KEY, scan_id INT, tool TEXT, rule TEXT, title TEXT, severity TEXT, orig_severity TEXT, confidence TEXT, file TEXT, line INT, snippet TEXT, detail TEXT, ref TEXT, fp TEXT, explanation TEXT);
INSERT INTO projects VALUES(1,'Juice','web','http://juice-shop:3000',1000),(2,'Fixture','repo','vuln-app',1001);
INSERT INTO scans VALUES(1,1,2000,2100,'complete','{"zap":"ok (2)"}',89),(2,1,3000,3100,'complete','{"zap":"ok (1)"}',97),(3,2,2500,2600,'failed','{}',NULL);
INSERT INTO findings(id,scan_id,tool,rule,title,severity,orig_severity,confidence,file,line,snippet,detail,ref,fp,explanation) VALUES
 (1,1,'zap','10038','CSP missing','medium','Medium','suspected','http://juice-shop:3000/',0,'','d','693','fpA','Old AI text'),
 (2,1,'zap','10202','CSRF','low','Low','suspected','http://juice-shop:3000/',0,'','d','352','fpB',NULL),
 (3,2,'zap','10038','CSP missing','medium','Medium','suspected','http://juice-shop:3000/',0,'','d','693','fpA',NULL);
"""


@pytest.fixture
def legacy(tmp_path, monkeypatch):
    p = tmp_path / "old.db"; c = sqlite3.connect(p); c.executescript(LEGACY); c.commit(); c.close()
    monkeypatch.setenv("VULNSENSE_DB", str(p)); return p


def test_legacy_database_migrates_without_data_loss(legacy):
    assert dbm.migrate() == [1, 2, 3]
    assert glob.glob(str(legacy) + "*.bak-*") or glob.glob(str(legacy.with_suffix("")) + ".bak-*"), "a backup copy must be made"
    with dbm.db() as c:
        assert c.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 2 and c.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 3 and c.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 3
        assert c.execute("SELECT explanation FROM findings WHERE id=1").fetchone()[0] == "Old AI text"
        assert c.execute("SELECT score FROM scans WHERE id=2").fetchone()[0] == 97
        for col in ("cwe", "cve", "evidence", "remediation", "ai_json", "priority"): assert dbm.has_column(c, "findings", col)
        assert dbm.has_column(c, "scans", "profile") and c.execute("SELECT profile FROM scans WHERE id=1").fetchone()[0] == "legacy"
        sc = c.execute("SELECT * FROM scope WHERE project_id=1").fetchone(); assert sc["value"] == "juice-shop" and sc["verified"] == 1 and sc["method"] == "lab-allowlist"
        assert c.execute("SELECT source_path FROM projects WHERE id=2").fetchone()[0] == "vuln-app"
        assert c.execute("SELECT authorized_at FROM projects WHERE id=1").fetchone()[0] == 1000
        a = c.execute("SELECT * FROM finding_state WHERE fp='fpA'").fetchone(); b = c.execute("SELECT * FROM finding_state WHERE fp='fpB'").fetchone()
        assert a["status"] == "open" and a["times_seen"] == 2 and a["first_detected"] == 2000 and a["last_detected"] == 3000   # still present in latest scan
        assert b["status"] == "fixed"                                                                                       # gone from latest scan
        assert json.loads(c.execute("SELECT sources FROM findings WHERE id=1").fetchone()[0]) == ["zap"]
        assert c.execute("SELECT COUNT(*) FROM authorizations").fetchone()[0] == 0 and c.execute("SELECT COUNT(*) FROM authorization_events").fetchone()[0] == 0   # new tables exist, empty


def test_migration_is_idempotent(legacy):
    dbm.migrate(); assert dbm.migrate() == []
    with dbm.db() as c: assert c.execute("SELECT COUNT(*) FROM finding_state").fetchone()[0] == 2


def test_fresh_database(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNSENSE_DB", str(tmp_path / "new.db")); assert dbm.migrate() == [1, 2, 3]
    assert not glob.glob(str(tmp_path / "*.bak-*"))


def test_old_app_data_visible_through_new_api(legacy, monkeypatch):
    dbm.migrate()
    from fastapi.testclient import TestClient
    from backend import main
    c = TestClient(main.app)
    r = c.get("/api/findings?scan_id=1").json(); assert len(r) == 2 and r[0]["explanation"] == "Old AI text" and r[0]["status"] in ("open", "fixed")
    assert c.get("/api/projects/1/compare").json()["resolved"][0]["rule"] == "10202"
    assert c.get("/api/scans/1/report.pdf").content[:4] == b"%PDF"


def test_v2_database_upgrades_to_v3_keeping_everything(legacy):
    """A database already at the previous release (version 2) gains only the new authorization tables."""
    import backend.db as d
    orig = d._migrations
    d._migrations = lambda: orig()[:2]
    try: assert dbm.migrate() == [1, 2]
    finally: d._migrations = orig
    with dbm.db() as c:
        assert c.execute("SELECT name FROM sqlite_master WHERE name='authorizations'").fetchone() is None
        before = [tuple(r) for r in c.execute("SELECT * FROM findings ORDER BY id")] + [tuple(r) for r in c.execute("SELECT * FROM scope ORDER BY id")]
    assert dbm.migrate() == [3]
    with dbm.db() as c:
        after = [tuple(r) for r in c.execute("SELECT * FROM findings ORDER BY id")] + [tuple(r) for r in c.execute("SELECT * FROM scope ORDER BY id")]
        assert before == after and c.execute("SELECT name FROM sqlite_master WHERE name='authorizations'").fetchone() and c.execute("SELECT MAX(version) FROM schema_version").fetchone()[0] == 3
    assert dbm.migrate() == []
