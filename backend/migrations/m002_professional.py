"""Version 2: professional platform. Only ADDs columns/tables; existing rows are preserved and back-filled."""
import json
from ..db import add_column
from ..findings import compute_priority

LOCAL = {"localhost", "127.0.0.1", "::1"}


def upgrade(c):
    for col, decl in [("description", "TEXT"), ("source_path", "TEXT"), ("repo_url", "TEXT"),
                      ("include_subdomains", "INT DEFAULT 0"), ("authorized_at", "REAL")]:
        add_column(c, "projects", col, decl)
    for col, decl in [("profile", "TEXT DEFAULT 'legacy'"), ("stage", "TEXT"), ("progress", "INT DEFAULT 0"),
                      ("cancel_requested", "INT DEFAULT 0"), ("error", "TEXT"), ("scope", "TEXT"), ("discovery", "TEXT"), ("options", "TEXT")]:
        add_column(c, "scans", col, decl)
    for col, decl in [("cwe", "TEXT"), ("cve", "TEXT"), ("evidence", "TEXT"), ("impact", "TEXT"), ("remediation", "TEXT"),
                      ("verification", "TEXT"), ("ai_json", "TEXT"), ("sources", "TEXT"), ("aliases", "TEXT"),
                      ("priority", "REAL DEFAULT 0"), ("template_id", "TEXT")]:
        add_column(c, "findings", col, decl)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS scope(id INTEGER PRIMARY KEY, project_id INT, kind TEXT, value TEXT, include_subdomains INT DEFAULT 0,
      token TEXT, method TEXT, verified INT DEFAULT 0, verified_at REAL, last_check REAL, created REAL, UNIQUE(project_id,kind,value));
    CREATE TABLE IF NOT EXISTS finding_state(project_id INT, fp TEXT, tool TEXT, status TEXT DEFAULT 'open', note TEXT,
      first_detected REAL, last_detected REAL, first_scan INT, last_scan INT, last_profile TEXT, times_seen INT DEFAULT 1,
      reappeared INT DEFAULT 0, updated REAL, PRIMARY KEY(project_id,fp));
    CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY, ts REAL, actor TEXT, action TEXT, project_id INT, scan_id INT, detail TEXT);
    CREATE INDEX IF NOT EXISTS ix_findings_scan ON findings(scan_id);
    CREATE INDEX IF NOT EXISTS ix_findings_fp ON findings(fp);
    CREATE INDEX IF NOT EXISTS ix_scans_project ON scans(project_id);
    CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit_log(ts);""")

    # ---- back-fill from legacy data ----
    for p in c.execute("SELECT * FROM projects").fetchall():
        if p["authorized_at"] is None:
            c.execute("UPDATE projects SET authorized_at=? WHERE id=?", (p["created"], p["id"]))
        if p["kind"] == "web":
            from urllib.parse import urlparse
            host = (urlparse(p["target"]).hostname or "").lower()
            if host:  # legacy projects passed the old localhost/ALLOWED_TARGETS rule, so they are lab targets
                c.execute("INSERT OR IGNORE INTO scope(project_id,kind,value,verified,verified_at,method,created) VALUES(?,?,?,1,?,?,?)",
                          (p["id"], "domain", host, p["created"], "lab-allowlist", p["created"]))
        elif p["kind"] == "repo" and not p["source_path"]:
            c.execute("UPDATE projects SET source_path=? WHERE id=?", (p["target"], p["id"]))
    rows = c.execute("SELECT f.*, s.project_id pid, s.started st, s.status ss FROM findings f JOIN scans s ON s.id=f.scan_id ORDER BY s.id").fetchall()
    latest = {}
    for s in c.execute("SELECT id, project_id FROM scans WHERE status='complete' ORDER BY id"):
        latest[s["project_id"]] = s["id"]
    for f in rows:
        if not f["sources"]:
            c.execute("UPDATE findings SET sources=?, priority=? WHERE id=?",
                      (json.dumps([f["tool"]]), compute_priority(f["severity"], f["confidence"], 1), f["id"]))
        if not f["fp"]:
            continue
        st = c.execute("SELECT * FROM finding_state WHERE project_id=? AND fp=?", (f["pid"], f["fp"])).fetchone()
        if st:
            c.execute("UPDATE finding_state SET last_detected=?, last_scan=?, times_seen=times_seen+1 WHERE project_id=? AND fp=?",
                      (f["st"], f["scan_id"], f["pid"], f["fp"]))
        else:
            c.execute("INSERT INTO finding_state(project_id,fp,tool,status,first_detected,last_detected,first_scan,last_scan,last_profile,updated) VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (f["pid"], f["fp"], f["tool"], "open", f["st"], f["st"], f["scan_id"], f["scan_id"], "legacy", f["st"]))
    for s in c.execute("SELECT project_id, MAX(id) lid FROM scans WHERE status='complete' GROUP BY project_id"):
        c.execute("UPDATE finding_state SET status='fixed', note='Not present in the latest scan (migrated)' WHERE project_id=? AND last_scan<?", (s["project_id"], s["lid"]))
