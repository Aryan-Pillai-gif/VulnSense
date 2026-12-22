import time
from fastapi.testclient import TestClient
from backend import main
client = TestClient(main.app)


def mkproj(kind="web", target="http://127.0.0.1:1", name="p", **kw):
    r = client.post("/api/projects", json=dict(name=name, kind=kind, target=target, authorized=True, **kw)); assert r.status_code == 200, r.text; return r.json()["id"]


def wait(sid, timeout=20):
    t0 = time.time()
    while time.time() - t0 < timeout:
        s = client.get(f"/api/scans/{sid}").json()
        if s["status"] != "running": return s
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


def insert_finding(pid, **kw):
    from backend.db import db
    with db() as c:
        sid = c.execute("INSERT INTO scans(project_id,started,finished,status,profile,score) VALUES(?,?,?,?,?,?)", (pid, time.time(), time.time(), "complete", "quick", 90)).lastrowid
        d = dict(tool="zap", rule="r", title="Test finding", severity="medium", orig_severity="Medium", confidence="medium", file="http://x/a", line=0, detail="Cookie lacks HttpOnly", evidence="Set-Cookie: sid (value not recorded)", fp="fp" + str(sid), sources='["zap"]', aliases="[]", priority=40)
        d.update(kw); c.execute(f"INSERT INTO findings(scan_id,{','.join(d)}) VALUES(?,{','.join('?' * len(d))})", (sid, *d.values()))
        fid = c.execute("SELECT MAX(id) m FROM findings").fetchone()["m"]
        c.execute("INSERT INTO finding_state(project_id,fp,tool,status,first_detected,last_detected,first_scan,last_scan,last_profile) VALUES(?,?,?,?,?,?,?,?,?)", (pid, d["fp"], d["tool"], "open", 1, 2, sid, sid, "quick"))
    return sid, fid
