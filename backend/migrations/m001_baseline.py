"""Version 1: the original VulnSense schema. Idempotent, so it is safe on databases created by the old app."""

def upgrade(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, name TEXT, kind TEXT, target TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, project_id INT, started REAL, finished REAL, status TEXT, tools TEXT, score INT);
    CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, scan_id INT, tool TEXT, rule TEXT, title TEXT, severity TEXT,
      orig_severity TEXT, confidence TEXT, file TEXT, line INT, snippet TEXT, detail TEXT, ref TEXT, fp TEXT, explanation TEXT);""")
