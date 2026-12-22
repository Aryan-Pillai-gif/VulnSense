"""Version 3: manual authorization records and their history. Only ADDs tables; existing projects, scans, findings are untouched.
Existing projects keep working through their current DNS/HTTP/lab scope entries."""


def upgrade(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS authorizations(
      id INTEGER PRIMARY KEY, project_id INT NOT NULL, method TEXT NOT NULL DEFAULT 'manual', domain TEXT NOT NULL,
      include_subdomains INT NOT NULL DEFAULT 0, person_name TEXT, organization TEXT, contact_email TEXT,
      permission_confirmed_at REAL, starts_at REAL NOT NULL, expires_at REAL NOT NULL,
      created REAL, created_by TEXT, revoked_at REAL, revoked_by TEXT, revoke_reason TEXT);
    CREATE TABLE IF NOT EXISTS authorization_events(
      id INTEGER PRIMARY KEY, authorization_id INT, project_id INT, ts REAL, actor TEXT, event TEXT, detail TEXT);
    CREATE INDEX IF NOT EXISTS ix_authz_project ON authorizations(project_id);
    CREATE INDEX IF NOT EXISTS ix_authz_events_auth ON authorization_events(authorization_id);
    CREATE INDEX IF NOT EXISTS ix_authz_events_project ON authorization_events(project_id);""")
