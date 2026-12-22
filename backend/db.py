"""SQLite access, versioned migrations and the audit log."""
import json, shutil, sqlite3, sys, time
from contextlib import contextmanager
from pathlib import Path
from .config import cfg
from .logging_setup import log


def connect():
    Path(cfg.VULNSENSE_DB).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(cfg.VULNSENSE_DB, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA busy_timeout=30000")
    return c


@contextmanager
def db():
    c = connect()
    try:
        yield c; c.commit()
    except Exception:
        c.rollback(); raise
    finally:
        c.close()


def audit(action, actor="local", project_id=None, scan_id=None, **detail):
    """Append-only audit record. Never put secrets in detail."""
    with db() as c:
        c.execute("INSERT INTO audit_log(ts,actor,action,project_id,scan_id,detail) VALUES(?,?,?,?,?,?)",
                  (time.time(), actor, action, project_id, scan_id, json.dumps(detail, default=str)))


def has_column(c, table, col):
    return any(r["name"] == col for r in c.execute(f"PRAGMA table_info({table})"))


def add_column(c, table, col, decl):
    if not has_column(c, table, col):
        c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")


def _migrations():
    from .migrations import m001_baseline, m002_professional, m003_manual_authorization
    return [(1, "baseline", m001_baseline.upgrade), (2, "professional", m002_professional.upgrade), (3, "manual_authorization", m003_manual_authorization.upgrade)]


def current_version(c):
    c.execute("CREATE TABLE IF NOT EXISTS schema_version(version INT PRIMARY KEY, name TEXT, applied REAL)")
    r = c.execute("SELECT MAX(version) v FROM schema_version").fetchone()
    return r["v"] or 0


def migrate():
    """Apply pending migrations. An existing database is backed up first. Returns list of applied versions."""
    path = Path(cfg.VULNSENSE_DB)
    applied = []
    with db() as c:
        cur = current_version(c)
        pending = [m for m in _migrations() if m[0] > cur]
        existing = c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='projects'").fetchone()
    if pending and existing and path.exists():
        bak = path.with_suffix(f".bak-{time.strftime('%Y%m%d-%H%M%S')}")
        shutil.copy2(path, bak); log.info("db_backup", extra={"file": str(bak)})
    for v, name, fn in pending:
        with db() as c:
            fn(c)
            c.execute("INSERT INTO schema_version VALUES(?,?,?)", (v, name, time.time()))
        applied.append(v); log.info("migration_applied", extra={"version": v, "migration": name})
    return applied


if __name__ == "__main__":
    print("applied:", migrate() if (len(sys.argv) < 2 or sys.argv[1] == "migrate") else "usage: python -m backend.db migrate")
