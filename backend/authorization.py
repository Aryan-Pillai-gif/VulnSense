"""Manual authorization: documented, time-limited, revocable permission to scan a specific domain.

Design rules (security):
* A manual authorization is bound to ONE project and ONE domain (optionally its subdomains). It never applies to other projects,
  IP addresses or ranges, and it is never a global bypass.
* It only replaces the DNS/HTTP ownership proof. Every other control still runs: public-IP-only resolution, SSRF/DNS-rebinding
  guards, redirect scope, rate limits, concurrency limits, audit log.
* Only 'active' authorizations count: not revoked, already started, not expired. Status is computed from the clock on every check.
* This is a self-attested record (VulnSense cannot prove the claim). It documents who confirmed permission, for what, and until when.
"""
import datetime as dt, json, re, time
from urllib.parse import urlparse
from . import targets
from .config import cfg
from .targets import TargetError

LABELS = {"active": "Active", "pending": "Not started", "expired": "Expired", "revoked": "Revoked"}
EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,24}$")
CTRL = re.compile(r"[\x00-\x1f\x7f<>]")
# Heuristic guard against authorising a whole public suffix ("com", "co.uk") or a shared-hosting platform. Not a full Public Suffix List.
SLD = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go", "gob", "nom", "mil", "sch"}
PRIVATE_TLDS = {"local", "internal", "localhost", "lan", "home", "corp", "intranet", "arpa", "invalid", "test"}
SHARED_HOSTS = {"github.io", "gitlab.io", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "azurewebsites.net",
                "cloudfront.net", "amazonaws.com", "blogspot.com", "wordpress.com", "onrender.com", "fly.dev", "appspot.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com"}


def _utc(): return dt.timezone.utc


def parse_when(v, end_of_day=False):
    """ISO date (YYYY-MM-DD) or ISO datetime -> epoch seconds (UTC). A date-only expiry means the END of that day (UTC)."""
    if isinstance(v, (int, float)): return float(v)
    s = str(v or "").strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        try: d = dt.date.fromisoformat(s)
        except ValueError: raise TargetError(f"Invalid date: {s}")
        return dt.datetime.combine(d, dt.time(23, 59, 59) if end_of_day else dt.time(0, 0, 0), tzinfo=_utc()).timestamp()
    try: d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError: raise TargetError(f"Invalid date/time: {s[:40]}")
    return (d if d.tzinfo else d.replace(tzinfo=_utc())).timestamp()


def normalise_domain(value):
    """Accept 'example.com', 'https://example.com/path' or '*.example.com'. Reject IPs, lab hosts, public suffixes, shared hosts."""
    v = (value or "").strip().lower()
    wildcard = v.startswith("*.")
    if wildcard: v = v[2:]
    if "://" in v: v = urlparse(v).hostname or ""
    v = v.rstrip(".")
    if not v: raise TargetError("Enter the domain that you are authorised to test")
    try:
        import ipaddress; ipaddress.ip_address(v.strip("[]"))
        raise TargetError("Manual authorization is for domain names only. IP addresses and ranges are not covered; use IP verification instead.")
    except ValueError: pass
    if "/" in v or "*" in v or ":" in v: raise TargetError("Enter only a domain name, without paths, wildcards inside the name, or ports")
    h = targets.clean_host(v)
    labels = h.split(".")
    if targets.is_lab_host(h): raise TargetError("Local lab targets are pre-approved and do not need a manual authorization")
    if len(labels) < 2: raise TargetError("A full domain name such as example.com is required")
    if labels[-1] in PRIVATE_TLDS: raise TargetError(f".{labels[-1]} is not a public domain suffix")
    if len(labels) == 2 and labels[0] in SLD and len(labels[1]) == 2: raise TargetError(f"{h} is a public suffix, not an organisation's domain")
    if h in SHARED_HOSTS: raise TargetError(f"{h} is a shared hosting platform; authorise your own subdomain of it instead")
    return h, wildcard


def covers(a, host):
    """Does authorization row/dict `a` explicitly include this host?"""
    host, d = (host or "").lower().rstrip("."), a["domain"].lower()
    return host == d or (bool(a["include_subdomains"]) and host.endswith("." + d))


def status_of(a, now=None):
    now = time.time() if now is None else now
    if a["revoked_at"]: return "revoked"
    if now < a["starts_at"]: return "pending"
    if now > a["expires_at"]: return "expired"
    return "active"


def public(a, now=None, project=None):
    now = time.time() if now is None else now
    d = dict(a); st = status_of(d, now)
    d.update(status=st, status_label=LABELS[st], include_subdomains=bool(d["include_subdomains"]),
             scope_text=f"{d['domain']} and all subdomains" if d["include_subdomains"] else f"{d['domain']} only",
             days_left=max(0, int((d["expires_at"] - now) // 86400)) if st == "active" else None)
    if project is not None: d["project"] = project
    return d


def validate(data, default_domain="", now=None):
    """Validate user input and return a normalised dict. Raises TargetError (HTTP 400) with a clear message."""
    now = time.time() if now is None else now
    if not data.get("permission_confirmed"): raise TargetError("You must confirm that explicit permission to test this target has been obtained")
    name = re.sub(r"\s+", " ", str(data.get("person_name") or "")).strip()
    if not 2 <= len(name) <= 120 or CTRL.search(name): raise TargetError("Enter the full name of the person who authorised the test (2-120 characters)")
    org = re.sub(r"\s+", " ", str(data.get("organization") or "")).strip()
    if len(org) > 120 or CTRL.search(org): raise TargetError("Organization name is too long or contains invalid characters")
    email = str(data.get("contact_email") or "").strip().lower()
    if len(email) > 254 or not EMAIL.match(email): raise TargetError("Enter a valid contact email address for the authorising person")
    domain, wildcard = normalise_domain(data.get("domain") or default_domain)
    sub = bool(data.get("include_subdomains")) or wildcard
    starts = now if not str(data.get("starts_at") or "").strip() else parse_when(data["starts_at"])
    if not str(data.get("expires_at") or "").strip(): raise TargetError("An expiration date is required")
    expires = parse_when(data["expires_at"], end_of_day=True)
    if expires <= now: raise TargetError("The expiration date must be in the future")
    if expires <= starts: raise TargetError("The expiration date must be after the start date")
    if starts < now - 365 * 86400: raise TargetError("The start date cannot be more than a year in the past")
    maxd = cfg.int("MANUAL_AUTH_MAX_DAYS")
    if expires - starts > maxd * 86400: raise TargetError(f"An authorization can last at most {maxd} days; choose an earlier expiration date")
    return dict(domain=domain, include_subdomains=int(sub), person_name=name, organization=org, contact_email=email, starts_at=starts, expires_at=expires)


def add_event(c, authorization_id, project_id, event, actor="local", **detail):
    c.execute("INSERT INTO authorization_events(authorization_id,project_id,ts,actor,event,detail) VALUES(?,?,?,?,?,?)",
              (authorization_id, project_id, time.time(), actor, event, json.dumps(detail, default=str)))


def create(c, project_id, v, actor="local"):
    """Insert a validated authorization (caller commits). Returns the new id."""
    now = time.time()
    i = c.execute("INSERT INTO authorizations(project_id,method,domain,include_subdomains,person_name,organization,contact_email,permission_confirmed_at,starts_at,expires_at,created,created_by) "
                  "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (project_id, "manual", v["domain"], v["include_subdomains"], v["person_name"], v["organization"], v["contact_email"], now, v["starts_at"], v["expires_at"], now, actor)).lastrowid
    add_event(c, i, project_id, "created", actor, domain=v["domain"], include_subdomains=bool(v["include_subdomains"]), person=v["person_name"], organization=v["organization"], starts_at=v["starts_at"], expires_at=v["expires_at"])
    return i


def revoke(c, authorization_id, reason, actor="local"):
    """Revoke (caller commits). Returns project_id. Revoked authorizations can never be reactivated; create a new one instead."""
    a = c.execute("SELECT * FROM authorizations WHERE id=?", (authorization_id,)).fetchone()
    if not a: raise TargetError("Authorization not found", 404)
    if a["revoked_at"]: raise TargetError("This authorization was already revoked", 409)
    reason = re.sub(r"\s+", " ", str(reason or "")).strip()[:300]
    c.execute("UPDATE authorizations SET revoked_at=?, revoked_by=?, revoke_reason=? WHERE id=?", (time.time(), actor, reason, authorization_id))
    add_event(c, authorization_id, a["project_id"], "revoked", actor, reason=reason, status_before=status_of(dict(a)))
    return a["project_id"]


def active_for_project(c, project_id, now=None):
    now = time.time() if now is None else now
    return [dict(r) for r in c.execute("SELECT * FROM authorizations WHERE project_id=? AND revoked_at IS NULL AND starts_at<=? AND expires_at>=?", (project_id, now, now))]


def covering(rows, host): return [a for a in rows if covers(a, host)]


def pseudo_scope(rows):
    """Active authorizations expressed as verified domain scope entries (domain + optional subdomains only; never IPs)."""
    return [{"kind": "domain", "value": a["domain"], "include_subdomains": a["include_subdomains"], "verified": 1, "method": "manual", "authorization_id": a["id"]} for a in rows]


def inactive_hint(c, project_id, host, now=None):
    """Explain why an existing manual authorization for this host cannot be used (expired / revoked / not started)."""
    now = time.time() if now is None else now; out = []
    for r in c.execute("SELECT * FROM authorizations WHERE project_id=? ORDER BY id DESC", (project_id,)):
        a = dict(r)
        if not covers(a, host): continue
        st = status_of(a, now)
        if st == "active": continue
        when = {"expired": a["expires_at"], "revoked": a["revoked_at"], "pending": a["starts_at"]}[st]
        out.append((a, st, f"Manual authorization #{a['id']} for {a['domain']} is {st} ({dt.datetime.fromtimestamp(when, _utc()).strftime('%Y-%m-%d %H:%M UTC')})."))
    return out


def list_rows(c, project_id=None):
    q = "SELECT a.*, p.name project FROM authorizations a JOIN projects p ON p.id=a.project_id" + (" WHERE a.project_id=?" if project_id else "") + " ORDER BY a.id DESC"
    return [public(r, project=r["project"]) for r in c.execute(q, (project_id,) if project_id else ())]


def events(c, project_id=None, authorization_id=None, limit=200):
    w, a = [], []
    if project_id: w.append("e.project_id=?"); a.append(project_id)
    if authorization_id: w.append("e.authorization_id=?"); a.append(authorization_id)
    q = ("SELECT e.*, x.domain FROM authorization_events e LEFT JOIN authorizations x ON x.id=e.authorization_id" + (" WHERE " + " AND ".join(w) if w else "") + " ORDER BY e.id DESC LIMIT ?")
    return [dict(r) | {"detail": json.loads(r["detail"] or "{}")} for r in c.execute(q, (*a, min(limit, 500)))]
