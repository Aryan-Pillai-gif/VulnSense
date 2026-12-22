"""Scan orchestration: pre-flight authorisation checks, profile planning, progress, cancellation, persistence."""
import json, re, subprocess, threading, time
from . import authorization, findings as F, safehttp, targets
from .config import cfg
from .db import audit, db
from .logging_setup import log
from .profiles import CODE_STEPS, LABELS, PROFILES
from .scanners import code, nmap, nuclei, webchecks, zap
from .scanners.base import Cancelled, Partial, ScanContext, Skipped, Unavailable
from .sourcecode import resolve_source
from .targets import TargetError

REGISTRY: dict[int, ScanContext] = {}
_LOCK = threading.Lock()
STEP_FN = {"discovery": webchecks.discover, "headers": webchecks.check_headers, "tls": webchecks.check_tls, "exposed_files": webchecks.check_exposed_files,
           "admin_methods": webchecks.check_admin_methods, "zap": zap.scan_zap, "nuclei": nuclei.scan_nuclei, "nmap": nmap.scan_nmap,
           "semgrep": code.scan_semgrep, "gitleaks": code.scan_gitleaks, "osv-scanner": code.scan_osv}
STEP_TOOL = {"zap": "zap", "nuclei": "nuclei", "nmap": "nmap", "semgrep": "semgrep", "gitleaks": "gitleaks", "osv-scanner": "osv-scanner"}
WEB_STEPS = ("discovery", "headers", "tls", "exposed_files", "admin_methods")
HDR_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def mark_interrupted():
    """On startup, scans left 'running' by a crash/restart are marked failed so the UI does not wait forever."""
    with db() as c:
        c.execute("UPDATE scans SET status='failed', finished=?, stage='Interrupted by restart', error='VulnSense restarted while this scan was running' WHERE status='running'", (time.time(),))


def parse_auth(auth, profile):
    if not auth: return {}
    if profile != "deep": raise TargetError("Authenticated scanning is only available in the Deep scan profile")
    t, h = auth.get("type", "header"), {}
    if t == "bearer" and auth.get("token"): h["Authorization"] = "Bearer " + auth["token"]
    elif t == "cookie" and auth.get("cookie"): h["Cookie"] = auth["cookie"]
    elif t == "header": h = dict(auth.get("headers") or {})
    else: raise TargetError("Unsupported authentication type (use bearer, cookie or header)")
    if not h or len(h) > 5: raise TargetError("Provide between 1 and 5 authentication headers")
    for k, v in h.items():
        if not HDR_NAME.match(k) or not isinstance(v, str) or not v or len(v) > 4000 or re.search(r"[\r\n\x00]", v): raise TargetError("Invalid authentication header")
    return h


def _inactive_note(c, project_id, host):
    """Explain (and record in the authorization history) that a manual authorization exists but cannot be used."""
    hints = authorization.inactive_hint(c, project_id, host)
    for a, st, _ in hints: authorization.add_event(c, a["id"], project_id, "scan_blocked", "system", host=host, status=st)
    return (" " + " ".join(h[2] for h in hints)) if hints else ""


def build_scope(project, c):
    """Authorisation gate. Raises TargetError unless the project may be scanned right now."""
    entries = [dict(r) for r in c.execute("SELECT * FROM scope WHERE project_id=?", (project["id"],))]
    sc = {"primary_url": None, "host": None, "lab": False, "include_subdomains": False, "network_ips": [], "in_scope": lambda h: False, "hosts": []}
    if project["kind"] == "web":
        if not project["authorized_at"]: raise TargetError("Authorisation was not confirmed for this project", 403)
        t = targets.parse_url(project["target"]); host = t["host"]; lab = t["lab"]
        mine = [e for e in entries if e["kind"] == "domain" and (host == e["value"] or (e["include_subdomains"] and host.endswith("." + e["value"])))]
        manual_rows = [] if lab else authorization.active_for_project(c, project["id"])
        cover = authorization.covering(manual_rows, host)
        if not mine and not cover: raise TargetError(f"{host} is not in this project's scope" + _inactive_note(c, project["id"], host), 403)
        basis, used = ({"method": "lab-allowlist"} if lab else None), None
        if not lab and cover:
            # Manual authorization: valid only for the domain(s) it names, only while active. Replaces DNS/HTTP proof, nothing else.
            used = max(cover, key=lambda a: a["expires_at"])
            basis = {"method": "manual", "id": used["id"], "person": used["person_name"], "organization": used["organization"], "starts_at": used["starts_at"], "expires_at": used["expires_at"],
                     "domain": used["domain"], "include_subdomains": bool(used["include_subdomains"])}
        elif not lab:
            ok = False
            for e in mine:  # live re-verification at scan time: ownership must still hold
                good, method = targets.verify_entry(e)
                c.execute("UPDATE scope SET verified=?, last_check=?, verified_at=COALESCE(?,verified_at), method=COALESCE(?,method) WHERE id=?", (int(good), time.time(), time.time() if good else None, method, e["id"]))
                e["verified"] = int(good)
                if good and not ok: ok, basis = True, {"method": method}
            c.commit()
            if not ok: raise TargetError(f"Ownership of {host} could not be verified. Add the verification record or create a manual authorization, then try again." + _inactive_note(c, project["id"], host), 403)
        ips = targets.resolve_validated(host, lab)   # DNS re-validation (anti DNS-rebinding)
        ents = [e for e in entries if (e["verified"] and not (used and e in mine)) or lab] + authorization.pseudo_scope(manual_rows)   # manual path: no stale DNS flags
        net = list(ips) if lab else []
        for e in ents:
            if e["kind"] == "ip" and targets.ip_block_reason(e["value"], lab=False) is None: net.append(e["value"])
            if e["kind"] == "cidr":
                import ipaddress
                n = ipaddress.ip_network(e["value"], strict=False)
                if any(n.subnet_of(r) for r in targets.ranges_allowed() if r.version == n.version): net += [str(i) for i in list(n.hosts())[:64]]
        sc.update(primary_url=project["target"], host=host, lab=lab, include_subdomains=bool(used["include_subdomains"]) if used else bool(mine[0]["include_subdomains"]), network_ips=list(dict.fromkeys(net)), authorization=basis,
                  in_scope=lambda h, e=ents, hh=host: targets.host_in_scope(h, e) or (lab and h.lower() == hh), hosts=[e["value"] for e in ents if e["kind"] == "domain"], resolved=ips)
    src = resolve_source(project)
    sc["source_dir"] = str(src) if src else None
    if project["kind"] == "repo" and not src: raise TargetError("Source directory not found. Upload an archive or check the path.")
    return sc


def start_scan(project_id, profile="quick", allow_active=False, auth=None, actor="local"):
    if profile not in PROFILES: raise TargetError("Unknown scan profile")
    if not targets.limiter.check(f"scan:{actor}", cfg.int("SCAN_STARTS_PER_HOUR")): raise TargetError("Scan rate limit reached; try again later", 429)
    headers = parse_auth(auth, profile)
    with db() as c:
        p = c.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        if not p: raise TargetError("Project not found", 404)
        p = dict(p)
        try: scope = build_scope(p, c)
        except TargetError as e:
            c.commit()   # keep history events written while checking
            audit("scan_blocked", actor, project_id, reason=str(e)); raise
        if p["kind"] == "web":
            try: webchecks_probe(scope)
            except Exception: raise TargetError("Target is not reachable. Is it running?", 502)
        with _LOCK:
            if len(REGISTRY) >= cfg.int("MAX_CONCURRENT_SCANS"): raise TargetError(f"Maximum of {cfg.MAX_CONCURRENT_SCANS} concurrent scans reached", 429)
            planned = plan(p["kind"], profile, scope)
            snap = {"primary_url": scope["primary_url"], "hosts": scope["hosts"], "include_subdomains": scope["include_subdomains"], "network_ips": scope["network_ips"], "lab": scope["lab"],
                    "has_source": bool(scope["source_dir"]), "profile": profile, "authorization": scope.get("authorization")}
            opts = {"allow_active": bool(allow_active and p["kind"] == "web"), "authenticated": bool(headers), "authorization": {k: (scope.get("authorization") or {}).get(k) for k in ("method", "id")}}
            sid = c.execute("INSERT INTO scans(project_id,started,status,profile,stage,progress,scope,options) VALUES(?,?,?,?,?,?,?,?)",
                            (project_id, time.time(), "running", profile, "Starting", 0, json.dumps(snap), json.dumps(opts))).lastrowid
            deadline = time.time() + PROFILES[profile]["minutes"] * 60
            az = scope.get("authorization") or {}
            if az.get("method") == "manual":
                deadline = min(deadline, az["expires_at"])   # a scan can never outlive its authorization
                authorization.add_event(c, az["id"], project_id, "used_for_scan", actor, scan_id=sid, profile=profile, target=scope["primary_url"])
            ctx = ScanContext(sid, p, PROFILES[profile], profile, scope, {**opts, "auth_headers": headers}, deadline=deadline)
            REGISTRY[sid] = ctx
    audit("scan_start", actor, project_id, sid, profile=profile, active=opts["allow_active"], authenticated=opts["authenticated"], target=scope["primary_url"] or scope["source_dir"],
          authorization_method=(scope.get("authorization") or {}).get("method"), authorization_id=(scope.get("authorization") or {}).get("id"))
    threading.Thread(target=run_scan, args=(ctx, planned), daemon=True, name=f"scan-{sid}").start()
    return sid


def webchecks_probe(scope):
    r = safehttp.fetch(scope["primary_url"], scope["in_scope"], timeout=8, max_bytes=20_000)
    return r.status_code


def plan(kind, profile, scope):
    steps = PROFILES[profile]["steps"]
    if kind == "repo": steps = [s for s in steps if s in CODE_STEPS]
    return steps


def cancel_scan(scan_id, actor="local"):
    with db() as c:
        r = c.execute("SELECT status, project_id FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not r: raise TargetError("Scan not found", 404)
        if r["status"] != "running": raise TargetError("Scan is not running", 409)
        c.execute("UPDATE scans SET cancel_requested=1, stage='Cancelling' WHERE id=?", (scan_id,))
    ctx = REGISTRY.get(scan_id)
    if ctx: ctx.cancel.set()
    audit("scan_cancel", actor, r["project_id"], scan_id)


def cancel_scans_for_authorization(authorization_id, actor="system"):
    """Stop running scans that were started under a manual authorization that has just been revoked. Returns scan ids."""
    ids = [sid for sid, ctx in list(REGISTRY.items()) if (ctx.options.get("authorization") or {}).get("method") == "manual" and ctx.options["authorization"].get("id") == authorization_id]
    for sid in ids:
        ctx = REGISTRY.get(sid)
        if ctx:
            with db() as c: c.execute("UPDATE scans SET cancel_requested=1, stage='Cancelling (authorization revoked)' WHERE id=?", (sid,))
            ctx.cancel.set(); audit("scan_cancel", actor, ctx.project["id"], sid, reason="authorization_revoked", authorization_id=authorization_id)
    return ids


def _set(scan_id, **kw):
    with db() as c:
        c.execute(f"UPDATE scans SET {','.join(k + '=?' for k in kw)} WHERE id=?", (*kw.values(), scan_id))


def run_scan(ctx, steps):
    sid, status, found, notes, ok_tools = ctx.scan_id, {}, [], {}, set()
    cancelled = False
    try:
        for i, key in enumerate(steps):
            _set(sid, stage=LABELS[key], progress=int(100 * i / max(1, len(steps))))
            try:
                ctx.check()
                res = STEP_FN[key](ctx)
                fs, note = res if isinstance(res, tuple) else (res, "")
                found += fs; status[key] = f"ok ({len(fs)})"; notes[key] = note
                ok_tools.add(STEP_TOOL.get(key, webchecks.TOOL))
            except Partial as e:   # usable but incomplete: keep findings, but never treat the tool as "ran fully" (no auto-fix)
                found += e.findings; status[key] = f"partial ({len(e.findings)}): {e.note}"; notes[key] = e.note
            except Cancelled: status[key] = "cancelled"; cancelled = True; break
            except Skipped as e: status[key] = f"skipped: {e}"
            except Unavailable as e: status[key] = f"unavailable: {e}"
            except subprocess.TimeoutExpired: status[key] = "failed: timeout"
            except (targets.TargetError, safehttp.OutOfScope) as e: status[key] = f"blocked: {str(e)[:150]}"
            except FileNotFoundError: status[key] = "unavailable: binary not installed"
            except Exception as e:
                status[key] = f"failed: {type(e).__name__}: {str(e)[:120]}"; log.warning("step_failed", extra={"scan_id": sid, "step": key, "error": type(e).__name__})
        found = F.correlate(found)
        for f in found: f["priority"] = F.compute_priority(f["severity"], f["confidence"], len(f["sources"]))
        ok = any(v.startswith(("ok", "partial")) for v in status.values())
        final = "cancelled" if cancelled else "complete" if ok else "failed"
        disc = {k: v for k, v in ctx.discovery.items() if k not in ("root", "pages")}
        disc["urls"] = disc.get("urls", [])[:300]; disc["notes"] = notes
        with db() as c:
            p = ctx.project
            for f in found:
                c.execute("INSERT INTO findings(scan_id,tool,rule,title,severity,orig_severity,confidence,file,line,snippet,detail,ref,fp,cwe,cve,evidence,impact,remediation,verification,sources,aliases,priority,template_id) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (sid, f["tool"], f["rule"], f["title"], f["severity"], f["orig_severity"], f["confidence"], f["file"], f["line"], f["snippet"], f["detail"], f["ref"], f["fp"], f["cwe"], f["cve"],
                           f["evidence"], f["impact"], f["remediation"], f["verification"], json.dumps(f["sources"]), json.dumps(f["aliases"]), f["priority"], f["template_id"]))
            score = None
            if final == "complete":
                started = c.execute("SELECT started FROM scans WHERE id=?", (sid,)).fetchone()["started"]
                F.update_state(c, p["id"], sid, ctx.profile_name, started, found, ok_tools)
                rows = c.execute("SELECT f.severity, COALESCE(fs.status,'open') status FROM findings f LEFT JOIN finding_state fs ON fs.project_id=? AND fs.fp=f.fp WHERE f.scan_id=?", (p["id"], sid)).fetchall()
                score = F.compute_score([dict(r) for r in rows])
            c.execute("UPDATE scans SET finished=?,status=?,tools=?,score=?,progress=100,stage=?,discovery=? WHERE id=?",
                      (time.time(), final, json.dumps(status), score, {"complete": "Done", "cancelled": "Cancelled", "failed": "Failed"}[final], json.dumps(disc, default=str), sid))
        audit(f"scan_{final}", "system", ctx.project["id"], sid, findings=len(found), tools=status)
    except Exception as e:  # never leave a scan stuck in 'running'
        log.exception("scan_crashed", extra={"scan_id": sid})
        _set(sid, status="failed", finished=time.time(), stage="Failed", error=f"{type(e).__name__}: {str(e)[:200]}", tools=json.dumps(status))
    finally:
        REGISTRY.pop(sid, None)
