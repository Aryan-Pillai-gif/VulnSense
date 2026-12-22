"""Finding model: normalisation, fingerprints, correlation, status tracking, prioritisation, comparison."""
import hashlib, json, re, time
from urllib.parse import urlparse

SEV = ["critical", "high", "medium", "low", "info"]
WEIGHT = {"critical": 15, "high": 8, "medium": 3, "low": 1, "info": 0}
CONF = ["confirmed", "high", "medium", "suspected", "low"]
STATUSES = ["open", "fixed", "accepted_risk", "false_positive"]
STATUS_LABEL = {"open": "Open", "fixed": "Fixed", "accepted_risk": "Accepted Risk", "false_positive": "False Positive"}
PROFILE_RANK = {"legacy": 0, "quick": 1, "professional": 2, "deep": 3}
_BASE = {"critical": 90, "high": 70, "medium": 45, "low": 20, "info": 5}
_CM = {"confirmed": 1.0, "high": 0.95, "medium": 0.8, "suspected": 0.65, "low": 0.5}


def compute_priority(sev, conf, n_sources=1, reappeared=0):
    """0-100 risk priority: severity, discounted by confidence, bonus for corroboration by other scanners and reappearance."""
    p = _BASE.get(sev, 5) * _CM.get(conf or "suspected", 0.65) + min(10, 5 * max(0, n_sources - 1)) + (5 if reappeared else 0)
    return round(min(100.0, p), 1)


def fingerprint(tool, rule, file, title):
    # identical to the original VulnSense formula so existing history keeps matching
    return hashlib.sha1(f"{tool}|{rule}|{file}|{title if tool != 'semgrep' else ''}".encode()).hexdigest()[:16]


def make(tool, rule, title, sev, orig, conf, file="", line=0, snip="", detail="", ref="", *,
         cwe="", cve="", evidence="", impact="", remediation="", verification="", template_id=""):
    sev = sev if sev in SEV else "info"
    conf = conf if conf in CONF else "suspected"
    return dict(tool=tool, rule=str(rule), title=title, severity=sev, orig_severity=str(orig), confidence=conf, file=file, line=line,
                snippet=snip, detail=detail, ref=str(ref or ""), cwe=norm_cwe(cwe), cve=str(cve or ""), evidence=str(evidence or "")[:1500],
                impact=impact, remediation=remediation, verification=verification, template_id=template_id,
                fp=fingerprint(tool, rule, file, title), sources=[tool], aliases=[])


def norm_cwe(x):
    """Normalise to 'CWE-79,CWE-80'. Accepts 79, '79', 'CWE-79: Title', 'CWE-79,CWE-80', or lists of those."""
    items = []
    for it in (x if isinstance(x, (list, tuple)) else [x]):
        items += str(it or "").split(",") if "," in str(it) and ":" not in str(it) else [str(it or "")]
    out = []
    for it in items:
        m = re.match(r"(?i)^\s*(?:cwe[-\s]?)?(\d{1,5})\b", it)
        if m and int(m.group(1)) > 0:
            out.append(f"CWE-{int(m.group(1))}")
    return ",".join(dict.fromkeys(out))


def _affected_key(f):
    a = f.get("file") or ""
    if a.startswith("http"):
        u = urlparse(a); return f"{u.scheme}://{u.netloc}{u.path}".rstrip("/")
    return f"{a}:{f.get('line') or 0}"


def correlate(findings):
    """Merge findings that two or more DIFFERENT scanners report for the same weakness class (CWE) at the same location.
    The strongest finding survives; others are recorded as aliases so history and comparisons stay consistent."""
    groups, out = {}, []
    for f in findings:
        k = (f["cwe"].split(",")[0], _affected_key(f)) if f["cwe"] and f["file"] else None
        if k is None:
            out.append(f)
        else:
            groups.setdefault(k, []).append(f)
    for g in groups.values():
        tools = {x["tool"] for x in g}
        if len(tools) < 2:
            out += g; continue
        g.sort(key=lambda x: (SEV.index(x["severity"]), CONF.index(x["confidence"])))
        p = g[0]
        p["sources"] = sorted(tools)
        p["aliases"] = [x["fp"] for x in g[1:]]
        p["detail"] = (p["detail"] + "\n\nAlso reported by: " + "; ".join(f"{x['tool']}: {x['title']}" for x in g[1:]))[:1500]
        out.append(p)
    return out


def compute_score(rows):
    """rows: dicts with severity and status. Accepted risk / false positive / fixed findings do not reduce the score."""
    return max(0, 100 - sum(WEIGHT.get(r["severity"], 0) for r in rows if (r.get("status") or "open") == "open"))


def update_state(c, project_id, scan_id, profile, started, found, ok_tools):
    """Maintain per-project finding status. New => open. Reappearing after Fixed => open + reappeared flag.
    Open findings no longer detected are auto-marked Fixed only when the scanner that found them ran successfully in a scan of
    equal or higher coverage. Accepted Risk and False Positive are never changed automatically."""
    seen = set()
    for f in found:
        seen.add(f["fp"]); seen.update(f.get("aliases", []))
        st = c.execute("SELECT * FROM finding_state WHERE project_id=? AND fp=?", (project_id, f["fp"])).fetchone()
        if not st:
            c.execute("INSERT INTO finding_state(project_id,fp,tool,status,first_detected,last_detected,first_scan,last_scan,last_profile,updated) VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (project_id, f["fp"], f["tool"], "open", started, started, scan_id, scan_id, profile, time.time()))
        elif st["status"] == "fixed":
            c.execute("UPDATE finding_state SET status='open', note='Reappeared after being marked fixed', reappeared=reappeared+1, last_detected=?, last_scan=?, last_profile=?, times_seen=times_seen+1, updated=? WHERE project_id=? AND fp=?",
                      (started, scan_id, profile, time.time(), project_id, f["fp"]))
        else:
            c.execute("UPDATE finding_state SET last_detected=?, last_scan=?, last_profile=?, times_seen=times_seen+1, updated=? WHERE project_id=? AND fp=?",
                      (started, scan_id, profile, time.time(), project_id, f["fp"]))
    for st in c.execute("SELECT * FROM finding_state WHERE project_id=? AND status='open'", (project_id,)).fetchall():
        if st["fp"] in seen or st["last_scan"] == scan_id:
            continue
        if st["tool"] in ok_tools and PROFILE_RANK.get(profile, 0) >= PROFILE_RANK.get(st["last_profile"] or "legacy", 0):
            c.execute("UPDATE finding_state SET status='fixed', note=?, updated=? WHERE project_id=? AND fp=?",
                      (f"Not detected in scan #{scan_id} (auto)", time.time(), project_id, st["fp"]))


def recompute_scores(c, project_id):
    for s in c.execute("SELECT id FROM scans WHERE project_id=? AND status='complete'", (project_id,)).fetchall():
        rows = c.execute("SELECT f.severity, COALESCE(fs.status,'open') status FROM findings f JOIN scans sc ON sc.id=f.scan_id "
                         "LEFT JOIN finding_state fs ON fs.project_id=sc.project_id AND fs.fp=f.fp WHERE f.scan_id=?", (s["id"],)).fetchall()
        # historical scans: only suppressed statuses (accepted/false positive) are excluded; fixed is a current-state notion
        c.execute("UPDATE scans SET score=? WHERE id=?", (max(0, 100 - sum(WEIGHT[r["severity"]] for r in rows if r["status"] in ("open", "fixed"))), s["id"]))


def compare_scans(c, project_id, a=None, b=None):
    """Compare scan a (newer) with b (older). Defaults to the latest two completed scans."""
    if a is None or b is None:
        ids = [r["id"] for r in c.execute("SELECT id FROM scans WHERE project_id=? AND status='complete' ORDER BY id DESC LIMIT 2", (project_id,))]
        if len(ids) < 2:
            return None
        a, b = ids
    def get(i):
        d = {}
        for r in c.execute("SELECT f.*, COALESCE(fs.status,'open') status, COALESCE(fs.reappeared,0) reappeared FROM findings f JOIN scans sc ON sc.id=f.scan_id "
                           "LEFT JOIN finding_state fs ON fs.project_id=sc.project_id AND fs.fp=f.fp WHERE f.scan_id=?", (i,)):
            r = dict(r); d[r["fp"]] = r
            for al in json.loads(r.get("aliases") or "[]"):
                d.setdefault(al, r)
        return d
    new, old = get(a), get(b)
    sc = {r["id"]: r["score"] for r in c.execute("SELECT id,score FROM scans WHERE id IN (?,?)", (a, b))}
    uniq = lambda d, keys: list({v["id"]: v for v in (d[k] for k in keys)}.values())
    ch = [k for k in new if k in old and new[k]["severity"] != old[k]["severity"]]
    return {"latest": a, "previous": b, "score_change": (sc.get(a) or 0) - (sc.get(b) or 0),
            "resolved": uniq(old, [k for k in old if k not in new]),
            "new": uniq(new, [k for k in new if k not in old]),
            "remaining": uniq(new, [k for k in new if k in old and new[k]["severity"] == old[k]["severity"]]),
            "severity_changed": [dict(new[k], was=old[k]["severity"]) for k in ch],
            "reappeared": [v for v in uniq(new, list(new)) if v.get("reappeared")]}
