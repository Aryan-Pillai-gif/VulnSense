"""ProjectDiscovery Nuclei: template-based detection. Safe by default: destructive, DoS, fuzzing, brute-force and out-of-band
(interactsh) templates are always excluded; active vulnerability templates run only when the scan has active testing enabled."""
import json, os, subprocess, tempfile
from .. import findings as F
from ..config import cfg
from .base import Partial, run_cmd

ALWAYS_EXCLUDE = "dos,intrusive,fuzz,bruteforce,brute-force,destructive,oast,default-login,rce-intrusive"
PASSIVE_TAGS = "exposure,misconfig,tech,panel,ssl"
ACTIVE_TAGS = {"quick": PASSIVE_TAGS, "professional": PASSIVE_TAGS + ",cve,vkev,takeover,token", "deep": PASSIVE_TAGS + ",cve,vkev,vuln,takeover,token,file"}
SEVMAP = {"info": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical", "unknown": "info"}


def build_cmd(url, profile, allow_active, outfile, auth_headers=None, rate=None):
    tags = ACTIVE_TAGS.get(profile, PASSIVE_TAGS) if (allow_active or profile == "quick") else PASSIVE_TAGS
    cmd = ["nuclei", "-u", url, "-jsonl", "-silent", "-nc", "-duc", "-ni", "-fhr", "-pt", "http,ssl", "-tags", tags, "-etags", ALWAYS_EXCLUDE,
           "-rl", str(rate or cfg.int("NUCLEI_RATE_LIMIT")), "-c", "10", "-timeout", "10", "-retries", "1", "-o", outfile]
    if cfg.NUCLEI_TEMPLATES: cmd += ["-t", cfg.NUCLEI_TEMPLATES]
    for k, v in (auth_headers or {}).items(): cmd += ["-H", f"{k}: {v}"]
    return cmd


def parse_nuclei(lines):
    out = []
    for ln in lines:
        ln = ln.strip()
        if not ln: continue
        try: x = json.loads(ln)
        except ValueError: continue
        i = x.get("info") or {}; cl = i.get("classification") or {}
        sev = SEVMAP.get(str(i.get("severity", "info")).lower(), "info"); tid = x.get("template-id", "unknown")
        ref = i.get("reference") or []; ref = ref if isinstance(ref, list) else [ref]
        ev = [f"template: {tid}", f"matched at: {x.get('matched-at', '')}"]
        if x.get("matcher-name"): ev.append(f"matcher: {x['matcher-name']}")
        if x.get("extracted-results"): ev.append("extracted: " + ", ".join(map(str, x["extracted-results"]))[:400])
        out.append(F.make("nuclei", tid, i.get("name", tid)[:200], sev, i.get("severity", "info"), "high", x.get("matched-at") or x.get("host", ""), 0, "",
                          (i.get("description") or "")[:700], ", ".join(ref[:3]), cwe=cl.get("cwe-id") or "", cve=",".join(cl.get("cve-id") or []) if isinstance(cl.get("cve-id"), list) else (cl.get("cve-id") or ""),
                          evidence="\n".join(ev), template_id=tid, impact=i.get("impact") or "",
                          remediation=i.get("remediation") or "See the template references for vendor guidance.",
                          verification=f"Re-run the Nuclei template '{tid}' against the same URL; it should no longer match."))
    return out


QUICK_CAP_S = 300          # Quick Scan never spends more than 5 minutes in Nuclei
LAB_RATE = 100             # local lab targets (never external ones) can take a higher request rate


def scan_nuclei(ctx):
    url = ctx.scope["primary_url"]
    cap = QUICK_CAP_S if ctx.profile_name == "quick" else cfg.int("SCAN_TIMEOUT")
    rate = max(cfg.int("NUCLEI_RATE_LIMIT"), LAB_RATE) if ctx.scope.get("lab") else cfg.int("NUCLEI_RATE_LIMIT")
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "n.jsonl")
        cmd = build_cmd(url, ctx.profile_name, ctx.options.get("allow_active", False), out, ctx.options.get("auth_headers"), rate)
        try:
            r = run_cmd(cmd, ctx, ctx.remaining(cap))
        except subprocess.TimeoutExpired:   # keep what was found so far instead of discarding it
            lines = open(out).read().splitlines() if os.path.exists(out) else []
            raise Partial(parse_nuclei(lines), "timed out before all templates ran; results are partial")
        err = r.stderr or ""
        if "[FTL]" in err:   # fatal errors (e.g. no templates) must never look like a clean scan
            raise RuntimeError(err[err.index("[FTL]"):][:200].strip())
        if r.returncode not in (0, 1) and not os.path.exists(out):
            raise RuntimeError(err[:200] or "nuclei failed")
        lines = open(out).read().splitlines() if os.path.exists(out) else []
    return parse_nuclei(lines)
