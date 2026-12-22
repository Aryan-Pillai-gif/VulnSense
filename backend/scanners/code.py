"""Source-code and dependency analysis: Semgrep, Gitleaks, OSV-Scanner (preserved from the original app, now cancel-aware)."""
import json, os, tempfile
from pathlib import Path
from .. import findings as F
from ..config import cfg
from .base import run_cmd, Skipped

SEMGREP_CONFIGS = {"professional": ["p/security-audit"], "deep": ["p/security-audit", "p/owasp-top-ten", "p/cwe-top-25"]}


def snippet(root, f, line, ctx=3):
    try:
        root = Path(root).resolve(); p = (root / f).resolve()
        if root not in p.parents: return ""
        ls = p.read_text(errors="replace").splitlines(); a = max(0, line - 1 - ctx)
        return "\n".join(f"{i+1:>4}  {l}" for i, l in enumerate(ls[a:line + ctx], a))
    except Exception:
        return ""


def _root(ctx):
    r = ctx.scope.get("source_dir")
    if not r: raise Skipped("no source code provided (upload an archive or connect a repository)")
    return Path(r)


def parse_semgrep(data, root):
    out = []
    for x in data.get("results", []):
        e = x["extra"]; f = os.path.relpath(x["path"], root); sv = e.get("severity", "INFO"); md = e.get("metadata") or {}
        conf = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(str(md.get("confidence", "")).upper(), "suspected")
        out.append(F.make("semgrep", x["check_id"], e["message"].split("\n")[0][:160], {"ERROR": "high", "WARNING": "medium"}.get(sv, "low"), sv, conf, f,
                          x["start"]["line"], snippet(root, f, x["start"]["line"]), e["message"], ",".join(md["cwe"]) if isinstance(md.get("cwe"), list) else str(md.get("cwe") or ""),
                          cwe=md.get("cwe") or "", evidence=f"{f}:{x['start']['line']}",
                          impact="Insecure code patterns can let attackers read or change data or run commands, depending on how the code is reachable.",
                          remediation=e["message"][:600], verification="Re-run Semgrep after the change; the same rule should no longer match."))
    return out


def scan_semgrep(ctx):
    root = _root(ctx); out = []
    for conf in SEMGREP_CONFIGS.get(ctx.profile_name, SEMGREP_CONFIGS["professional"]):
        r = run_cmd(["semgrep", "scan", "--config", conf, "--json", "--quiet", "--metrics=off", str(root)], ctx, cfg.int("SCAN_TIMEOUT"))
        out += parse_semgrep(json.loads(r.stdout or "{}"), root)
    seen, uniq = set(), []
    for f in out:
        k = (f["rule"], f["file"], f["line"])
        if k not in seen: seen.add(k); uniq.append(f)
    return uniq


def parse_gitleaks(data, root):
    return [F.make("gitleaks", x["RuleID"], f"Exposed secret: {x['Description']}", "high", "n/a", "high", x["File"].replace(str(root) + "/", ""), x["StartLine"], "",
                   "A credential-like value is present in source. The value is redacted and its validity was NOT tested.", cwe="CWE-798",
                   evidence=f"Rule {x['RuleID']} matched in {x['File'].replace(str(root) + '/', '')}:{x['StartLine']} (value redacted)",
                   impact="Anyone with access to this code may be able to use the credential to reach the connected service.",
                   remediation="Revoke and rotate the credential, remove it from the code and history, and load it from an environment variable or secret manager.",
                   verification="Confirm the old credential no longer works and re-run Gitleaks.") for x in data]


def scan_gitleaks(ctx):
    root = _root(ctx)
    with tempfile.NamedTemporaryFile(suffix=".json") as t:
        run_cmd(["gitleaks", "detect", "--no-git", "--source", str(root), "--report-format", "json", "--report-path", t.name, "--redact"], ctx, cfg.int("SCAN_TIMEOUT"))
        data = json.load(open(t.name)) if os.path.getsize(t.name) else []
    return parse_gitleaks(data, root)


def parse_osv(data, root):
    out = []
    for res in data.get("results", []):
        for pk in res.get("packages", []):
            for v in pk.get("vulnerabilities", []):
                s = (v.get("database_specific") or {}).get("severity", "").lower()
                sv = s if s in F.SEV else "medium"; p = pk["package"]
                cves = ",".join(a for a in v.get("aliases", []) if a.startswith("CVE-"))
                out.append(F.make("osv-scanner", v["id"], f"{p['name']} {p['version']}: {v.get('summary', v['id'])}"[:200], sv, s or "unrated", "confirmed",
                                  os.path.relpath(res["source"]["path"], root), 0, "", v.get("details", "")[:600], v["id"], cve=cves,
                                  cwe=(v.get("database_specific") or {}).get("cwe_ids") or "",
                                  evidence=f"Installed {p['name']} {p['version']} falls in an affected range for {v['id']}. Whether the vulnerable code is reachable was not analysed.",
                                  impact="A known vulnerability exists in a dependency version you ship. Real impact depends on whether the vulnerable function is used.",
                                  remediation="Upgrade the package to a fixed version listed in the advisory.", verification="Re-run OSV-Scanner after upgrading; the advisory should disappear."))
    return out


def scan_osv(ctx):
    root = _root(ctx)
    r = run_cmd(["osv-scanner", "--format", "json", "-r", str(root)], ctx, cfg.int("SCAN_TIMEOUT"))
    return parse_osv(json.loads(r.stdout or "{}"), root)
