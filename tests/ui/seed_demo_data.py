import os, sys, json, time
os.environ.update(VULNSENSE_DB="/tmp/pdfdemo.db", SCAN_ROOT="/tmp/pdfws")
if os.path.exists("/tmp/pdfdemo.db"): os.remove("/tmp/pdfdemo.db")
sys.path.insert(0, "/home/claude/vs")
from backend import main, reporting
from backend.db import db
now = time.time()
tools = {"discovery": "ok (0)", "headers": "ok (4)", "tls": "ok (1)", "zap": "ok (2)", "nuclei": "ok (1)", "nmap": "skipped: no verified IP addresses in scope", "semgrep": "skipped: no source code provided"}
scope = {"hosts": ["shop.acme.example"], "network_ips": [], "has_source": False, "lab": False}
disc = {"urls": ["a"] * 42, "notes": {"discovery": "42 page(s) discovered", "tls": "negotiated TLSv1.3; legacy-protocol probe run"}}
AI = {"what_it_is": "The web server exposes its Git metadata, so anyone can request repository files.", "why_it_matters": "Attackers may reconstruct source code and find secrets.",
      "exploitation_conditions": "The scanner saw HEAD readable; full download was not attempted.", "confidence_and_limitations": "Based on one matched URL.",
      "possible_false_positive": {"likelihood": "low", "reason": "Content matched the git HEAD format."}, "evidence": {"scanner_confirmed": ["matched at /.git/HEAD"], "assumptions": ["Other .git files may also be readable"]},
      "example_fix": "location ~ /\\.git { deny all; }"}
rows = [("nuclei", "git-config", "Git repository metadata is publicly accessible", "high", "https://shop.acme.example/.git/HEAD", "CWE-538", "template: git-config\nmatched at: https://shop.acme.example/.git/HEAD", "Source code and history may be downloadable, often containing secrets.", "Remove .git from the web root or deny access.", "Request /.git/HEAD again; expect 403/404.", 66),
        ("vulnsense-web", "tls-cert-expiring", "TLS certificate expires in 9 days", "medium", "https://shop.acme.example/", "CWE-298", "9 days remaining.", "An expired certificate breaks the site for visitors.", "Renew and automate renewal.", "Check the new expiry date.", 36),
        ("zap", "10038", "Content Security Policy (CSP) Header Not Set", "medium", "https://shop.acme.example/", "CWE-693", "Response had no Content-Security-Policy header.", "A CSP limits damage from XSS.", "Define a CSP.", "Check headers.", 36),
        ("vulnsense-web", "hdr-referrer", "Missing Referrer-Policy header", "info", "https://shop.acme.example/", "CWE-200", "Header absent.", "Possible URL leakage.", "Send Referrer-Policy.", "Check headers.", 5)]
with db() as c:
    c.execute("INSERT INTO projects(id,name,kind,target,created,authorized_at) VALUES(1,'Acme Storefront','web','https://shop.acme.example',1,1)")
    sc = c.execute("INSERT INTO scans(project_id,started,finished,status,profile,score,tools,scope,options,discovery) VALUES(1,?,?,'complete','professional',58,?,?,?,?)",
                   (now - 3600, now, json.dumps(tools), json.dumps(scope), json.dumps({"allow_active": False, "authenticated": False}), json.dumps(disc))).lastrowid
    for i, (t, r, ti, sv, fl, cwe, ev, imp, rem, ver, pr) in enumerate(rows):
        c.execute("INSERT INTO findings(scan_id,tool,rule,title,severity,orig_severity,confidence,file,line,detail,fp,cwe,evidence,impact,remediation,verification,sources,aliases,priority,ai_json) VALUES(?,?,?,?,?,?,?,?,0,?,?,?,?,?,?,?,?,?,?,?)",
                  (sc, t, r, ti, sv, sv, "high", fl, "Detected by " + t, f"fp{i}", cwe, ev, imp, rem, ver, json.dumps([t]), "[]", pr, json.dumps(AI) if i == 0 else None))
        c.execute("INSERT INTO finding_state(project_id,fp,tool,status,first_detected,last_detected,first_scan,last_scan,last_profile) VALUES(1,?,?,'open',?,?,?,?,?)", (f"fp{i}", t, now - 86400 * 9, now, sc, sc, "professional"))
open("/tmp/demo_report.pdf", "wb").write(reporting.build_pdf(sc)); print("ok")
