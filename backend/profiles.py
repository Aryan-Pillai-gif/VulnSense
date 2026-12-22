"""Scan profiles. The text here is shown in the UI and the PDF, so it lists only what is actually implemented."""

PROFILES = {
    "quick": {
        "label": "Quick Scan", "minutes": 15,
        "summary": "Fast first look at a website. Non-intrusive: nothing is attacked.",
        "tests": ["Discovery crawl (up to 25 pages, 2 levels deep, robots.txt and sitemap.xml)",
                  "Security headers, cookie flags and CORS check", "TLS certificate and protocol check (HTTPS targets)",
                  "OWASP ZAP spider + passive analysis (no attack traffic)", "Nuclei safe templates: exposure, misconfiguration, technology detection"],
        "not_covered": ["Active attack testing", "Network port/service scan", "Source-code and dependency analysis", "Pages behind login"],
        "steps": ["discovery", "headers", "tls", "zap", "nuclei"],
    },
    "professional": {
        "label": "Professional Scan", "minutes": 60,
        "summary": "Broader assessment. Active checks run only if you explicitly enable them.",
        "tests": ["Everything in Quick Scan, with a larger crawl (80 pages, 3 levels)",
                  "Exposed sensitive files (.git, .env, backups, phpinfo)", "ZAP AJAX spider for JavaScript-heavy sites (if the ZAP image provides a browser)",
                  "ZAP controlled active scan (LOW intensity, memory-corruption and command-injection rules disabled) - only when active testing is enabled",
                  "Nuclei CVE / takeover / token templates - only when active testing is enabled; destructive, DoS, fuzzing and brute-force templates are always excluded",
                  "Nmap service detection on the 100 most common ports of verified IP addresses (no scripts, no exploitation)",
                  "Semgrep, Gitleaks and OSV-Scanner when source code is provided", "Cross-scanner duplicate correlation and risk prioritisation"],
        "not_covered": ["Pages behind login", "Business-logic and access-control testing", "Exhaustive (65,535-port) scanning", "Anything not in verified scope"],
        "steps": ["discovery", "headers", "tls", "exposed_files", "zap", "nuclei", "nmap", "semgrep", "gitleaks", "osv-scanner"],
    },
    "deep": {
        "label": "Deep Scan", "minutes": 120,
        "summary": "Most thorough profile. Use on systems you control, ideally outside peak hours.",
        "tests": ["Everything in Professional Scan, with a larger crawl (200 pages, 4 levels) and longer ZAP active scan (up to 40 min)",
                  "Authenticated scanning when you supply an Authorization header or session cookie (held in memory only, never stored)",
                  "Management interface checks (Spring Actuator, Swagger/OpenAPI, phpMyAdmin, Tomcat Manager) and risky HTTP methods (OPTIONS/TRACE only)",
                  "Nmap on the 1,000 most common ports", "Semgrep with OWASP Top 10 and CWE Top 25 rule packs in addition to the security-audit pack"],
        "not_covered": ["Automated form-based login (only header/cookie authentication is supported)", "Automated access-control / IDOR testing", "Business-logic testing", "Exhaustive port scanning"],
        "steps": ["discovery", "headers", "tls", "exposed_files", "admin_methods", "zap", "nuclei", "nmap", "semgrep", "gitleaks", "osv-scanner"],
    },
}
LABELS = {"discovery": "Discovering pages", "headers": "Checking headers and cookies", "tls": "Checking TLS", "exposed_files": "Looking for exposed files",
          "admin_methods": "Checking management interfaces", "zap": "OWASP ZAP", "nuclei": "Nuclei templates", "nmap": "Nmap service scan",
          "semgrep": "Semgrep", "gitleaks": "Gitleaks", "osv-scanner": "OSV-Scanner"}
CODE_STEPS = ("semgrep", "gitleaks", "osv-scanner")
