# VulnSense Professional: new features and modifications

## Preserved from the original
Projects, FastAPI backend, SQLite, Docker Compose, ZAP, Semgrep, Gitleaks, OSV-Scanner, Gemini (no other AI provider), PDF reports, scan history, Juice Shop demo, finding fingerprints (history keeps matching), rescan/compare, AI chat, read-only code mount. Old database records are migrated, not discarded.

## New
**Authorisation & safety:** DNS-TXT / HTTP-file domain verification with live re-check at scan time; per-project and per-scan authorisation confirmation; scope table (domains, subdomains, IPs, admin-approved CIDRs); SSRF guard; connect-time IP pinning against DNS rebinding; redirect-scope enforcement; rate limits; concurrency cap; timeouts; scan cancellation; audit log; hardened archive upload; Docker: ZAP unpublished, ports bound to localhost.
**Scanning:** modular scanners; scan profiles Quick / Professional / Deep with honest coverage text; discovery crawler (robots.txt, sitemap); security header, cookie, CORS, HTTP->HTTPS and TLS checks; exposed-file and management-interface checks; HTTP method checks; ZAP scoped context, AJAX spider, controlled active scan with risky rules disabled; Nuclei with safe defaults and template IDs as evidence; Nmap service inventory and exposed-service findings; Semgrep with extra packs in Deep; archive upload and public-repo connection for code analysis; header/cookie/bearer authentication for Deep scans.
**Findings:** ID, confidence, CWE, CVE, evidence, impact, remediation, verification, first/last detected, times seen; status Open / Fixed / Accepted Risk / False Positive; cross-scanner duplicate correlation; auto-fixed detection (only when the same scanner ran successfully at equal or higher coverage); reappearance detection; priority score; scan-to-scan comparison for any two scans.
**AI:** structured JSON explanations covering all ten requested items; scanner-confirmed facts separated from assumptions (ungrounded "facts" are demoted automatically); untrusted-data handling; retry with back-off on 429/5xx; clear errors.
**Dashboard:** rebuilt UI (Dashboard, Projects, New Scan, Scans, Findings, AI Assistant, Reports, Settings) with score, counts, trend, distribution, filters, search, sorting, finding dialog, live scan progress.
**Reports:** rewritten PDF: cover, executive summary, top priorities, severity chart, verified scope, what the profile tests / does not test, tool execution table, findings overview, detailed findings with evidence and AI explanations, limitations.
**Engineering:** modular package, versioned migrations with automatic backup, structured JSON logging, env-only configuration, `.env.example`, updated Dockerfile (pinned scanner versions) and compose, 133 automated tests.

## Behaviour changes to be aware of
* Web projects other than lab targets must be verified before scanning (old projects are migrated as verified lab targets).
* ZAP alerts now carry ZAP's own confidence instead of always "suspected"; Gitleaks matches are "high" (secret validity is not tested); score ignores Accepted Risk and False Positive findings.
* ZAP now starts a fresh session per scan, so stale alerts from earlier scans no longer leak in.
* The Gemini model default stays `gemini-3.5-flash-lite` (the model your old code actually called); override with `GEMINI_MODEL`.

---
# Update: Manual Authorization

**New**
* *Manual authorization* as an alternative to DNS/HTTP ownership proof: authorising person, optional organization, contact email, permission confirmation, authorized domain with explicit subdomain choice, start date, expiry date, status (Active / Not started / Expired / Revoked), revocation with reason.
* Authorizations page (all authorizations, scope, validity, status, revoke, history) and an Authorization panel on every project; "Add website" now offers both methods; New Scan shows the authorization basis; scan pages and PDF reports state it.
* Server-side enforcement on every scan start: only an active authorization bound to that project and domain counts; expired, revoked or not-yet-started ones are refused with a clear message and recorded in history. A scan can never outlive its authorization, and revoking stops running scans started under it.
* Database migration 3 (`authorizations`, `authorization_events`), authorization history, audit-log entries.
* ZAP key mismatch is now reported clearly; Nuclei timeouts keep partial results; Quick Scan caps Nuclei at 5 minutes.

**Unchanged on purpose:** DNS/HTTP verification, SSRF/private-IP/metadata blocking, DNS-rebinding protection, redirect scoping, rate limits, concurrency limits, audit log, all scanners, Gemini integration, Docker architecture (ports, internal ZAP, named volume `vs-data`, your ZAP healthcheck), existing database records. No new dependencies. Your `.env` format is unchanged; the only new setting, `MANUAL_AUTH_MAX_DAYS`, is optional.
