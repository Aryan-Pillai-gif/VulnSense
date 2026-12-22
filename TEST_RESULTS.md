# TEST_RESULTS (manual-authorization update)

Everything below was **actually executed** in the build sandbox (Ubuntu 24, Python 3.12, Node 22, Java 21; no Docker daemon, no Windows). Nothing is listed as passed unless it ran on the final code. Your `.env` was never opened, read, copied or modified: the ZIP you uploaded was extracted with `.env` excluded, and all tests use their own temporary configuration and dummy keys.

## Summary
* Full automated suite with **real** ZAP 2.16.1, Nuclei 3.3.7, Nmap 7.94, Gitleaks 8.18.4, Semgrep 1.99.0 and the Compose binary available: **207 passed, 0 failed** (2 min 8 s).
* Same suite without the real tools (what a fresh checkout would see): **201 passed, 6 skipped, 0 failed** (the 6 skip automatically).
* `pyflakes backend`: clean. `node --check static/app.js`: OK.
* Real **Juice Shop 17.3.0** scanned end to end through the real engine (see below).
* Browser-less UI test of the new authorization screens (jsdom, 17 checks): all passed, 0 JavaScript errors.

## New feature tests (`test_manual_authorization`, 66 tests)
| Area | Verified |
|---|---|
| Creation | Manual authorization at "add website"; on an existing project; organization optional; blank domain defaults to the project's host; DNS/HTTP instructions still present as the alternative |
| Validation (25 cases) | Missing permission confirmation, bad/short name, markup in name, bad or empty email, missing/past/garbage/over-limit expiry, expiry before start, start too far in the past, IP address, CIDR, IPv6, public suffix (`co.uk`, `com`), shared hosting (`github.io`), `.local`, localhost/lab hosts, paths, ports. All rejected with HTTP 400 and **no half-created project** |
| Scope matching | Exact host, subdomains only when ticked, lookalike (`evilexample.com`), suffix tricks (`example.com.evil.com`), trailing dot/case, other TLD |
| Status model | Pending / active / expired / revoked boundaries, end-of-day UTC expiry, configurable maximum duration |
| Enforcement (server side) | Authorized scan accepted and recorded (method, id, person, dates); no DNS lookup needed; scan deadline capped at expiry; unauthorized scan rejected (403); **expired**, **not-yet-started** and **revoked** authorizations cannot start scans; revocation is permanent (409 on repeat, no update endpoint); revoking **cancels a running scan** started under it |
| No bypass / no expansion | Bound to its own project (same domain in another project is still blocked); other domain or missing subdomain scope does not apply; IPs, ranges and wildcards (`*.com`, `*`) rejected; engine scope contains only the authorized host; no network IPs gained |
| Preserved protections | SSRF/DNS-rebinding: with an active manual authorization, DNS flipping to loopback, 10.x, 169.254.169.254, 192.168.x or ::1 still blocks the scan; redirects cannot leave scope; scan rate limit, authorization-creation rate limit and concurrency limit still return 429 |
| DNS/HTTP alternative | Still works alongside manual; takes over when the manual authorization expires |
| Audit & history | `authorization_create`, `authorization_revoke`, `scan_start` (with method) in the audit log; per-authorization history (created, used for scan, scan blocked, revoked); contact email is **not** written to the general audit log; deleting a project removes its authorization records but keeps the audit trail |
| Reports | PDF states the authorization basis (person, organization, domain, validity) |

## Infrastructure and existing-feature checks (as requested)
| Item | Result |
|---|---|
| Existing application startup | Real `uvicorn` process starts, migrates, serves API and UI, logs JSON: **passed** |
| Docker Compose configuration | `docker compose config` (Compose v2.29.7, parse-only) on **your** compose file: valid; ZAP has no published port; VulnSense `127.0.0.1:8000`; Juice Shop `127.0.0.1:3000`; named volume `vs-data` and your ZAP healthcheck unchanged: **passed**. `docker compose up/build` was **not** run (no Docker daemon) |
| Database migrations | Legacy v1 database -> v3; v2 database -> v3 touching only new tables; idempotent re-run; fresh database; existing rows byte-identical: **passed** |
| ZAP API connection and authentication | Against a **real ZAP daemon**: correct key accepted; wrong key reported as "ZAP_API_KEY mismatch" (real ZAP silently closes the connection, which previously looked like "ZAP down"); stopped ZAP reported as "not reachable"; real scan returns normalised, in-scope findings: **passed** |
| Nuclei template loading | Real Nuclei with the official ProjectDiscovery templates loads and detects an exposed `.git/config`; empty template directory is reported as a **failed** step, never as a clean scan: **passed** |
| Nmap functionality | Real Nmap detects an open port and never scans forbidden addresses: **passed** |
| Gemini integration | **Mocked HTTP only** (12 tests: structured output, grounding, injection-safe prompt, retries on 429/503, error cases). No real Gemini call was made because that would need your key: **not executed against the live API** |
| Existing scan history and reports | Old-schema data readable through the new API and PDF; report generation for old and new scans: **passed** |

## Real Juice Shop 17.3.0 regression (real ZAP, Nuclei, Nmap; no active testing)
| | Quick Scan | Professional Scan |
|---|---|---|
| Status / time | complete / 120 s | complete / 136 s |
| Pages found by built-in crawler | 5 | 5 |
| ZAP findings | 62 | 293 |
| Nuclei findings | 13 | 13 |
| Nmap | n/a | service detected |
| Native header/cookie checks | 4 | 4 (+ exposed files: 8 paths, 0 exposed) |
| PDF report | generated (70 KB) | generated (269 KB) |
Professional reports more ZAP findings because that profile crawls deeper; whether ZAP's AJAX spider had a browser available in my ZAP install was not separately verified. Scan-to-scan comparison between the two scans also worked. No critical/high findings were reported by these profiles on Juice Shop; they are not a benchmark of Juice Shop's seeded challenges.

## Defects found and fixed during this update
* A real Nuclei run against the **full** template set hit the 10-minute timeout and **discarded everything it had found** (this behaviour existed in the previous release). Now: partial results are kept and labelled `partial`, are never used to auto-mark findings Fixed, Quick Scan caps Nuclei at 5 minutes, and local lab targets use a faster request rate (external targets keep the polite default).
* Wrong `ZAP_API_KEY` looked like "ZAP is not reachable"; now reported as a key mismatch.
* Creating an authorization on an existing project required retyping the domain; blank now means the project's own host.
* One early UI test run was not yet offline-safe and let a scan start toward a public IP from the sandbox before I forced the probe to fail. The test server now blocks all outbound traffic. Nothing of yours was involved.

## NOT executed (cannot be claimed as tested)
* `docker compose up` / image build / the real containers; Windows and Docker Desktop behaviour.
* The **live Gemini API** and the "Explain in English" button against real Gemini (mocked only).
* OSV-Scanner (needs osv.dev): parser and fake-binary tests only. Semgrep registry rule packs (registry unreachable): tested with a local rule.
* ZAP **active** scanning against Juice Shop and Nuclei in active modes (deliberately not run); Deep Scan; authenticated scanning against a real app.
* A real **external** website scan with a manual authorization: external scan paths were tested with the network stubbed after the authorization gate, plus real scans of lab targets. Real DNS TXT lookups (resolver mocked).
* Real-browser rendering (jsdom checks DOM and logic only, not layout).

## Known limitations
* **Manual authorization is self-attested.** VulnSense records who confirmed permission, for what, and until when, but cannot verify the claim. Keep the written permission yourself.
* The "public suffix" guard is a heuristic (common patterns such as `co.uk` plus a list of shared hosting platforms), not the full Public Suffix List. Authorizing an unusual public suffix with "include subdomains" is not impossible.
* Manual authorization never grants IP or Nmap scope; network scans still need separately verified IPs. Previously verified IP entries behave as before.
* ZAP, Nuclei and Nmap open their own connections; connect-time IP pinning covers VulnSense's own requests (see previous release notes). A revoked authorization stops running scans promptly but a tool already mid-request finishes that request.
* No user accounts: run only on your own machine (localhost).
