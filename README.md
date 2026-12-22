# VulnSense Professional

AI-assisted vulnerability assessment for websites, services and source code. Detection and recommendation only: VulnSense never changes the systems it tests.

**Stack:** Python + FastAPI, plain HTML/CSS/JS dashboard, SQLite, Docker Compose. Scanners: OWASP ZAP, Nuclei, Nmap, Semgrep, Gitleaks, OSV-Scanner, plus built-in header/cookie/CORS/TLS/exposed-file checks. AI explanations: Google Gemini.

> Only scan systems you own or have written permission to test. VulnSense enforces this with ownership verification, but the legal responsibility is yours.

---

## 1. Install on Windows (beginner guide)

1. **Install Docker Desktop** from <https://www.docker.com/products/docker-desktop/> (accept the WSL 2 option). Start it and wait until it says "Engine running".
2. **Unzip** this project to a *new* folder, for example `C:\Users\<you>\vulnsense-pro`. Do not unzip over your old project.
3. Open **PowerShell** in that folder (in File Explorer: click the address bar, type `powershell`, press Enter).
4. Create your settings file and open it:
   ```powershell
   copy .env.example .env
   notepad .env
   ```
   Fill in:
   * `GEMINI_API_KEY` - from <https://aistudio.google.com/apikey> (optional; without it everything works except AI explanations).
   * `ZAP_API_KEY` - type any long random text (for example 30+ random letters and digits).
   Save and close Notepad.
5. Build and start (the first build takes several minutes because it downloads scanners and Nuclei templates):
   ```powershell
   docker compose up --build
   ```
6. Open <http://127.0.0.1:8000> in your browser.
7. To stop: press `Ctrl+C`, then `docker compose down` (do **not** add `-v`, that deletes your data).

Everything listens on `127.0.0.1` only. ZAP has no published port. Juice Shop (deliberately vulnerable) is only reachable from your own PC at <http://127.0.0.1:3000>.

## 2. Installing this update over your current VulnSense Professional (keeps your `.env`)

This ZIP **never contains a `.env` file**, and nothing here reads, prints or changes your keys. Your existing `.env` keeps working as it is: all new settings have built-in defaults. Run these commands from the **same folder you used before**, so Docker keeps using your existing database volume (`vs-data`).

```powershell
# 0) go to your existing VulnSense folder (the one that contains your .env)
cd C:\Users\<you>\vulnsense-professional

# 1) stop the containers (keeps your data; do NOT add -v)
docker compose down

# 2) back up the whole folder, including .env (nothing is deleted)
Copy-Item . "..\vulnsense-professional-backup" -Recurse

# 3) unzip the update to a temporary folder (your folder is not touched yet)
Expand-Archive "$HOME\Downloads\vulnsense-professional-manual-auth.zip" -DestinationPath "$env:TEMP\vs-update" -Force

# 4) copy the new files over the old ones; /XF .env guarantees your .env is never overwritten
robocopy "$env:TEMP\vs-update\vulnsense-professional" . /E /XF .env /XD data workspace venv __pycache__ /NFL /NDL
#   (robocopy exit codes 0-7 mean success)

# 5) optional: confirm .env is still there and unchanged
Get-Item .env | Select-Object Name, Length, LastWriteTime

# 6) rebuild and start
docker compose up --build
```
On start, VulnSense backs up your database (`*.bak-<date>` next to it) and adds the new authorization tables. Existing projects, scans, findings and reports are kept; existing projects keep their current DNS/HTTP/lab authorization and keep scanning exactly as before.

The compose file in this ZIP keeps your ZAP healthcheck. If you later compare `.env.example` with your `.env`, the only new (optional) setting is `MANUAL_AUTH_MAX_DAYS`; you do **not** have to add it.

## 2b. Upgrading from the very first VulnSense (without losing anything)

Your old folder is never modified. Replace `OLDFOLDER` with your old project folder name.

```powershell
# 1) stop the old containers (keeps data)
cd C:\path\to\OLDFOLDER
docker compose down

# 2) keep a copy of your keys, then unzip the new project to a new folder and go there
copy .env ..\old-env-backup.env
cd C:\Users\<you>\vulnsense-pro
copy ..\old-env-backup.env .env        # or start from .env.example (see step 1.4)

# 3) copy your old database into the new project's data volume
docker volume ls                         # find the old one, usually OLDFOLDER_vs-data (or similar)
docker compose create vulnsense          # creates the new volume
docker run --rm -v OLDFOLDER_vs-data:/from -v vulnsense-pro_vs-data:/to alpine sh -c "cp /from/*.db /to/"
docker compose up --build
```
On first start VulnSense backs up the database (`*.bak-<date>` next to it) and migrates it. Old projects become lab targets, old findings keep their history, and findings that were gone in your latest scan show as *Fixed*. If your old app stored its database somewhere else, copy that `.db` file to the new volume the same way.

> **Security note:** the `.env` inside the ZIP you shared contained real keys. Treat them as exposed and create new ones (new Gemini key; new random `ZAP_API_KEY`). This package never contains a `.env`.

## 3. Quick tour

| Page | What it does |
|---|---|
| Dashboard | Security score, open findings by severity, trend, risk distribution, top priorities, recent scans |
| Projects | One project per website or repository; ownership verification or manual authorization; scope; source upload |
| Authorizations | Every authorization with its scope, authorising person, validity dates and status; revoke; full history |
| New Scan | Choose profile, see scope and exactly what the profile does and does not test, confirm authorisation |
| Scans / Scan results | Live progress, cancel, tool-by-tool results, comparison with previous scan, searchable findings, evidence, AI explanation, status workflow |
| Findings | Latest findings of a project |
| AI Security Assistant | Questions about your findings (Gemini) |
| Reports | Professional PDF per completed scan |
| Settings | Scanner availability, limits, audit log |

### Try the demo (Juice Shop)
1. Projects -> New project: type *Website*, target `http://juice-shop:3000`, tick the authorisation box. Lab targets are pre-approved.
2. New scan -> *Quick Scan* -> Start. Watch progress; open the results; download the PDF.
3. Run another scan later to see *resolved / new / reappeared* findings.

### Scan your own website
You can prove you are allowed to scan in **two ways**. Pick one when you add the website:

**A. Verify domain ownership (default, technical proof).** DNS TXT record or a file on the site (steps below).

**B. Manual authorization (documented permission, no DNS or file changes).** Choose *Manual authorization* in the New project form (or add one later on the project page) and enter: the authorising person's name, organization (optional), contact email, the authorized domain, whether subdomains are included, start date (blank = now), expiry date, and tick the permission confirmation. It then works like this:
* It applies **only** to the domain you entered (and its subdomains only if you ticked that box), only for that project, and only between its start and expiry dates (maximum `MANUAL_AUTH_MAX_DAYS`, default 365).
* You can **revoke** it at any time on the Authorizations page or the project page. New scans are blocked immediately and any running scan started under it is stopped. A revoked or expired authorization can never be re-activated; create a new one.
* It does **not** allow IP addresses, IP ranges, other domains or other projects, and it does not switch off any safety check: public-IP-only resolution, SSRF/DNS-rebinding protection, redirect limits, rate limits and the audit log all still apply. Network (Nmap) scanning still needs separately verified IPs.
* It is a *record of permission you attest to*, not technical proof. Only use it when you really have explicit permission, and keep the written permission yourself.
* DNS/HTTP verification remains available on the same project as an alternative. If both exist, an active manual authorization is used first; once it expires or is revoked, verified DNS/HTTP ownership still works.

Steps for method A:
1. Create a project with the real URL (e.g. `https://www.example.com`).
2. Open the project. Prove ownership with **either** a DNS TXT record (`_vulnsense-verify.example.com` = the shown token) **or** a file at `https://example.com/.well-known/vulnsense-verification.txt` containing the token. Click *Verify now*.
3. Ownership is re-checked at the start of every scan.
4. Optional: add subdomains (verify each, or tick "include subdomains" when creating), add verified IPs for Nmap, upload source code or connect a public GitHub/GitLab/Bitbucket repo.

## 4. Scan profiles (what is really tested)

| | Quick | Professional | Deep |
|---|---|---|---|
| Crawl | 25 pages / depth 2 | 80 / 3 | 200 / 4 |
| Headers, cookies, CORS, TLS | yes | yes | yes |
| Exposed files (.git, .env, backups, phpinfo) | - | yes | yes |
| ZAP spider + passive | yes | yes + AJAX spider | yes + AJAX spider |
| ZAP active scan | - | only if you enable it (LOW intensity, up to 15 min) | only if you enable it (up to 40 min) |
| Nuclei | safe templates (exposure, misconfig, tech) | + CVE/takeover/token **only with active testing on** | + broader `vuln`/`file` tags with active testing on |
| Nmap service detection | - | top 100 ports, verified IPs only | top 1000 ports |
| Semgrep / Gitleaks / OSV | - | if source provided | if source provided, extra rule packs |
| Management interfaces, HTTP methods | - | - | yes |
| Authenticated scanning | - | - | Bearer/cookie/header (memory only) |

**Not covered by any profile:** business-logic flaws, automated access-control (IDOR) testing, form-based login automation, exhaustive port scans. Results are an assessment, not proof of security.

## 5. Safety controls

* Ownership verification (DNS TXT or HTTP file) **or** a time-limited, revocable manual authorization bound to one project and domain; status re-checked on the server at every scan start (expired, revoked or not-yet-started authorizations cannot start scans); explicit authorisation tick per project and per scan.
* SSRF protection: only http(s); no URL credentials; numeric/obfuscated IPs rejected; external hosts must resolve **only** to public addresses (loopback, private, link-local, multicast, CGNAT, 6to4/NAT64 and cloud-metadata addresses are blocked).
* DNS-rebinding defence: VulnSense's own requests validate and pin the destination IP at connect time; scans re-resolve and re-validate DNS before starting.
* Redirects never leave the verified scope. ZAP is restricted to a scoped context.
* Nmap only touches IPs you verified (or admin-approved lab ranges); no scripts, no exploitation.
* Nuclei: destructive, DoS, fuzzing, brute-force, default-login and out-of-band templates always excluded.
* Rate limits (scan starts, verification attempts), concurrency cap, per-tool and per-scan time limits, cancellation, archive-upload hardening (zip-slip, symlinks, zip-bomb), audit log of every sensitive action.
* Credentials for authenticated scans are held in memory for that scan only and are never written to the database, logs or reports.

**Known boundaries** (also in TEST_RESULTS.md): ZAP, Nuclei and Nmap make their own network connections, so the connect-time pinning applies to VulnSense's own requests; for those tools VulnSense re-validates DNS immediately before launch, restricts ZAP to the scope, and gives Nmap the validated IP. There is no user login: run it on your own machine (it only listens on localhost), not on a shared server.

## 6. Configuration

All settings live in `.env` (see `.env.example`). Highlights: `MANUAL_AUTH_MAX_DAYS` (optional, default 365), `GEMINI_API_KEY`, `GEMINI_MODEL`, `ZAP_API_KEY`, `ALLOWED_TARGETS` (lab hostnames), `NMAP_ALLOWED_RANGES`, `MAX_CONCURRENT_SCANS`, `SCAN_STARTS_PER_HOUR`, `SCAN_TIMEOUT`.

To scan your own local code folders, put them under `fixtures/` (mounted read-only at `/workspace`) and create a *Repository* project with the folder name, or upload an archive on the project page.

## 7. Developing and testing

```powershell
python -m venv venv ; .\venv\Scripts\activate
pip install -r requirements-dev.txt
python -m pytest            # real-tool tests skip automatically when a tool is missing
python -m backend.db migrate   # apply database migrations manually
uvicorn backend.main:app --reload
```
Project layout: `backend/` (config, db + migrations, targets, safehttp, engine, findings, ai, reporting, scanners/), `static/` (dashboard), `tests/`, `fixtures/`, `docker-compose.yml`, `Dockerfile`.

## 8. Troubleshooting

* *"ZAP is not reachable"*: wait a minute after `docker compose up`; check `docker compose logs zap`; make sure `ZAP_API_KEY` is set.
* *Scan says "Ownership could not be verified"*: DNS can take minutes; check the exact TXT name/value shown on the project page, or add a manual authorization.
* *Scan says a manual authorization is expired / revoked / pending*: open Authorizations, check the dates, and create a new authorization if needed.
* *ZAP says it "rejected the request"*: the `ZAP_API_KEY` in `.env` does not match the key ZAP was started with. Run `docker compose up -d --force-recreate zap vulnsense` after fixing `.env`.
* *Gemini 429*: free-tier rate limit; wait and retry.
* *Port 8000 in use*: change `"127.0.0.1:8000:8000"` in `docker-compose.yml`.
