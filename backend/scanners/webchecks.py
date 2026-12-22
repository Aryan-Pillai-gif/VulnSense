"""Native, non-intrusive web checks: discovery crawl, security headers, cookies, CORS, TLS, exposed files, admin interfaces, HTTP methods.
All requests use safehttp (SSRF/DNS-rebinding safe, redirect-scope enforced)."""
import re, socket, ssl, time, random, string
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urldefrag
from .. import findings as F, safehttp, targets
from .base import Skipped

TOOL = "vulnsense-web"
MAX_PAGES = {"quick": (25, 2), "professional": (80, 3), "deep": (200, 4)}


class _Links(HTMLParser):
    def __init__(self):
        super().__init__(); self.links, self.forms, self.scripts = set(), 0, set()
    def handle_starttag(self, tag, a):
        a = dict(a)
        if tag == "a" and a.get("href"): self.links.add(a["href"])
        elif tag == "form": self.forms += 1; a.get("action") and self.links.add(a["action"])
        elif tag == "script" and a.get("src"): self.scripts.add(a["src"])


def _hdrs(ctx, extra=None):
    h = dict(ctx.options.get("auth_headers") or {}); h.update(extra or {}); return h


def _get(ctx, url, **kw):
    ctx.check(); time.sleep(0.05)
    return safehttp.fetch(url, ctx.scope["in_scope"], headers=_hdrs(ctx, kw.pop("headers", None)), **kw)


def _f(rule, title, sev, conf, url, detail, evidence, impact, rem, ver, cwe=""):
    return F.make(TOOL, rule, title, sev, sev, conf, url, 0, "", detail, "", cwe=cwe, evidence=evidence, impact=impact, remediation=rem, verification=ver)


# ---------- discovery ----------
def discover(ctx):
    start = ctx.scope["primary_url"]; max_pages, max_depth = MAX_PAGES.get(ctx.profile_name, (25, 2))
    seen, queue, pages, errors = set(), [(start, 0)], [], 0
    root = None
    while queue and len(pages) < max_pages:
        url, d = queue.pop(0); url = urldefrag(url)[0]
        if url in seen: continue
        seen.add(url)
        try: r = _get(ctx, url, timeout=10, max_bytes=500_000)
        except safehttp.OutOfScope: continue
        except Exception:
            errors += 1
            if root is None and url == start: raise RuntimeError("Target did not respond to the first request")
            continue
        if root is None: root = r
        pages.append({"url": url, "status": r.status_code, "type": r.headers.get("Content-Type", "").split(";")[0]})
        if d < max_depth and "html" in r.headers.get("Content-Type", ""):
            p = _Links()
            try: p.feed(r.text)
            except Exception: pass
            for l in list(p.links) + list(p.scripts):
                nu = urljoin(url, l)
                u = urlparse(nu)
                if u.scheme in ("http", "https") and u.hostname and ctx.scope["in_scope"](u.hostname) and not re.search(r"\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|mp4|pdf|zip)(\?|$)", u.path, re.I):
                    queue.append((nu, d + 1))
    extra = []
    for path in ("/robots.txt", "/sitemap.xml"):
        try:
            r = _get(ctx, urljoin(start, path), timeout=8, max_bytes=200_000)
            if r.status_code == 200:
                extra.append(path)
                if path == "/robots.txt":
                    for m in re.findall(r"(?im)^\s*(?:dis)?allow:\s*(/\S*)", r.text)[:20]: queue.append((urljoin(start, m), max_depth))
                else:
                    for m in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r.text)[:max_pages]:
                        u = urlparse(m)
                        if u.hostname and ctx.scope["in_scope"](u.hostname) and m not in seen and len(pages) < max_pages: pages.append({"url": m, "status": None, "type": "sitemap"})
        except Exception:
            pass
    ctx.discovery.update(urls=[p["url"] for p in pages], pages=pages[:max_pages], root=root, files=extra)
    return [], f"{len(pages)} page(s) discovered"


# ---------- headers / cookies / CORS ----------
def analyse_headers(url, headers, set_cookies, https, lab):
    h = {k.lower(): v for k, v in headers.items()}; out = []
    if https and not lab and "strict-transport-security" not in h:
        out.append(_f("hdr-hsts-missing", "Missing HTTP Strict-Transport-Security header", "low", "high", url, "The site is served over HTTPS but does not send HSTS, so browsers may still try plain HTTP first.",
                      "Response had no Strict-Transport-Security header.", "Users on hostile networks could be downgraded to HTTP on their first visit.",
                      "Send: Strict-Transport-Security: max-age=31536000; includeSubDomains", "Reload the site and check the response headers.", "CWE-319"))
    elif https and "strict-transport-security" in h:
        m = re.search(r"max-age=(\d+)", h["strict-transport-security"])
        if m and int(m.group(1)) < 15552000:
            out.append(_f("hdr-hsts-short", "HSTS max-age is short", "info", "high", url, "HSTS is present but lasts less than 180 days.", f"Strict-Transport-Security: {h['strict-transport-security']}", "Reduced protection window.", "Use max-age of at least 31536000.", "Check the header value.", "CWE-319"))
    csp = h.get("content-security-policy")
    if not csp:
        out.append(_f("hdr-csp-missing", "Missing Content-Security-Policy header", "low", "high", url, "No CSP is sent, so the browser has no policy to limit where scripts can load from.", "Response had no Content-Security-Policy header.",
                      "If an XSS bug exists elsewhere, a CSP would reduce how damaging it is. Its absence is not a vulnerability by itself.", "Define a CSP, e.g. Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'", "Check headers; test with the browser console for CSP violations.", "CWE-693"))
    elif re.search(r"script-src[^;]*'unsafe-inline'|default-src[^;]*'unsafe-inline'", csp):
        out.append(_f("hdr-csp-unsafe-inline", "Content-Security-Policy allows 'unsafe-inline' scripts", "low", "high", url, "The policy permits inline scripts, which removes much of CSP's XSS protection.", f"Content-Security-Policy: {csp[:300]}", "Weakens XSS mitigation.", "Use nonces or hashes instead of 'unsafe-inline'.", "Re-check the header.", "CWE-693"))
    if "x-frame-options" not in h and not (csp and "frame-ancestors" in csp):
        out.append(_f("hdr-clickjacking", "No clickjacking protection (X-Frame-Options / frame-ancestors)", "low", "high", url, "The page can be embedded in a frame on another site.", "Neither X-Frame-Options nor CSP frame-ancestors was present.",
                      "An attacker could overlay the page in a hidden frame to trick users into clicking.", "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none'/'self').", "Check response headers.", "CWE-1021"))
    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(_f("hdr-nosniff", "Missing X-Content-Type-Options: nosniff", "low", "high", url, "Browsers may guess content types.", "Header absent or not 'nosniff'.", "Can turn some uploads into script execution in older browsers.", "Send X-Content-Type-Options: nosniff", "Check response headers.", "CWE-693"))
    if "referrer-policy" not in h:
        out.append(_f("hdr-referrer", "Missing Referrer-Policy header", "info", "high", url, "Full URLs may be sent to other sites in the Referer header.", "Header absent.", "Possible leakage of URL contents.", "Send Referrer-Policy: strict-origin-when-cross-origin", "Check response headers.", "CWE-200"))
    if "permissions-policy" not in h:
        out.append(_f("hdr-permissions", "Missing Permissions-Policy header", "info", "high", url, "Browser features are not explicitly restricted.", "Header absent.", "Minor hardening gap.", "Send a Permissions-Policy that disables unused features.", "Check response headers.", "CWE-693"))
    srv = h.get("server", "") + " " + h.get("x-powered-by", "")
    if re.search(r"\d+\.\d+", srv):
        out.append(_f("hdr-version-disclosure", "Server discloses software version", "info", "high", url, "Response headers reveal product versions.", f"Server/X-Powered-By: {srv.strip()[:120]}", "Helps attackers pick known exploits; not exploitable by itself.", "Remove or genericise Server and X-Powered-By headers.", "Check response headers.", "CWE-200"))
    for c in set_cookies:
        name = c.split("=", 1)[0].strip(); low = c.lower(); miss = []
        if https and "secure" not in low: miss.append("Secure")
        if "httponly" not in low: miss.append("HttpOnly")
        if "samesite" not in low: miss.append("SameSite")
        if miss:
            out.append(_f(f"cookie-flags-{name}", f"Cookie '{name}' missing flags: {', '.join(miss)}", "low", "high", url, "Cookie attributes that protect against theft or CSRF are missing.",
                          f"Set-Cookie for '{name}' lacks {', '.join(miss)} (value not recorded).", "Session or tracking cookies could be exposed to scripts or sent over insecure connections.",
                          "Set Secure; HttpOnly; SameSite=Lax (or Strict) on sensitive cookies.", "Inspect Set-Cookie headers.", "CWE-614" if "Secure" in miss else "CWE-1004"))
    return out


def check_headers(ctx):
    root = ctx.discovery.get("root")
    if root is None: root = _get(ctx, ctx.scope["primary_url"], timeout=10, max_bytes=100_000)
    url = ctx.scope["primary_url"]; https = url.startswith("https"); out = analyse_headers(url, root.headers, root.raw.headers.getlist("Set-Cookie"), https, ctx.scope["lab"])
    try:  # CORS probe: does the server reflect an arbitrary origin together with credentials?
        r = _get(ctx, url, headers={"Origin": "https://vulnsense-cors-probe.invalid"}, timeout=8, max_bytes=50_000)
        aco, acc = r.headers.get("Access-Control-Allow-Origin", ""), r.headers.get("Access-Control-Allow-Credentials", "").lower()
        if aco == "https://vulnsense-cors-probe.invalid" and acc == "true":
            out.append(_f("cors-reflect-credentials", "CORS reflects arbitrary origins with credentials", "high", "high", url, "The server echoed an untrusted Origin and allowed credentials.", f"Access-Control-Allow-Origin: {aco}; Access-Control-Allow-Credentials: true",
                          "Any website a logged-in user visits could read authenticated responses.", "Only allow an explicit allow-list of trusted origins; never reflect Origin with credentials.", "Repeat the request with a foreign Origin; the header should not be echoed.", "CWE-942"))
        elif aco == "*":
            out.append(_f("cors-wildcard", "CORS allows any origin (*)", "info", "high", url, "Any website can read responses of this URL from a browser (without cookies).", "Access-Control-Allow-Origin: *", "Fine for public data; risky if responses contain private data.", "Restrict to trusted origins if the data is not public.", "Check the header.", "CWE-942"))
    except Exception:
        pass
    if https and not ctx.scope["lab"] and ":" not in urlparse(url).netloc:  # HTTP -> HTTPS redirect
        try:
            r = safehttp.fetch(f"http://{urlparse(url).netloc}/", ctx.scope["in_scope"], follow_redirects=False, timeout=8, max_bytes=20_000)
            if not (r.is_redirect and (r.headers.get("Location") or "").startswith("https://")):
                out.append(_f("http-no-redirect", "HTTP does not redirect to HTTPS", "medium", "high", "http://" + urlparse(url).netloc + "/", "Plain-HTTP requests are answered instead of redirected to HTTPS.", f"GET http:// returned status {r.status_code} without an https Location.",
                              "Users who type the bare domain may use an unencrypted connection.", "Redirect all HTTP traffic to HTTPS (301) and enable HSTS.", "curl -I http://your-domain should return a redirect to https.", "CWE-319"))
        except Exception:
            pass
    return out, f"{len(out)} header/cookie finding(s)"


# ---------- TLS ----------
def tls_probe(host, port, timeout=8):
    ip = targets.resolve_validated(host)[0]
    res = {"verified": False, "error": None, "version": None, "cipher": None, "days_left": None, "legacy": [], "legacy_tested": True}
    base = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s, base.wrap_socket(s, server_hostname=host) as ss:
            res.update(verified=True, version=ss.version(), cipher=(ss.cipher() or [None])[0])
            res["days_left"] = int((ssl.cert_time_to_seconds(ss.getpeercert()["notAfter"]) - time.time()) // 86400)
    except ssl.SSLCertVerificationError as e:
        res["error"] = getattr(e, "verify_message", None) or str(e)
        try:
            c2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c2.check_hostname = False; c2.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=timeout) as s, c2.wrap_socket(s, server_hostname=host) as ss:
                res.update(version=ss.version(), cipher=(ss.cipher() or [None])[0])
        except Exception: pass
    except (ssl.SSLError, OSError) as e:
        res["error"] = f"TLS handshake failed: {type(e).__name__}"; res["no_tls"] = True; return res
    for name in ("TLSv1", "TLSv1_1"):
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
            c.minimum_version = c.maximum_version = getattr(ssl.TLSVersion, name); c.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError, AttributeError):
            res["legacy_tested"] = False; break
        try:
            with socket.create_connection((ip, port), timeout=timeout) as s, c.wrap_socket(s, server_hostname=host) as ss:
                res["legacy"].append(ss.version())
        except Exception:
            pass
    return res


def tls_findings(url, host, r):
    out = []
    if r.get("no_tls"):
        return [_f("tls-handshake-failed", "HTTPS/TLS handshake failed", "medium", "medium", url, "A TLS connection could not be established on the HTTPS port.", r["error"], "Visitors may not be able to connect securely.", "Check the server's TLS configuration and certificate.", "Re-run the scan or test with openssl s_client.", "CWE-295")]
    if not r["verified"]:
        err = r["error"] or "certificate verification failed"; sev = "high" if "expired" in err.lower() else "medium"
        out.append(_f("tls-cert-invalid", f"TLS certificate is not trusted: {err}", sev, "high", url, "The certificate failed validation against the system trust store and the hostname.", f"OpenSSL verify message: {err}", "Browsers will warn visitors; users may learn to ignore warnings, enabling interception.",
                      "Install a valid certificate from a trusted CA (e.g. Let's Encrypt) that covers this hostname and the full chain.", "Open the site in a browser; no warning should appear.", "CWE-295"))
    elif r["days_left"] is not None and r["days_left"] < 30:
        out.append(_f("tls-cert-expiring", f"TLS certificate expires in {r['days_left']} days", "medium" if r["days_left"] < 14 else "low", "high", url, "The certificate is close to expiry.", f"{r['days_left']} days remaining.", "An expired certificate breaks the site for visitors.", "Renew and automate renewal.", "Check the new expiry date.", "CWE-298"))
    if r["legacy"]:
        out.append(_f("tls-legacy-protocol", "Server accepts obsolete TLS versions: " + ", ".join(r["legacy"]), "medium", "high", url, "TLS 1.0/1.1 are deprecated and have known weaknesses.", f"Handshake succeeded with {', '.join(r['legacy'])}.", "Increases exposure to downgrade and protocol attacks.", "Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only.", "Re-run the scan; legacy handshakes should fail.", "CWE-327"))
    return out


def check_tls(ctx):
    u = urlparse(ctx.scope["primary_url"])
    if u.scheme != "https": raise Skipped("target is not HTTPS" + (" (lab target)" if ctx.scope["lab"] else ""))
    r = tls_probe(ctx.scope["host"], u.port or 443); ctx.discovery["tls"] = {k: r[k] for k in ("verified", "version", "cipher", "days_left", "legacy_tested")}
    fs = tls_findings(ctx.scope["primary_url"], ctx.scope["host"], r)
    return fs, f"negotiated {r.get('version') or 'n/a'}; legacy-protocol probe {'run' if r['legacy_tested'] else 'not possible from this client'}"


# ---------- exposed files / admin interfaces / methods ----------
def _soft404(ctx, base):
    p = "/" + "".join(random.choices(string.ascii_lowercase, k=14))
    try:
        r = _get(ctx, urljoin(base, p), timeout=8, max_bytes=20_000); return r.status_code == 200, r.text[:200]
    except Exception: return False, ""


EXPOSED = [  # path, validator(body_text, content_type) -> bool, rule, title, severity, cwe, impact
    ("/.git/HEAD", lambda b, t: b.startswith("ref:"), "exp-git", "Git repository metadata is publicly accessible", "high", "CWE-538", "Source code and history may be downloadable, often containing secrets."),
    ("/.env", lambda b, t: "html" not in t and re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+", b) is not None, "exp-env", "Environment file (.env) is publicly accessible", "high", "CWE-538", "Environment files commonly hold database passwords and API keys."),
    ("/.htpasswd", lambda b, t: re.search(r"(?m)^\w+:(\$apr1\$|\{SHA\}|\$2y\$)", b) is not None, "exp-htpasswd", ".htpasswd file is publicly accessible", "high", "CWE-538", "Password hashes can be cracked offline."),
    ("/.DS_Store", lambda b, t: b.startswith("\x00\x00\x00\x01Bud1"), "exp-dsstore", ".DS_Store file is publicly accessible", "low", "CWE-538", "Leaks directory and file names."),
    ("/phpinfo.php", lambda b, t: "PHP Version" in b and "phpinfo" in b.lower(), "exp-phpinfo", "phpinfo() page is publicly accessible", "medium", "CWE-200", "Reveals configuration and paths useful for targeted attacks."),
    ("/server-status", lambda b, t: "Apache Server Status" in b, "exp-server-status", "Apache server-status page is publicly accessible", "medium", "CWE-200", "Reveals live request URLs and client IPs."),
    ("/backup.sql", lambda b, t: re.search(r"(?i)(CREATE TABLE|INSERT INTO)", b) is not None, "exp-backup-sql", "SQL backup file is publicly accessible", "high", "CWE-530", "Database contents may be downloadable."),
    ("/dump.sql", lambda b, t: re.search(r"(?i)(CREATE TABLE|INSERT INTO)", b) is not None, "exp-dump-sql", "SQL dump file is publicly accessible", "high", "CWE-530", "Database contents may be downloadable."),
]
DEEP = [
    ("/actuator", lambda b, t: '"_links"' in b, "adm-actuator", "Spring Boot Actuator endpoints are exposed", "medium", "CWE-200", "Management endpoints can leak environment, beans and sometimes secrets."),
    ("/actuator/env", lambda b, t: "propertySources" in b, "adm-actuator-env", "Spring Boot /actuator/env is exposed", "high", "CWE-200", "Environment properties (possibly secrets) are readable."),
    ("/swagger-ui.html", lambda b, t: "swagger" in b.lower(), "adm-swagger", "API documentation (Swagger UI) is publicly reachable", "low", "CWE-200", "Gives attackers a complete map of API endpoints."),
    ("/openapi.json", lambda b, t: '"openapi"' in b or '"swagger"' in b, "adm-openapi", "OpenAPI specification is publicly reachable", "low", "CWE-200", "Gives attackers a complete map of API endpoints."),
    ("/phpmyadmin/", lambda b, t: "phpMyAdmin" in b, "adm-phpmyadmin", "phpMyAdmin interface is reachable from the internet", "medium", "CWE-284", "Database administration login is exposed to brute force."),
    ("/manager/html", lambda b, t: "Tomcat" in b, "adm-tomcat", "Tomcat Manager interface is reachable", "medium", "CWE-284", "Admin console exposed to password guessing."),
]


def _probe_paths(ctx, table, label):
    base = ctx.scope["primary_url"]; wild, wsnip = _soft404(ctx, base); out = []
    for path, val, rule, title, sev, cwe, impact in table:
        ctx.check()
        try: r = _get(ctx, urljoin(base, path), timeout=8, max_bytes=20_000)
        except Exception: continue
        if r.status_code != 200: continue
        body = r.text; ct = r.headers.get("Content-Type", "")
        if wild and body[:200] == wsnip: continue
        if val(body, ct):
            out.append(_f(rule, title, sev, "high", urljoin(base, path), f"{label}: the path returned content matching the expected signature.", f"GET {path} -> HTTP 200; content signature matched (body not stored).", impact,
                          "Remove the file/endpoint from the web root or restrict access (authentication / network allow-list).", f"Request {path} again; it should return 403/404.", cwe))
    return out


def check_exposed_files(ctx):
    out = _probe_paths(ctx, EXPOSED, "Exposed file check"); return out, f"{len(EXPOSED)} well-known paths probed, {len(out)} exposed"


def check_admin_methods(ctx):
    out = _probe_paths(ctx, DEEP, "Management interface check"); base = ctx.scope["primary_url"]
    try:
        r = _get(ctx, base, method="OPTIONS", timeout=8, max_bytes=5000, follow_redirects=False)
        allow = r.headers.get("Allow", "")
        bad = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allow.upper()]
        if bad: out.append(_f("http-methods", "Risky HTTP methods advertised: " + ", ".join(bad), "low", "medium", base, "The server advertises methods that are rarely needed on public sites.", f"OPTIONS Allow: {allow}", "May allow unwanted modification or request reflection if enabled.", "Disable unused HTTP methods.", "Re-send OPTIONS.", "CWE-749"))
        t = _get(ctx, base, method="TRACE", timeout=8, max_bytes=5000, follow_redirects=False)
        if t.status_code == 200 and "TRACE" in t.text[:200]:
            out.append(_f("http-trace", "HTTP TRACE method is enabled", "medium", "high", base, "The server reflects TRACE requests.", "TRACE returned HTTP 200 and echoed the request.", "Can aid cross-site tracing attacks.", "Disable TRACE.", "Send TRACE; expect 405.", "CWE-16"))
    except Exception:
        pass
    return out, f"{len(DEEP)} management paths and HTTP methods checked, {len(out)} finding(s)"
