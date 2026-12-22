"""Target validation, SSRF protection, scope and ownership verification.

Model
-----
* LAB targets: localhost / loopback literals and hostnames listed in ALLOWED_TARGETS (e.g. the bundled Juice Shop).
  They may resolve to loopback/private addresses. Link-local, multicast, unspecified and cloud-metadata addresses stay blocked.
* EXTERNAL targets: everything else. The hostname must resolve ONLY to globally routable public addresses, and the domain
  must be verified (DNS TXT or HTTP token) before any scan. Redirects may never leave the verified scope.
"""
import ipaddress, re, secrets, socket, time
from urllib.parse import urlparse
from .config import cfg


class TargetError(Exception):
    def __init__(self, msg, status=400):
        super().__init__(msg); self.status = status


METADATA_IPS = {ipaddress.ip_address(x) for x in ("169.254.169.254", "169.254.170.2", "100.100.100.200", "192.0.0.192", "fd00:ec2::254")}
_BLOCKED_NETS_EXTERNAL = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "2002::/16", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15")]
LOCALS = {"localhost", "127.0.0.1", "::1"}


def _unmap(ip):
    return ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip


def ip_block_reason(ip, lab=False):
    """Return a human-readable reason if the address must not be contacted, else None."""
    ip = _unmap(ipaddress.ip_address(ip) if not hasattr(ip, "version") else ip)
    if ip in METADATA_IPS: return "cloud metadata address"
    if ip.is_multicast: return "multicast address"
    if ip.is_link_local: return "link-local address"
    if ip.is_unspecified: return "unspecified address"
    if lab:
        return None if (ip.is_loopback or ip.is_private) else ("not a loopback/private address (lab host must stay local)" if not ip.is_global else None)
    if ip.is_loopback: return "loopback address"
    if ip.is_private: return "private address"
    if any(ip in n for n in _BLOCKED_NETS_EXTERNAL): return "reserved/transition address range"
    if not ip.is_global: return "non-public address"
    return None


def lab_hosts():
    return LOCALS | set(cfg.csv("ALLOWED_TARGETS"))


def is_lab_host(host):
    h = (host or "").lower().rstrip(".")
    if h in lab_hosts(): return True
    try: return ipaddress.ip_address(h).is_loopback
    except ValueError: return False


def _getaddrinfo(host):  # separate function so tests can simulate DNS
    return [ai[4][0] for ai in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]


def resolve_validated(host, lab=None):
    """Resolve host and validate EVERY returned address. Called at validation time and again at connect time (anti DNS-rebinding)."""
    host = host.strip("[]").rstrip(".").lower()
    lab = is_lab_host(host) if lab is None else lab
    try:
        ip = ipaddress.ip_address(host); ips = [str(ip)]
    except ValueError:
        try: ips = list(dict.fromkeys(_getaddrinfo(host)))
        except (socket.gaierror, UnicodeError): raise TargetError(f"Could not resolve {host}", 400)
    if not ips: raise TargetError(f"{host} has no address records")
    for i in ips:
        why = ip_block_reason(i, lab)
        if why: raise TargetError(f"{host} resolves to {i} ({why}); blocked to prevent SSRF", 403)
    return ips


def clean_host(h):
    h = (h or "").strip().lower().rstrip(".")
    if not h or len(h) > 253: raise TargetError("Invalid host")
    try:
        ipaddress.ip_address(h.strip("[]")); return h.strip("[]")
    except ValueError: pass
    if re.fullmatch(r"[0-9a-fx.]+", h):
        raise TargetError("Numeric/obfuscated IP notation is not accepted; use a normal hostname or dotted IP")
    try: h = h.encode("idna").decode()
    except UnicodeError: raise TargetError("Invalid hostname")
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*", h):
        raise TargetError("Invalid hostname characters")
    return h


def parse_url(url):
    """Parse and sanitise a web target. Returns dict(url, scheme, host, port, lab)."""
    u = urlparse((url or "").strip())
    if u.scheme not in ("http", "https") or not u.hostname: raise TargetError("Target must be an http(s) URL")
    if u.username or u.password: raise TargetError("URLs containing credentials are not accepted")
    try: port = u.port
    except ValueError: raise TargetError("Invalid port")
    host = clean_host(u.hostname)
    return {"url": url.strip(), "scheme": u.scheme, "host": host, "port": port or (443 if u.scheme == "https" else 80), "lab": is_lab_host(host)}


def host_in_scope(host, scopes):
    """scopes: iterable of dict(kind, value, include_subdomains, verified). Only verified entries count."""
    host = host.lower().rstrip(".")
    for s in scopes:
        if not s["verified"] or s["kind"] != "domain": continue
        v = s["value"].lower()
        if host == v or (s.get("include_subdomains") and host.endswith("." + v)): return True
    return False


# ---------- ownership verification ----------
WELL_KNOWN = "/.well-known/vulnsense-verification.txt"


def new_token():
    return "vulnsense-verify=" + secrets.token_urlsafe(24)


def _txt_lookup(name):  # patched in tests
    import dns.resolver
    try:
        return [b"".join(r.strings).decode("utf8", "replace") for r in dns.resolver.resolve(name, "TXT", lifetime=6)]
    except Exception:
        return []


def check_dns_txt(domain, token):
    return token in [t.strip().strip('"') for t in _txt_lookup(f"{cfg.VERIFY_DNS_LABEL}.{domain}")]


def check_http_token(host, token, port=None):
    from . import safehttp
    for scheme in ("https", "http"):
        try:
            netloc = f"{host}:{port}" if port else host
            r = safehttp.fetch(f"{scheme}://{netloc}{WELL_KNOWN}", scope_hosts={host.lower()}, follow_redirects=False, timeout=8, max_bytes=4096, verify=True)
            if r.status_code == 200 and token in r.text: return True
        except Exception:
            continue
    return False


def verify_entry(entry):
    """Live ownership check for a scope entry. Returns (ok, method)."""
    if entry["kind"] == "domain":
        if is_lab_host(entry["value"]): return True, "lab-allowlist"
        if check_dns_txt(entry["value"], entry["token"]): return True, "dns-txt"
        if check_http_token(entry["value"], entry["token"]): return True, "http-file"
        return False, None
    if entry["kind"] == "ip":
        if check_http_token(entry["value"], entry["token"]): return True, "http-file"
        return False, None
    return False, None


# ---------- rate limiting ----------
class RateLimiter:
    def __init__(self): self.hits = {}
    def check(self, key, limit, window=3600):
        now = time.time(); h = [t for t in self.hits.get(key, []) if now - t < window]
        if len(h) >= limit:
            self.hits[key] = h; return False
        h.append(now); self.hits[key] = h; return True


limiter = RateLimiter()


def ranges_allowed():
    out = []
    for r in cfg.csv("NMAP_ALLOWED_RANGES"):
        try: out.append(ipaddress.ip_network(r, strict=False))
        except ValueError: pass
    return out
