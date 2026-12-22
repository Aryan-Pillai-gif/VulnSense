"""HTTP client for VulnSense's own requests (verification, crawling, header/TLS checks).

Defence against SSRF and DNS rebinding: the destination IP is resolved and validated *inside the socket connect call*, and the
connection is made to that validated IP (Host header / SNI still use the hostname). Redirects are followed manually and every
hop must stay inside the verified scope."""
import requests, urllib3
from urllib.parse import urljoin, urlparse
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util.connection import create_connection
from . import targets

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class OutOfScope(Exception):
    pass


def _guard(host):
    ips = targets.resolve_validated(host)
    return ips[0]


class _Pin:
    def _new_conn(self):
        ip = _guard(self._dns_host)
        return create_connection((ip, self.port), self.timeout, source_address=self.source_address, socket_options=self.socket_options)


class _C(_Pin, HTTPConnection): pass
class _SC(_Pin, HTTPSConnection): pass
class _P(HTTPConnectionPool): ConnectionCls = _C
class _SP(HTTPSConnectionPool): ConnectionCls = _SC


class _Adapter(HTTPAdapter):
    def init_poolmanager(self, *a, **k):
        super().init_poolmanager(*a, **k)
        self.poolmanager.pool_classes_by_scheme = {"http": _P, "https": _SP}


def session():
    s = requests.Session(); s.trust_env = False
    a = _Adapter(max_retries=0); s.mount("http://", a); s.mount("https://", a)
    s.headers["User-Agent"] = "VulnSense/2.0 (+authorised security assessment)"
    return s


def fetch(url, scope_hosts, method="GET", headers=None, follow_redirects=True, max_redirects=5, timeout=10, max_bytes=2_000_000,
          verify=False, sess=None):
    """Fetch url. scope_hosts: set of hostnames OR callable(host)->bool defining the allowed scope for every hop."""
    allowed = scope_hosts if callable(scope_hosts) else (lambda h: h.lower() in {x.lower() for x in scope_hosts})
    s = sess or session()
    for _ in range(max_redirects + 1):
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname: raise OutOfScope(f"Blocked non-http URL: {url[:80]}")
        if p.username or p.password: raise OutOfScope("Blocked URL with credentials")
        if not allowed(p.hostname): raise OutOfScope(f"{p.hostname} is outside the verified scope")
        r = s.request(method, url, headers=headers, timeout=timeout, allow_redirects=False, stream=True, verify=verify)
        body = b""
        for chunk in r.iter_content(8192):
            body += chunk
            if len(body) >= max_bytes: break
        r.close(); r._content = body; r._content_consumed = True
        if follow_redirects and r.is_redirect and r.headers.get("Location"):
            url = urljoin(url, r.headers["Location"]); continue
        return r
    raise OutOfScope("Too many redirects")
