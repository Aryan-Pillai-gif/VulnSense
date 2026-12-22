"""Nmap service discovery. Strictly limited to IP addresses inside the verified scope. No NSE scripts, no exploitation."""
import ipaddress, xml.etree.ElementTree as ET
from .. import findings as F, targets
from ..config import cfg
from .base import run_cmd, Skipped

# port -> (severity, title, why)
RISKY = {
    21: ("medium", "FTP service exposed", "FTP sends credentials and data unencrypted."),
    23: ("high", "Telnet service exposed", "Telnet is unencrypted and a common brute-force target."),
    135: ("medium", "Windows RPC exposed", "RPC endpoints are a frequent lateral-movement target."),
    139: ("high", "NetBIOS/SMB exposed", "SMB should not be reachable from untrusted networks."),
    445: ("high", "SMB service exposed", "SMB should not be reachable from untrusted networks."),
    1433: ("high", "Microsoft SQL Server exposed", "Databases should not be directly reachable from untrusted networks."),
    1521: ("high", "Oracle database listener exposed", "Databases should not be directly reachable from untrusted networks."),
    3306: ("high", "MySQL/MariaDB exposed", "Databases should not be directly reachable from untrusted networks."),
    3389: ("high", "Remote Desktop (RDP) exposed", "RDP is heavily targeted by brute force and exploits."),
    5432: ("high", "PostgreSQL exposed", "Databases should not be directly reachable from untrusted networks."),
    5900: ("high", "VNC exposed", "VNC often has weak or no authentication."),
    5984: ("high", "CouchDB exposed", "Databases should not be directly reachable from untrusted networks."),
    6379: ("high", "Redis exposed", "Redis frequently runs without authentication."),
    9200: ("high", "Elasticsearch exposed", "Search clusters often have no authentication."),
    11211: ("high", "Memcached exposed", "Memcached has no authentication and can leak cached data."),
    27017: ("high", "MongoDB exposed", "Databases should not be directly reachable from untrusted networks."),
}


def authorised_ips(ctx):
    """Re-validate every IP at scan time. Anything outside the verified scope or in a forbidden range is dropped."""
    ok = []
    for ip in ctx.scope.get("network_ips", []):
        try:
            ipaddress.ip_address(ip)
            if targets.ip_block_reason(ip, lab=ctx.scope["lab"]) is None: ok.append(ip)
        except ValueError:
            pass
    return ok[:16]


def parse_nmap_xml(xml_text, source_ip=None):
    out, svc = [], []
    root = ET.fromstring(xml_text)
    for h in root.findall("host"):
        a = h.find("address"); ip = a.get("addr") if a is not None else source_ip
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open": continue
            s = p.find("service"); port = int(p.get("portid")); proto = p.get("protocol")
            name = (s.get("name") if s is not None else "") or "unknown"
            ver = " ".join(x for x in ((s.get("product") if s is not None else ""), (s.get("version") if s is not None else "")) if x)
            svc.append({"ip": ip, "port": port, "proto": proto, "service": name, "version": ver})
            aff = f"{ip}:{port}/{proto}"; ev = f"nmap: {aff} open, service={name}" + (f", version={ver}" if ver else "")
            if port in RISKY:
                sev, t, why = RISKY[port]
                out.append(F.make("nmap", f"exposed-{port}", f"{t} ({aff})", sev, "n/a", "confirmed", aff, 0, "", f"{t}. {why} The port was reachable from where VulnSense runs.", cwe="CWE-284", evidence=ev,
                                  impact=why + " Reachability from the internet was not separately confirmed if you scanned from a private network.",
                                  remediation="Block this port at the firewall/security group, or restrict it to trusted IPs or a VPN. Disable the service if unused.",
                                  verification="Re-scan; the port should be closed or filtered."))
            else:
                out.append(F.make("nmap", f"open-{port}", f"Open port {port}/{proto} ({name}{(' ' + ver) if ver else ''})", "info", "n/a", "confirmed", aff, 0, "", "Service inventory entry: this port accepted a connection.", cwe="", evidence=ev,
                                  impact="Informational. Every exposed service increases attack surface; confirm it is intended.",
                                  remediation="If this service is not required, close or firewall the port. Keep exposed software patched.", verification="Re-scan to confirm the intended exposure."))
    return out, svc


def scan_nmap(ctx):
    ips = authorised_ips(ctx)
    if not ips: raise Skipped("no verified IP addresses in scope for network assessment")
    n = 100 if ctx.profile_name == "professional" else 1000
    out, services = [], []
    for ip in ips:
        ctx.check()
        cmd = ["nmap", "-sV", "--version-light", "-Pn", "-T3", "--top-ports", str(n), "--open", "--max-retries", "2", "--host-timeout", "300s", "-oX", "-"] + (["-6"] if ":" in ip else []) + [ip]
        r = run_cmd(cmd, ctx, ctx.remaining(cfg.int("SCAN_TIMEOUT")))
        if not r.stdout.strip(): raise RuntimeError((r.stderr or "nmap produced no output")[:200])
        f, s = parse_nmap_xml(r.stdout, ip); out += f; services += s
    ctx.discovery["services"] = services
    return out
