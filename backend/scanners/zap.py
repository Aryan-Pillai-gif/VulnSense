"""OWASP ZAP integration: scoped spider (+AJAX spider for JS-heavy sites), passive analysis, optional controlled active scan."""
import re, threading, time
from urllib.parse import urlparse
import requests
from .. import findings as F
from ..config import cfg
from .base import Unavailable

_LOCK = threading.Lock()   # one ZAP scan at a time: ZAP keeps a single session, so concurrent scans would mix alerts
RISK = {"informational": "info", "info": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
RISKCODE = {"0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical"}
CONF = {"user confirmed": "confirmed", "confirmed": "confirmed", "high": "high", "medium": "medium", "low": "low"}
# Rules disabled even in active mode: memory-corruption style probes and OS command injection can destabilise targets.
ACTIVE_DISABLED = "30001,30002,90020"
PROFILE = {  # spider children, depth, ajax spider, active scan, active minutes
    "quick": dict(children=30, depth=2, ajax=False, active=False, minutes=0),
    "professional": dict(children=100, depth=4, ajax=True, active=True, minutes=15),
    "deep": dict(children=300, depth=6, ajax=True, active=True, minutes=40),
}


KEY_MSG = "ZAP is running but rejected the request. Check that ZAP_API_KEY in your .env matches the key ZAP was started with."


def is_key_rejection(e):
    """Real ZAP closes the connection without any reply when the API key is wrong; a refused/timed-out connection means it is not running."""
    m = str(e)
    return "Remote end closed" in m or "Connection aborted" in m or "RemoteDisconnected" in m


class Zap:
    def __init__(self):
        self.url, self.key = cfg.ZAP_URL.rstrip("/"), cfg.ZAP_API_KEY

    def call(self, path, **kw):
        r = requests.get(f"{self.url}/JSON/{path}/", params={"apikey": self.key, **kw}, timeout=60)
        if r.status_code in (401, 403): raise Unavailable(KEY_MSG)
        if r.status_code != 200: raise RuntimeError(f"ZAP {path} returned HTTP {r.status_code}")
        return r.json()


def _wait(ctx, poll, budget, step=2):
    t0 = time.time()
    while time.time() - t0 < budget:
        ctx.check()
        if poll(): return True
        time.sleep(step)
    return False


def parse_alerts(alerts):
    out = []
    for a in alerts:
        conf = CONF.get(str(a.get("confidence", "")).strip().lower(), "suspected")
        if str(a.get("confidence", "")).lower() == "false positive": continue
        sev = RISK.get(str(a.get("risk", "")).strip().lower()) or RISKCODE.get(str(a.get("riskcode", "")).strip(), "info")
        cwe = a.get("cweid", ""); cwe = "" if str(cwe).strip() in ("", "-1", "0") else cwe
        ev = [x for x in (f"evidence: {a['evidence']}" if a.get("evidence") else "", f"parameter: {a['param']}" if a.get("param") else "", f"attack: {a['attack']}" if a.get("attack") else "", f"other: {a['other']}" if a.get("other") else "") if x]
        out.append(F.make("zap", a.get("pluginId", ""), a.get("alert", "ZAP finding"), sev, a.get("risk", "Informational"), conf, a.get("url", ""), 0, str(a.get("evidence", ""))[:300],
                          (str(a.get("description", "")) + " Fix: " + str(a.get("solution", "")))[:900], a.get("reference", "").split("\n")[0][:200] if a.get("reference") else cwe, cwe=cwe,
                          evidence="\n".join(ev)[:1200], impact=str(a.get("description", ""))[:400], remediation=str(a.get("solution", ""))[:700],
                          verification="Re-scan the same URL with ZAP; this alert should no longer appear."))
    return out


def scan_zap(ctx):
    z, prof = Zap(), PROFILE.get(ctx.profile_name, PROFILE["quick"])
    try: z.call("core/view/version")
    except requests.RequestException as e:
        raise Unavailable(KEY_MSG if is_key_rejection(e) else "ZAP is not reachable (is the zap container running?)")
    target, budget = ctx.scope["primary_url"], ctx.remaining(cfg.int("SCAN_TIMEOUT"))
    active = prof["active"] and ctx.options.get("allow_active", False)
    with _LOCK:
        ctx.check()
        z.call("core/action/newSession", name=f"vs-{ctx.scan_id}", overwrite="true")
        cname = f"vs-{ctx.scan_id}"; z.call("context/action/newContext", contextName=cname)
        host = re.escape(ctx.scope["host"]); sub = r"([^/]+\.)?" if ctx.scope["include_subdomains"] else ""
        z.call("context/action/includeInContext", contextName=cname, regex=rf"^https?://{sub}{host}(:\d+)?(/.*)?$")
        z.call("context/action/excludeFromContext", contextName=cname, regex=r".*(logout|signout|log-out|delete-account).*")
        z.call("context/action/setContextInScope", contextName=cname, booleanInScope="true")
        rules = []
        try:
            for k, v in (ctx.options.get("auth_headers") or {}).items():
                d = f"vs-auth-{ctx.scan_id}-{len(rules)}"
                z.call("replacer/action/addRule", description=d, enabled="true", matchType="REQ_HEADER", matchString=k, replacement=v, initiators=""); rules.append(d)
            z.call("spider/action/setOptionMaxDepth", Integer=prof["depth"])
            sid = z.call("spider/action/scan", url=target, maxChildren=prof["children"], recurse="true", contextName=cname, subtreeOnly="false")["scan"]
            try:
                if not _wait(ctx, lambda: int(z.call("spider/view/status", scanId=sid)["status"]) >= 100, budget): z.call("spider/action/stop", scanId=sid)
            except BaseException:
                z.call("spider/action/stop", scanId=sid); raise
            ajax_note = "ajax spider off"
            if prof["ajax"]:
                try:
                    z.call("ajaxSpider/action/scan", url=target, inScope="true", contextName=cname)
                    _wait(ctx, lambda: z.call("ajaxSpider/view/status")["status"] == "stopped", min(budget, 300), 3); z.call("ajaxSpider/action/stop"); ajax_note = "ajax spider run"
                except (requests.RequestException, RuntimeError): ajax_note = "ajax spider unavailable"
            _wait(ctx, lambda: int(z.call("pscan/view/recordsToScan")["recordsToScan"]) == 0, budget)
            if active:
                z.call("ascan/action/disableScanners", ids=ACTIVE_DISABLED)
                z.call("ascan/action/setOptionThreadPerHost", Integer=2); z.call("ascan/action/setOptionDelayInMs", Integer=100)
                z.call("ascan/action/setOptionMaxScanDurationInMins", Integer=prof["minutes"])
                aid = z.call("ascan/action/scan", url=target, recurse="true", inScopeOnly="true")["scan"]
                try:
                    if not _wait(ctx, lambda: int(z.call("ascan/view/status", scanId=aid)["status"]) >= 100, prof["minutes"] * 60 + 60, 3): z.call("ascan/action/stop", scanId=aid)
                except BaseException:
                    z.call("ascan/action/stop", scanId=aid); raise
            pu = urlparse(ctx.scope["primary_url"]); origin = f"{pu.scheme}://{pu.netloc}"   # includes the port (e.g. :3000)
            alerts, start = [], 0
            while True:
                page = z.call("core/view/alerts", baseurl=origin, start=start, count=500)["alerts"]
                alerts += page; start += 500
                if len(page) < 500: break
            urls = z.call("core/view/urls", baseurl=target).get("urls", [])
            ctx.discovery["zap_urls"] = urls[:500]
            ctx.discovery["zap_mode"] = f"passive+{'active' if active else 'no-active'}; {ajax_note}"
        finally:
            for d in rules:
                try: z.call("replacer/action/removeRule", description=d)
                except Exception: pass
            try: z.call("context/action/removeContext", contextName=cname)
            except Exception: pass
    return parse_alerts(alerts)
