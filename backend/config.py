"""Central configuration. Everything comes from environment variables (.env); nothing is hardcoded.
Values are read on access so tests and Docker can change them without re-importing."""
import os
from pathlib import Path

_DEFAULTS = {
    "VULNSENSE_DB": "data/vulnsense.db",
    "SCAN_ROOT": "./workspace",
    "ALLOWED_TARGETS": "",            # lab hostnames allowed to resolve to private IPs (e.g. juice-shop)
    "NMAP_ALLOWED_RANGES": "",        # admin-approved CIDR ranges for network scans (lab networks)
    "ZAP_URL": "http://127.0.0.1:8090",
    "ZAP_API_KEY": "",
    "GEMINI_API_KEY": "",
    "GEMINI_MODEL": "gemini-3.5-flash-lite",
    "SCAN_TIMEOUT": "600",            # per-tool timeout in seconds
    "MAX_CONCURRENT_SCANS": "2",
    "SCAN_STARTS_PER_HOUR": "20",
    "VERIFY_ATTEMPTS_PER_HOUR": "30",
    "GIT_HOSTS": "github.com,gitlab.com,bitbucket.org",
    "MAX_UPLOAD_MB": "50",
    "MAX_EXTRACT_MB": "200",
    "MAX_EXTRACT_FILES": "20000",
    "NUCLEI_RATE_LIMIT": "10",
    "NUCLEI_TEMPLATES": "",           # optional template directory (set in Docker image)
    "LOG_LEVEL": "INFO",
    "VERIFY_DNS_LABEL": "_vulnsense-verify",
    "MANUAL_AUTH_MAX_DAYS": "365",    # longest allowed manual authorization period
}


class _Cfg:
    def __getattr__(self, name):
        if name not in _DEFAULTS:
            raise AttributeError(name)
        return os.environ.get(name, _DEFAULTS[name])

    def int(self, name):
        try:
            return int(getattr(self, name))
        except ValueError:
            return int(_DEFAULTS[name])

    def csv(self, name):
        return [x.strip().lower() for x in getattr(self, name).split(",") if x.strip()]

    @property
    def scan_root(self) -> Path:
        p = Path(self.SCAN_ROOT).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p


cfg = _Cfg()
