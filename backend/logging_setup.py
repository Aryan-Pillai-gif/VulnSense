"""Structured (JSON-lines) logging. Secrets are never logged: callers pass only IDs and statuses."""
import json, logging, sys, time

_STD = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    def format(self, r):
        d = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r.created)), "level": r.levelname, "msg": r.getMessage(), "logger": r.name}
        d.update({k: v for k, v in r.__dict__.items() if k not in _STD})
        if r.exc_info:
            d["exc"] = self.formatException(r.exc_info)
        return json.dumps(d, default=str)


def setup(level="INFO"):
    root = logging.getLogger("vulnsense")
    if not root.handlers:
        h = logging.StreamHandler(sys.stdout); h.setFormatter(JsonFormatter()); root.addHandler(h)
    root.setLevel(level.upper()); root.propagate = False
    return root


log = logging.getLogger("vulnsense")


def event(name, **kw):
    log.info(name, extra=kw)
