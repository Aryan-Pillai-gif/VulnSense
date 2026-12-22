"""Starts VulnSense for the jsdom UI tests with DNS faked to a public address (so 'external' targets can be created offline)."""
import os, sys, tempfile
d = tempfile.mkdtemp(); os.environ.update(VULNSENSE_DB=f"{d}/ui.db", SCAN_ROOT=f"{d}/ws", ALLOWED_TARGETS="juice-shop", LOG_LEVEL="WARNING")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from backend import targets
targets._getaddrinfo = lambda h: ["93.184.216.34"]
import uvicorn
from backend.main import app
from backend import engine
def _unreachable(scope): raise OSError("offline UI test: no outbound traffic")
engine.webchecks_probe = _unreachable      # the UI test must never touch the network
uvicorn.run(app, host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8766, log_level="warning")
