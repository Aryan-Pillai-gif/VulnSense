"""Shared scanner plumbing: scan context, cancellation, resource-limited subprocess execution."""
import subprocess, threading, time
from dataclasses import dataclass, field


class Cancelled(Exception): pass
class Unavailable(Exception): pass
class Skipped(Exception): pass


class Partial(Exception):
    """A scanner stopped early (e.g. timeout) but produced usable results. They are kept and labelled 'partial'."""
    def __init__(self, findings, note):
        super().__init__(note); self.findings, self.note = findings, note


@dataclass
class ScanContext:
    scan_id: int
    project: dict
    profile: dict                 # entry from profiles.PROFILES
    profile_name: str
    scope: dict                   # primary_url, host, lab, include_subdomains, in_scope(callable), network_ips, source_dir
    options: dict = field(default_factory=dict)      # allow_active, auth_headers (memory only, never persisted)
    cancel: threading.Event = field(default_factory=threading.Event)
    deadline: float = 0.0
    discovery: dict = field(default_factory=dict)    # filled by web discovery: urls, technologies...

    def check(self):
        if self.cancel.is_set(): raise Cancelled()
        if self.deadline and time.time() > self.deadline: raise subprocess.TimeoutExpired("scan", 0)

    def remaining(self, cap):
        return max(5, min(cap, int(self.deadline - time.time()))) if self.deadline else cap


def run_cmd(cmd, ctx, timeout):
    """Run an argument list (never a shell). Honours cancellation and timeout; kills the process on either."""
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    except FileNotFoundError:
        raise Unavailable(f"{cmd[0]} is not installed")
    t0 = time.time()
    while True:
        try:
            out, err = p.communicate(timeout=1)
            return subprocess.CompletedProcess(cmd, p.returncode, out, err)
        except subprocess.TimeoutExpired:
            if ctx.cancel.is_set():
                p.kill(); p.communicate(); raise Cancelled()
            if time.time() - t0 > timeout:
                p.kill(); p.communicate(); raise subprocess.TimeoutExpired(cmd, timeout)
