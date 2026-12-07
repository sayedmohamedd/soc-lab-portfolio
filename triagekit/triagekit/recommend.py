"""Recommend-only output and the audit log. Nothing here changes any system."""

import ipaddress

from . import config
from .analysis import ip_sort_key
from .iocs import defang

HEADER = ("RECOMMENDATIONS - recommend-only: TriageKit never blocks, disables, "
          "isolates or deletes anything.")


class AuditLog:
    """Collects one line per step with a UTC time: 'time | LEVEL | message'."""

    def __init__(self, now):
        self._now = now
        self.lines = []

    def log(self, level, message):
        self.lines.append(f"{self._now()} | {level} | {message}")

    def write(self, path):
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write("\n".join(self.lines) + "\n")


def is_allowlisted(ip, allowlist=None):
    """True when the IP equals, or sits inside, an allowlist entry."""
    allowlist = config.ALLOWLIST if allowlist is None else allowlist
    address = ipaddress.ip_address(ip)
    return any(address in ipaddress.ip_network(entry, strict=False) for entry in allowlist)


def collect_leads(tables):
    """{ip: [(source, failed), ...]} from the lead rows of every table."""
    leads = {}
    for rows in tables:
        for row in rows:
            if row["lead"] == "LEAD":
                leads.setdefault(row["ip"], []).append((row["source"], row["failed"]))
    return leads


def build_recommendations(leads, allowlist=None):
    """Recommendation lines for leads. Allowlisted IPs are skipped."""
    lines = [HEADER]
    for ip in sorted(leads, key=ip_sort_key):
        if is_allowlisted(ip, allowlist):
            lines.append(f"SKIPPED {defang(ip)}: on allowlist, no recommendation")
            continue
        evidence = ", ".join(f"{source} {failed} failed" for source, failed in leads[ip])
        lines.append(f"RECOMMEND block {defang(ip)}: needs analyst approval (lead: {evidence})")
    return lines


def write_lines(path, lines):
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write("\n".join(lines) + "\n")
