"""Failed-login analysis. Output wording says LEAD, never a verdict."""

import ipaddress

from . import config


def count_failed_logins(events):
    """Count failed logins and distinct users per source IP.

    ``success_followed`` is True when a successful login from the same IP came
    after at least one failure for that IP.
    """
    stats = {}
    for event in events:
        entry = stats.setdefault(
            event["ip"], {"failed": 0, "users": set(), "success_followed": False}
        )
        if event["kind"] == "failed":
            entry["failed"] += event["count"]
            entry["users"].add(event["user"])
        elif entry["failed"] > 0:
            entry["success_followed"] = True
    return {ip: entry for ip, entry in stats.items() if entry["failed"] > 0}


def pattern_hint(failed, distinct_users):
    """Short hint for a flagged IP: a hint of brute force or password spraying."""
    if distinct_users == 1:
        return "many attempts, one user"
    if (
        distinct_users >= config.SPRAY_MIN_USERS
        and failed / distinct_users <= config.SPRAY_MAX_ATTEMPTS_PER_USER
    ):
        return "few attempts per user, many users"
    return "mixed pattern"


def ip_sort_key(ip):
    """Numeric IPv4 order, so 9.x sorts before 10.x."""
    return int(ipaddress.IPv4Address(ip))


def build_lead_table(source, stats, threshold=None):
    """Rows for one source, most failures first, ties by numeric IP."""
    if threshold is None:
        threshold = config.FAILED_LOGIN_THRESHOLD
    rows = []
    for ip, entry in stats.items():
        failed = entry["failed"]
        distinct = len(entry["users"])
        flagged = failed >= threshold
        rows.append({
            "source": source,
            "ip": ip,
            "failed": failed,
            "distinct_users": distinct,
            "lead": "LEAD" if flagged else "no",
            "pattern": pattern_hint(failed, distinct) if flagged else "below threshold",
            "success_followed": "yes" if entry["success_followed"] else "no",
        })
    rows.sort(key=lambda row: (-row["failed"], ip_sort_key(row["ip"])))
    return rows
