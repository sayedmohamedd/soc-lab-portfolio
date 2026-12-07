"""One reader per input format.

Every reader returns ``(records, bad_records)``:

* ``records`` is a plain list of dictionaries,
* ``bad_records`` is a list of short messages for records that were skipped
  (so nothing is dropped silently).

A problem with the whole file (missing file, invalid JSON) raises
``InputError`` with a message that says what to check.
"""

import csv
import ipaddress
import json
import re

from .config import MISSING

ENCODING = "utf-8"

FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port")
ACCEPTED_RE = re.compile(r"Accepted \S+ for (\S+) from (\S+) port")


class InputError(Exception):
    """The whole input file cannot be used."""


def _open_text(path):
    try:
        return open(path, "r", encoding=ENCODING, errors="replace", newline="")
    except FileNotFoundError:
        raise InputError(f"file not found: {path} (check the path and the file name)")
    except OSError as error:
        raise InputError(f"cannot read {path}: {error.strerror}")


def is_valid_ipv4(text):
    """True only for a real IPv4 address (999.10.10.10 is rejected)."""
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def _login_event(kind, user, ip, count=1):
    return {"kind": kind, "user": user, "ip": ip, "count": count}


def read_ssh_log(path):
    """Read an SSH auth log line by line into login events."""
    events, bad = [], []
    with _open_text(path) as handle:
        for line_no, line in enumerate(handle, start=1):
            failed = FAILED_RE.search(line)
            accepted = None if failed else ACCEPTED_RE.search(line)
            match = failed or accepted
            if match is None:
                continue  # not a login line (blank line, session message, ...)
            user, ip = match.group(1), match.group(2)
            if not is_valid_ipv4(ip):
                bad.append(f"line {line_no}: invalid IP address '{ip}'")
                continue
            events.append(_login_event("failed" if failed else "success", user, ip))
    return events, bad


def read_signins_csv(path):
    """Read a sign-in CSV; numeric text such as '7' becomes the number 7."""
    events, bad = [], []
    with _open_text(path) as handle:
        for row_no, row in enumerate(csv.DictReader(handle), start=1):
            result = (row.get("result") or "").strip().lower()
            ip = (row.get("src_ip") or "").strip()
            user = (row.get("user") or "").strip() or MISSING
            if result not in ("failure", "success"):
                bad.append(f"row {row_no}: missing or unknown result '{result}'")
                continue
            if not is_valid_ipv4(ip):
                bad.append(f"row {row_no}: invalid IP address '{ip}'")
                continue
            if result == "success":
                events.append(_login_event("success", user, ip, 0))
                continue
            raw_count = (row.get("failed_count") or "").strip()
            try:
                count = int(raw_count)
            except ValueError:
                bad.append(f"row {row_no}: failed_count '{raw_count}' is not a number")
                continue
            if count < 0:
                bad.append(f"row {row_no}: failed_count {count} is negative")
                continue
            events.append(_login_event("failed", user, ip, count))
    return events, bad


def normalize_alert(obj, source):
    """Turn one alert object into a flat dictionary; missing values become N/A."""
    if not isinstance(obj, dict):
        raise ValueError("alert is not a JSON object")
    entities = obj.get("entities")
    if not isinstance(entities, dict):
        entities = {}
    return {
        "alert_id": obj.get("alert_id") or MISSING,
        "title": obj.get("title") or MISSING,
        "severity": obj.get("severity") or MISSING,
        "ip": entities.get("ip") or MISSING,
        "user": entities.get("user") or MISSING,
        "host": entities.get("host") or MISSING,
        "source": source,
    }


def read_alerts_json(path):
    """Read a JSON array of alerts."""
    source = _file_name(path)
    with _open_text(path) as handle:
        try:
            data = json.load(handle)
        except json.JSONDecodeError as error:
            raise InputError(f"{source} is not valid JSON ({error.msg} at line {error.lineno}); check the file")
    if not isinstance(data, list):
        raise InputError(f"{source} must contain a JSON array of alerts")
    alerts, bad = [], []
    for number, item in enumerate(data, start=1):
        try:
            alerts.append(normalize_alert(item, source))
        except ValueError as error:
            bad.append(f"item {number}: {error}")
    return alerts, bad


def read_alerts_jsonl(path):
    """Read JSON Lines: one alert object per line."""
    source = _file_name(path)
    alerts, bad = [], []
    with _open_text(path) as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                alerts.append(normalize_alert(json.loads(line), source))
            except json.JSONDecodeError:
                bad.append(f"line {line_no}: not valid JSON")
            except ValueError as error:
                bad.append(f"line {line_no}: {error}")
    return alerts, bad


def read_text(path):
    """Read a free-text file (analyst notes, email reports) as one string."""
    with _open_text(path) as handle:
        return handle.read()


def _file_name(path):
    return str(path).replace("\\", "/").rsplit("/", 1)[-1]
