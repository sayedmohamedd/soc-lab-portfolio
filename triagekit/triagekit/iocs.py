"""IOC extraction. A regex match is only a candidate: it is validated or filtered."""

import ipaddress
import re

from . import config

# (?<!\d\.) and (?!\.\d) stop a longer dotted number such as 10.1.2.3.4 from
# being cut into a valid-looking address.
IPV4_RE = re.compile(r"(?<!\d\.)\b\d{1,3}(?:\.\d{1,3}){3}\b(?!\.\d)")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.IGNORECASE)


def _hash_re(length):
    # Not preceded or followed by a letter or digit, so a SHA-256 never
    # produces an MD5 and a cut-off hash produces nothing.
    return re.compile(r"(?<![A-Za-z0-9])[a-fA-F0-9]{%d}(?![A-Za-z0-9])" % length)


HASH_RES = {"md5": _hash_re(32), "sha1": _hash_re(40), "sha256": _hash_re(64)}
TYPE_ORDER = ("ip", "domain", "md5", "sha1", "sha256")


def refang(text):
    """Undo simple defanging. Used inside the script only, never in the report."""
    return text.replace("[.]", ".").replace("hxxp", "http")


def defang(value):
    """Make an IOC safe to paste into a ticket or the report."""
    return value.replace(".", "[.]")


def extract_ips(text):
    """Valid IPv4 addresses, unique, in numeric order."""
    found = set()
    for candidate in IPV4_RE.findall(text):
        try:
            found.add(str(ipaddress.IPv4Address(candidate)))
        except ValueError:
            continue  # looks like an IP but is not valid, e.g. 999.10.10.10
    return sorted(found, key=lambda ip: int(ipaddress.IPv4Address(ip)))


def extract_domains(text):
    """Lower-case domains, unique and sorted, without file names such as a.exe."""
    found = set()
    for candidate in DOMAIN_RE.findall(text):
        name = candidate.lower()
        if name.endswith(config.IGNORED_EXTENSIONS):
            continue
        found.add(name)
    return sorted(found)


def extract_hashes(text):
    """Dictionary md5/sha1/sha256 -> sorted unique lower-case hashes."""
    return {
        kind: sorted({match.lower() for match in pattern.findall(text)})
        for kind, pattern in HASH_RES.items()
    }


def extract_iocs(text):
    """All IOC types from free text. Defanged input is refanged first."""
    clean = refang(text)
    result = {"ip": extract_ips(clean), "domain": extract_domains(clean)}
    result.update(extract_hashes(clean))
    return result


def flatten(iocs):
    """[(type, value), ...] in the fixed type order."""
    return [(kind, value) for kind in TYPE_ORDER for value in iocs[kind]]
