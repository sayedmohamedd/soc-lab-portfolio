"""CSV writing: fixed columns, visible N/A, and protection against CSV (formula) injection."""

import csv

from . import config
from .iocs import defang

DANGEROUS_START = ("=", "+", "-", "@", "\t", "\r")


def neutralize_cell(value):
    """Prefix a quote when a cell could be run as a formula in a spreadsheet."""
    text = str(value)
    if text.startswith(DANGEROUS_START):
        return "'" + text
    return text


def write_csv(path, columns, rows):
    """Write rows with fixed columns. A missing key is written as N/A; extra
    keys are ignored on purpose so the layout never changes."""
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(columns)
        for row in rows:
            writer.writerow([neutralize_cell(row.get(column, config.MISSING)) for column in columns])


def ioc_display(kind, value):
    """IOCs are written defanged (IPs and domains); hashes stay as they are."""
    return defang(value) if kind in ("ip", "domain") else value


def build_report_rows(ioc_pairs, origins, enrichment):
    """One row per unique IOC. An IOC that was not enriched still gets a row."""
    rows = []
    for kind, value in ioc_pairs:
        result = enrichment.get(value) if kind == "ip" else None
        if result is None:
            result = {
                "status": config.STATUS_NOT_ENRICHED, "score": config.MISSING,
                "reports": config.MISSING, "source": config.MISSING,
                "checked_at": config.MISSING, "note": "only IPs are enriched",
            }
        rows.append({
            "ioc": ioc_display(kind, value),
            "type": kind,
            "origin": "+".join(sorted(origins.get((kind, value), {"unknown"}))),
            **result,
        })
    return rows


def write_report(path, rows):
    write_csv(path, config.REPORT_COLUMNS, rows)
