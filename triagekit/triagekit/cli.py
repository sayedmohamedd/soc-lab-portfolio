"""Command line and the pipeline: read -> analyse -> extract -> enrich -> write."""

import argparse
import os
import sys
import time
from datetime import datetime, timezone

from . import analysis, config, enrich, iocs, readers, recommend, report
from .secrets_guard import MissingKeyError, get_api_key, mask_key

TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
EXIT_OK, EXIT_ERROR, EXIT_USAGE = 0, 1, 2


def utc_now():
    return datetime.now(timezone.utc).strftime(TIME_FORMAT)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="triagekit",
        description="Read-only, recommend-only SOC log triage. Never blocks or changes anything.",
    )
    parser.add_argument("input_dir", help="folder with ssh_auth.log, signins.csv, alerts.json, alerts.jsonl, notes.txt")
    parser.add_argument("--out-dir", default="output", help="folder for the report files (default: output)")
    parser.add_argument("--offline", metavar="INTEL_JSON",
                        help="answer enrichment from a local lab intel file: no network, no key")
    parser.add_argument("--now", metavar="UTC_TIME",
                        help="fixed UTC time like 2026-03-12T12:00:00Z, for reproducible sample output")
    return parser


def run_source(name, reader, path, audit, summary):
    """Read one source. A problem with the whole file affects only this source."""
    try:
        records, bad = reader(path)
    except readers.InputError as error:
        audit.log("ERROR", f"{name}: {error}")
        summary.append(f"{name}: ERROR {error}")
        return None
    audit.log("INFO", f"read {name} ({os.path.basename(path)}): {len(records)} records, {len(bad)} bad")
    for message in bad:
        audit.log("WARN", f"{name}: skipped {message}")
    summary.append(f"{name}: {len(records)} records, {len(bad)} bad")
    return records


def run_pipeline(input_dir, out_dir, fetch, source_name, now, sleep=time.sleep, delay=None):
    """Run everything and return (exit_code, summary_lines)."""
    audit = recommend.AuditLog(now)
    summary, failed_sources = [], 0
    audit.log("INFO", f"start: input={input_dir} out={out_dir}")
    os.makedirs(out_dir, exist_ok=True)
    path = lambda key: os.path.join(input_dir, config.INPUT_FILES[key])

    # 1. read the four structured formats
    tables, lead_ips = [], {}
    for key, reader in (("ssh_log", readers.read_ssh_log), ("csv_signins", readers.read_signins_csv)):
        events = run_source(key, reader, path(key), audit, summary)
        if events is None:
            failed_sources += 1
            continue
        rows = analysis.build_lead_table(key, analysis.count_failed_logins(events))
        tables.append(rows)
        for row in rows:
            if row["lead"] == "LEAD":
                lead_ips.setdefault(row["ip"], set()).add(key)
                audit.log("INFO", f"lead {iocs.defang(row['ip'])} from {key}: {row['failed']} failed ({row['pattern']})")
    report.write_csv(os.path.join(out_dir, "failed_logins.csv"),
                     ("source", "ip", "failed", "distinct_users", "lead", "pattern", "success_followed"),
                     [row for rows in tables for row in rows])

    alerts = []
    for key, reader in (("alerts_json", readers.read_alerts_json), ("alerts_jsonl", readers.read_alerts_jsonl)):
        records = run_source(key, reader, path(key), audit, summary)
        if records is None:
            failed_sources += 1
        else:
            alerts.extend(records)
    report.write_csv(os.path.join(out_dir, "alerts.csv"),
                     ("alert_id", "title", "severity", "ip", "user", "host", "source"), alerts)

    # 2. extract IOCs from the free-text notes and add the lead IPs
    origins, found = {}, {kind: [] for kind in iocs.TYPE_ORDER}
    try:
        text = readers.read_text(path("notes"))
    except readers.InputError as error:
        audit.log("ERROR", f"notes: {error}")
        summary.append(f"notes: ERROR {error}")
        failed_sources += 1
        text = ""
    else:
        for kind, value in iocs.flatten(iocs.extract_iocs(text)):
            origins.setdefault((kind, value), set()).add("notes")
    for ip, sources in lead_ips.items():
        origins.setdefault(("ip", ip), set()).update(sources)
    for (kind, value) in origins:
        found[kind].append(value)
    ioc_pairs = [(kind, value) for kind in iocs.TYPE_ORDER for value in sorted(
        found[kind], key=(analysis.ip_sort_key if kind == "ip" else str))]
    audit.log("INFO", f"extracted {len(ioc_pairs)} unique IOCs")

    # 3. enrich the IPs (offline file or live API)
    ips = [value for kind, value in ioc_pairs if kind == "ip"]
    enrichment = enrich.enrich_all(ips, fetch, source_name, now, sleep=sleep, delay=delay, audit=audit.log)

    # 4. report, recommendations, audit log
    rows = report.build_report_rows(ioc_pairs, origins, enrichment)
    report.write_report(os.path.join(out_dir, "report.csv"), rows)
    lines = recommend.build_recommendations(recommend.collect_leads(tables))
    recommend.write_lines(os.path.join(out_dir, "recommendations.txt"), lines)
    audit.log("INFO", f"wrote report.csv ({len(rows)} rows), recommendations.txt, failed_logins.csv, alerts.csv")
    audit.log("INFO", "done: no action was taken, recommendations need analyst approval")
    audit.write(os.path.join(out_dir, "audit_log.txt"))

    summary.append(f"IOCs: {len(ioc_pairs)} unique, {sum(1 for r in rows if r['status'] != config.STATUS_OK)} not ok")
    summary.append(f"wrote: report.csv, failed_logins.csv, alerts.csv, recommendations.txt, audit_log.txt in {out_dir}")
    return (EXIT_ERROR if failed_sources else EXIT_OK), summary


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not os.path.isdir(args.input_dir):
        print(f"ERROR: input folder not found: {args.input_dir}", file=sys.stderr)
        return EXIT_USAGE
    if args.now:
        try:
            datetime.strptime(args.now, TIME_FORMAT)
        except ValueError:
            print("ERROR: --now must look like 2026-03-12T12:00:00Z", file=sys.stderr)
            return EXIT_USAGE
        now = lambda: args.now
    else:
        now = utc_now

    if args.offline:
        try:
            fetch = enrich.offline_fetcher(args.offline)
        except (OSError, ValueError) as error:
            print(f"ERROR: cannot use lab intel file {args.offline}: {error}", file=sys.stderr)
            return EXIT_USAGE
        source_name, delay = config.OFFLINE_SOURCE_NAME, 0
    else:
        try:
            key = get_api_key()
        except MissingKeyError as error:
            print(f"ERROR: {error}", file=sys.stderr)
            return EXIT_USAGE
        print(f"Live mode: using API key {mask_key(key)}")
        fetch, source_name, delay = enrich.live_fetcher(key), config.API_SOURCE_NAME, None

    code, summary = run_pipeline(args.input_dir, args.out_dir, fetch, source_name, now, delay=delay)
    print("TriageKit summary")
    for line in summary:
        print("  " + line)
    return code


if __name__ == "__main__":
    sys.exit(main())
