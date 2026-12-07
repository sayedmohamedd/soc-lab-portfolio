# TriageKit plan (written before any code)

## Goal
A small read-only command-line toolkit for a Tier 1 SOC shift. It reads logs in
four formats, counts failed sign-ins per IP, extracts IOCs from free text,
enriches IPs with one threat-intelligence source, writes an honest CSV report
and only *recommends* actions. An analyst decides.

## Inputs (all synthetic, documentation IP ranges and example domains only)
| File in `data/` | Format | Used for |
|---|---|---|
| `ssh_auth.log` | plain text (syslog style) | failed logins, both `Failed password for <user>` and `Failed password for invalid user <user>` |
| `signins.csv` | CSV | failed logins with a numeric `failed_count` stored as text |
| `alerts.json` | JSON array | alerts, some with missing fields |
| `alerts.jsonl` | JSON Lines (the fourth format) | more alerts, one bad line |
| `notes.txt` | free text | IOC extraction (IPs, domains, hashes, defanged values) |
| `lab_intel.json` | JSON | offline "threat intelligence" answers so everything runs without a key |

## Outputs (written to `--out-dir`)
- `failed_logins.csv` - per source and per IP: failed count, distinct users, lead flag, pattern hint, success followed
- `alerts.csv` - normalised alerts with `N/A` for missing values
- `report.csv` - one row per unique IOC with a status column
- `recommendations.txt` - recommend-only lines, allowlisted IPs skipped
- `audit_log.txt` - every step with a UTC time

## Functions (one job each)
- `readers.py`: `read_ssh_log`, `read_signins_csv`, `read_alerts_json`, `read_alerts_jsonl`, `read_text`
- `analysis.py`: `count_failed_logins`, `build_lead_table`
- `iocs.py`: `refang`, `defang`, `extract_ips`, `extract_domains`, `extract_hashes`, `extract_iocs`
- `enrich.py`: `enrich_ip` (cache, pacing, timeout, bounded retry), `enrich_all`, `offline_fetcher`, `live_fetcher`
- `report.py`: `neutralize_cell`, `build_report_rows`, `write_report`
- `recommend.py`: `build_recommendations`, `AuditLog`
- `secrets_guard.py`: `get_api_key`, `mask_key`
- `config.py`: threshold, allowlist, ignored extensions, retry limit, delay, timeout
- `cli.py`: argument parsing and the pipeline

## Decisions made up front
- Wording is "lead", "evidence", "recommend". Never "malicious" or "blocked" as a conclusion.
- No function blocks, disables, isolates or deletes anything.
- Every external value that reaches a CSV cell goes through `neutralize_cell`.
- Expected outputs are written by hand in `expected/` before the code is run.
