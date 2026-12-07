# TriageKit: a tested Python toolkit for SOC log triage and IOC enrichment

TriageKit reads an SSH text log, a CSV sign-in export, a JSON alert file and a JSON Lines alert file,
counts failed logins per source IP, extracts IOCs (IPv4, domains, MD5, SHA-1, SHA-256) from free text,
enriches the IPs with one threat-intelligence source, writes an honest CSV report and **only recommends**
actions. An analyst decides. It is read-only: no function blocks, disables, isolates or deletes anything.

All sample data is synthetic and uses only the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) and example domains.

## Install

Python 3.10 or newer. Use `python` on Windows and `python3` on macOS and Linux (outside the virtual environment).

```powershell
# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

```bash
# macOS / Linux
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

Offline (no internet, no key). `--now` fixes the UTC time so the output matches `expected/` byte for byte:

```text
python -m triagekit data --out-dir output --offline data/lab_intel.json --now 2026-03-12T12:00:00Z
```

Without `--now` the real UTC time is used. The `report.csv`, `audit_log.txt`, `recommendations.txt`,
`failed_logins.csv` and `alerts.csv` in the repository root were produced by an offline run with the real clock.

Live enrichment with AbuseIPDB. Set the key in the terminal session only; never write it in a file:

```powershell
# Windows PowerShell
$env:ABUSEIPDB_API_KEY = "<your key>"
python -m triagekit data --out-dir output
```

```bash
# macOS / Linux
export ABUSEIPDB_API_KEY=<your key>
python3 -m triagekit data --out-dir output
```

If the variable is missing in live mode the toolkit prints a clear message and exits with code 2.
Exit codes: `0` ok, `1` one or more input sources could not be read (the rest still ran), `2` usage or key problem.

## Tests

```text
python -m pytest -v
```

66 tests, all offline, no key needed. Last run:

```text
============================= 66 passed in 0.79s ==============================
```

(Full verbose output: `docs/pytest_output.txt`.)

## Output files

| File | Content |
|---|---|
| `report.csv` | one row per unique IOC |
| `failed_logins.csv` | per source and IP: failed count, distinct users, lead flag, pattern hint, success followed |
| `alerts.csv` | normalised alerts, `N/A` for missing values |
| `recommendations.txt` | recommend-only lines, allowlisted IPs skipped |
| `audit_log.txt` | every step with a UTC time |

### Report columns

`ioc, type, origin, status, score, reports, source, checked_at, note`

- `ioc`: defanged (`203[.]0[.]113[.]45`); hashes are written as they are.
- `origin`: where it was found (`notes`, `ssh_log`, `csv_signins`), joined with `+`.
- `score`, `reports`: the provider's confidence score and report count. **A score is one source's opinion,
  not a verdict, and a low score does not prove an IP is safe.**
- `source`, `checked_at`: provider name and the UTC time of the check.
- `note`: a reason or a provider comment. `N/A` means "no value".

### Status values

| Status | Meaning |
|---|---|
| `ok` | enriched |
| `not_enriched` | domains and hashes are not sent to the provider |
| `skipped_private` | private or non-routable address, never sent to a third party |
| `not_found` | the provider has no data for this IP |
| `bad_data` | the answer was unusable (for example a score that is not a number) |
| `unauthorized` | HTTP 401: the key was rejected, check the key |
| `rate_limited` | HTTP 429 kept coming after the allowed retries |
| `network_error` | timeout or connection problem |
| `http_error` | any other HTTP status |
| `not_checked` | not sent because an earlier request returned 401 |

Every unique IOC gets a row, so the number of data rows equals the number of unique IOCs.
Cells that start with `=`, `+`, `-` or `@` get a leading `'` (CSV injection protection).

## Configuration (all in `triagekit/config.py`)

| Setting | Default | Meaning |
|---|---|---|
| `FAILED_LOGIN_THRESHOLD` | 5 | failed logins that make an IP a lead |
| `ALLOWLIST` | `("198.51.100.7",)` | IPs or CIDR ranges that are never recommended for blocking |
| `IGNORED_EXTENSIONS` | `.exe .dll .pdf .doc .docx .xls .xlsx .ppt .pptx .txt .log .csv .json .md .py .ps1 .bat .cmd .sh .zip .js .msi .sys .png .jpg .gif` | names ending like this are file names, not domains |
| `REQUEST_TIMEOUT_SECONDS` | 10 | timeout of every request |
| `REQUEST_DELAY_SECONDS` | 1.0 | pause between two network lookups |
| `MAX_RETRIES` | 2 | retries after the first try when the provider answers 429 |
| `DEFAULT_RETRY_WAIT_SECONDS` | 5 | wait when `Retry-After` is missing or invalid |
| `MAX_RETRY_WAIT_SECONDS` | 60 | upper limit for any wait |

## How rate limits are handled

Each unique IP is looked up once (cache). Between two network lookups the toolkit waits
`REQUEST_DELAY_SECONDS`. Every request has a timeout. On HTTP 429 it waits the `Retry-After` value
(or the default, capped at the maximum) and retries at most `MAX_RETRIES` times, then records
`rate_limited` with a reason instead of looping. On HTTP 401 it stops sending the remaining IPs
(`not_checked`). Only the IP address is sent: never usernames, hostnames or internal data.

## Validation with a one-liner

The report counts 6 failed SSH logins from `203.0.113.45`. Cross-check with a read-only command:

```powershell
(Select-String -Path data\ssh_auth.log -Pattern 'Failed password .* from 203\.0\.113\.45 ').Count
```

```bash
grep -c 'Failed password .* from 203.0.113.45 ' data/ssh_auth.log
```

Both print `6`, the same number as `failed_logins.csv` and `expected/failed_logins.csv`.
The same check gives 17 valid failed lines in total (`grep 'Failed password' data/ssh_auth.log | grep -v '999.10.10.10' | wc -l`),
and the toolkit reports 17 failed events plus one skipped bad line.

## Design decisions

- One small function per job: readers, analysis, extraction, enrichment, report, recommendations.
- Readers return `(records, bad_records)`: a bad record is skipped *and reported*, never dropped silently.
  A problem with a whole file (missing, invalid JSON) affects only that source.
- The IPv4 pattern uses `(?<!\d\.)` and `(?!\.\d)` so `10.1.2.3.4` is not cut into `10.1.2.3`;
  every candidate is then validated with the `ipaddress` module (`999.10.10.10` is rejected).
- Hash patterns reject a match that touches a letter or digit, so a SHA-256 never produces an MD5.
- Refanging happens only inside the script; the report is always defanged.
- Expected outputs in `expected/` were written by hand before the code ran. Failures are fixed in the
  code, never by editing the expected files.

## Security practices

- The key lives only in an environment variable; if shown at all, only the last four characters are.
- `.gitignore` excludes `.env`, keys and the virtual environment; `git diff --staged` is checked before each commit.
- No network call except the documented enrichment; offline mode makes none.
- No function blocks, disables, isolates or deletes anything (a test scans the source for such calls).

## Limitations

- Synthetic data only; results do not predict real-world detection quality.
- Extraction is heuristic: IPv6, unusual URL formats and obfuscation beyond simple defanging are out of scope.
- Live enrichment depends on a third-party service whose limits and fields can change; the live path was
  tested with fake responses, not with a real account.
- Not a SIEM: it processes files you give it and is not built for continuous production use.
- A flagged IP or a score is a lead for analyst review, not proof of malicious activity.
