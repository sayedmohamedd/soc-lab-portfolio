# CredGuard Credential Access Rule Pack

A tested, tuned and documented pack of three Credential Access detections in KQL and Sigma, with a coverage map.

All data in this repository is synthetic and was created in an authorized lab. It contains no real people, companies or systems.

## Rules

| ID | Name | ATT&CK | Format | Data source | Rule file | Matrix result (Run 2) |
|---|---|---|---|---|---|---|
| DE-101 | Brute Force Against One Account | T1110.001 Brute Force: Password Guessing | KQL | SecurityEvent, Event ID 4625 | detections/DE-101_brute_force.kql | 8 of 9 Pass (DE101-05 known gap) |
| DE-102 | Password Spraying From One IP | T1110.003 Brute Force: Password Spraying | KQL | SecurityEvent, Event ID 4625 | detections/DE-102_password_spray.kql | 6 of 6 Pass, both cross-runs Pass |
| DE-103 | SAM Hive Saved With reg.exe | T1003.002 OS Credential Dumping: Security Account Manager | Sigma, converted to KQL and SPL | Process creation with command line (Sysmon Event ID 1 or Event ID 4688) | sigma/rules/DE-103_proc_creation_win_sam_hive_export.yml | 6 of 6 Pass |

Every rule is a proposal. The detection engineer approves any change to production. Coverage is scored in coverage_matrix.md and coverage_layer.json: all three techniques score 1 (tested on synthetic data only).

## Lab Environment

- Azure Data Explorer free cluster: every synthetic test run in this pack was made there with the datasets in tests/ (run on 2026-12-07). The same KQL also runs in the Logs page of a Sentinel workspace.
- Microsoft Sentinel: no workspace was used. docs/sentinel_rule_config.md is a plan only (Path B); no analytics rule was created and no incident was verified.
- Wazuh: not used in this pack.
- Splunk: not used. conversions/DE-103_spl.txt was converted but not run.

## Tool Versions

- sigma-cli: 2.0.1 (sigma version, run on 2026-12-07; pip install in a virtual environment, Python 3.15.2 on Windows)
- pySigma: 1.5.1
- kusto backend plugin: pySigma-backend-kusto 1.0.1 (sigma plugin list: stable, compatible)
- splunk backend plugin: pySigma-backend-splunk 2.1.0 (sigma plugin list: stable, compatible)

## Tuning Results (DE-101)

Copied from tuning_log.md (Before and After Results). test_matrix.md is the source of the case counts.

| Measure | Before tuning (Run 1) | After tuning (Run 2) |
|---|---|---|
| DE-101 alerts on the Run 1 cases | 3 (2 TP, 1 BP) | 2 (2 TP, 0 BP) |
| svc-backup alerts, 8-hour baseline (derived) | 48 | 0 |
| Matrix cases | 21 | 23 |
| Pass | 19 | 22 |
| Fail | 2 (DE101-05, DE101-08) | 1 (DE101-05, known gap) |
| Cases expected to alert that alert | 8 of 9 (DE101-05 missed) | 10 of 11 (DE101-05 missed, known gap) |

Tuning decision: threshold kept at 10, because human accounts reach at most 3 failures per bin on the synthetic baseline. Threshold 13 was rejected: it also silenced DE101-01-TP and DE101-04-AT-THRESHOLD. One narrow allowlist entry was added for LAB\svc-backup from 10.0.5.20 only (owner Lab IT Operations, ticket LAB-TKT-0001, fictional, expiry 2027-03-07). Approval is pending with the detection engineer.

Residual risk: the allowlisted pair is silent until 2027-03-07, and attacks split across a bin edge or below 10 failures per bin are missed. See tuning_log.md, Residual Risk.

## Known Gaps

- DE-101: attacks split across a 10-minute bin edge (DE101-05 fails); low-and-slow guessing below 10 failures per bin; rows with an empty or '-' IpAddress are excluded; the allowlisted pair is silent until 2027-03-07.
- DE-102: single-account brute force (DE-101 covers it); low-and-slow sprays; sprays spread across many source IPs; noise from a busy shared NAT IP; rows with an empty or '-' IpAddress are excluded.
- DE-103: needs command line logging (no process data with command lines was available in the lab, so it was tested on synthetic rows only); renamed copies of reg.exe; other hives and tools; the SPL was not run in Splunk; the lab tool filter trusts one path.

## Screenshots

All taken from real runs on 2026-12-07 (Azure Data Explorer free cluster, ATT&CK Navigator in a browser). Account names and workspace details are not shown.

| File | Shows |
|---|---|
| docs/screenshots/de101_run1_before_tuning.png | DE-101 with an expired allowlist entry (same logic as before tuning): 4 rows, including LAB\svc-backup from 10.0.5.20 |
| docs/screenshots/de101_run2_after_tuning.png | DE-101 after tuning: 3 rows; the svc-backup alert from 10.0.5.20 is gone, svc-backup from 10.0.9.15 still alerts |
| docs/screenshots/de102_spray_results.png | DE-102: 3 rows (12, 8 and 5 distinct accounts) |
| docs/screenshots/de103_converted_kql_test.png | DE-103 converted KQL on 6 synthetic rows: 3 rows (the three true positives) |
| docs/screenshots/navigator_coverage_layer.png | coverage_layer.json opened in ATT&CK Navigator (Brute Force 2 of 4 sub-techniques, OS Credential Dumping 1 of 8) |

## Reproduce the Tests

1. Open a KQL query window: an Azure Data Explorer free cluster (used for this pack) or the Logs page of a Sentinel lab workspace.
2. Run one dataset file from tests/ on its own. Its data check must give the row counts in test_matrix.md.
3. In a copy of the rule from detections/, replace the line let Events = SecurityEvent; with the let statements of that dataset (not its data check). Run it and compare each result row with Expected in test_matrix.md: each case uses its own account and IP.
4. DE101-10-SVC-EXPIRED: in the test run only, set ExpiryDate to 2026-10-01. The rule file keeps 2027-03-07.
5. DE-103: run sigma check sigma/rules, run the two commands below, then run tests/DE-103_converted_test.kql with the let Events statement from tests/DE-103_events.kql above it.
6. Run python -m json.tool coverage_layer.json (python3 on macOS and Linux) to validate the Navigator layer.

```
sigma convert -t kusto -p microsoft_xdr sigma/rules/DE-103_proc_creation_win_sam_hive_export.yml
sigma convert -t splunk -p splunk_windows sigma/rules/DE-103_proc_creation_win_sam_hive_export.yml
```
