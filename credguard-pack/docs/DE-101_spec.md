# DE-101: Brute Force Against One Account

## Idea

- Hypothesis: When one account has many failed logons (Event ID 4625) from one source IP inside one 10-minute window, it suggests password guessing from that source.
- ATT&CK mapping: Credential Access (TA0006), T1110.001 Brute Force: Password Guessing
- Data source: Microsoft Sentinel table SecurityEvent, Windows Security Event ID 4625 (an account failed to log on)
- Key fields: TimeGenerated, EventID, TargetAccount, IpAddress, LogonType
- Account field: TargetAccount (DOMAIN\name), so the same name in two domains stays two different accounts
- Data check: Not verified. No Sentinel workspace was used, so the production data check `SecurityEvent | where TimeGenerated > ago(7d) | where EventID == 4625 | summarize count()` was not run. All tests use synthetic data. Carry this lower status into the coverage matrix.
- Response: Tier 1 triage: confirm the account and its owner, check whether the source IP is internal or known, look for a successful logon (Event ID 4624) from the same IP after the failures, then escalate to Tier 2 with the evidence. No high-impact response (account disable, IP block) is automated.

## Logic

- Rule file: detections/DE-101_brute_force.kql
- Allowlist (tuning change 1, proposed): one entry for the pair TargetAccount LAB\svc-backup and IpAddress 10.0.5.20. Owner: Lab IT Operations. Ticket: LAB-TKT-0001 (fictional). Expiry: 2027-03-07. Review: 2027-02-21. Approval pending with the detection engineer.
- Key: TargetAccount and IpAddress together. An account-only or subnet-wide exception would hide a real attack on LAB\svc-backup from any other source.
- Expiry: ActiveAllowlist keeps only rows with ExpiryDate > now(), so an expired entry stops suppressing and the alert returns. Tested both ways on synthetic data: with an expired date (2026-10-01) the svc-backup row alerted again.
- Placement: | join kind=leftanti ActiveAllowlist on TargetAccount, IpAddress, after the threshold filter and before project (project renames TargetAccount to Account). leftanti keeps only the rule rows with no allowlist match and adds no allowlist columns.
- Empty IP decision: rows with an empty or '-' IpAddress have no source to group by, so the rule excludes them with a commented filter. This is a written decision and a Known Gap, never a silent drop.

### Final Query

Copied from detections/DE-101_brute_force.kql. The rule file is the source.

```kql
let lookback = 20m;   // how much history one run reads (two bins)
let binSize = 10m;    // the length of one time window
let threshold = 10;   // failures per account and IP in one bin that raise an alert (>=)
let Allowlist = datatable(TargetAccount:string, IpAddress:string, Owner:string, Ticket:string, ExpiryDate:datetime)
[
    @"LAB\svc-backup", "10.0.5.20", "Lab IT Operations", "LAB-TKT-0001", datetime(2027-03-07)
];
let ActiveAllowlist = Allowlist
| where ExpiryDate > now()   // an expired entry stops suppressing
| project TargetAccount, IpAddress;
// For tests, replace only the next line with the dataset from tests/DE-101_events.kql
let Events = SecurityEvent;
Events
| where TimeGenerated > ago(lookback)
| where EventID == 4625
| where isnotempty(IpAddress) and IpAddress != "-"   // no source IP: excluded (see Known Gaps)
| summarize FailureCount = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by TargetAccount, IpAddress, bin(TimeGenerated, binSize)
| where FailureCount >= threshold
| join kind=leftanti ActiveAllowlist on TargetAccount, IpAddress
| project Account = TargetAccount, IpAddress, FailureCount, FirstSeen, LastSeen
```

What each block does:

- let lines: the tuning values (lookback 20m = two bins, binSize 10m, threshold 10). Change them only here.
- Allowlist and ActiveAllowlist: the one approved exception. ExpiryDate > now() keeps only entries that have not expired.
- Filters before summarize: the time window, failed logons only (4625), and no rows with an empty or '-' IpAddress. Only the rows that matter are counted.
- summarize: failures per account, IP and 10-minute bin, with the first and last failure time.
- where FailureCount >= threshold: 10 or more failures in one bin alerts.
- join kind=leftanti: removes rows that match an active allowlist pair and adds no columns. It runs before project, because project renames TargetAccount to Account.
- project: the analyst-ready columns of the alert.

## Test Results

Copied row by row from test_matrix.md, After-Tuning Summary (Run 2). test_matrix.md is the source: if the two differ, copy the row again from the matrix.

| Test ID | Expected | Actual Run 1 (before) | Actual Run 2 (after) | Result Run 2 |
|---|---|---|---|---|
| DE101-01-TP | Alert | 1 row, count 12 | 1 row, count 12 | Pass |
| DE101-02-BENIGN-TYPOS | No alert | 0 rows | 0 rows | Pass |
| DE101-03-BELOW | No alert | 0 rows | 0 rows | Pass |
| DE101-04-AT-THRESHOLD | Alert | 1 row, count 10 | 1 row, count 10 | Pass |
| DE101-05-BOUNDARY | Alert | 0 rows (6 per bin) | 0 rows (6 per bin) | Fail: known gap, kept |
| DE101-06-NEG-4624 | No alert | 0 rows | 0 rows | Pass |
| DE101-08-BENIGN-SVC | No alert | 1 row, count 12 | 0 rows | Pass |
| DE101-09-SVC-OTHER-IP | Alert | Not in Run 1 | 1 row, count 12 | Pass |
| DE101-10-SVC-EXPIRED | Alert | Not in Run 1 | 1 row, count 12 | Pass |

- Run 2: 9 DE-101 cases, 8 Pass, 1 Fail (DE101-05-BOUNDARY, a recorded known gap: see Known Gaps).
- How to repeat: in an Azure Data Explorer free cluster, copy tests/DE-101_events.kql up to the end of its let Events statement, use it in place of the line let Events = SecurityEvent; in the Final Query above, and run. Compare each alert's Account, IpAddress and FailureCount with the Data and Expected columns in test_matrix.md. DE101-10 is run with ExpiryDate set to 2026-10-01 in the test run only.

## Tuning Log

Summary of tuning_log.md. The full evidence (alert triage, baseline query and numbers, rejected options) is in that file.

- Run 1 triage: 3 alerts on the Run 1 cases: 2 true positives (DE101-01-TP, DE101-04-AT-THRESHOLD) and 1 benign positive (DE101-08-BENIGN-SVC, LAB\svc-backup from 10.0.5.20, a backup service account with a stale password). False positives: 0.
- Baseline (tests/DE-101_baseline.kql, synthetic, 30 human accounts over 48 bins): human accounts p50 2, p95 3, p99 3, max 3 failures per bin. svc-backup: 12 in every bin.
- Threshold: kept at 10, a margin of 7 above the human maximum. Threshold 13 was tested and rejected: it also silenced DE101-01-TP (12) and DE101-04-AT-THRESHOLD (10).
- Change 1: a narrow allowlist for LAB\svc-backup and 10.0.5.20 only. Owner: Lab IT Operations. Ticket: LAB-TKT-0001 (fictional). Expiry: 2027-03-07. Review: 2027-02-21. DE101-09 and DE101-10 prove it is narrow and that it expires.
- Effect: alerts on the Run 1 cases 3 before, 2 after (0 BP). svc-backup on the 8-hour baseline: 48 before, 0 after (derived from the baseline, not a separate rule run).
- Approval: pending with the detection engineer. Nothing is changed in production.

## Known Gaps

- Fixed 10-minute bin boundary: failures split across two bins are counted per bin. DE101-05-BOUNDARY (12 failures in under 2 minutes, 6 before and 6 after a bin edge) returns 0 rows. Recorded as a known gap, not fixed in this pack.
- Low-and-slow attacks: fewer than 10 failures per account and IP in every 10-minute bin, spread over hours, never reach the threshold.
- Rows with no source IP: failures with an empty or '-' IpAddress are excluded by the filter, so this rule does not see them.
- Allowlist blind spot: until the entry expires on 2027-03-07, a real attack on LAB\svc-backup from 10.0.5.20 does not alert. The same account from any other IP still alerts (DE101-09-SVC-OTHER-IP).
- Data dependency: it is not verified that real Event ID 4625 data reaches a workspace. Every result in this spec comes from synthetic data run in Azure Data Explorer.
