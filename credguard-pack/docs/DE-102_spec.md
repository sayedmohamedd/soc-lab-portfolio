# DE-102: Password Spraying From One IP

## Idea

- Hypothesis: When one source IP (IpAddress) has failed logons (Event ID 4625) against many different accounts (distinct TargetUserName values) in the SecurityEvent table within a short window (10 minutes), it suggests password spraying from that IP.
- ATT&CK mapping: Credential Access (TA0006), T1110.003 Brute Force: Password Spraying
- Data source: Microsoft Sentinel table SecurityEvent, Windows Security Event ID 4625 (the same data as DE-101)
- Key fields: TimeGenerated, EventID, TargetUserName, IpAddress, LogonType
- Account field: TargetUserName (name only), so each name the sprayer tries counts once, with or without a domain prefix
- Data check: Not verified. No Sentinel workspace was used, so the same data check as DE-101 was not run. All tests use synthetic data. Carry this lower status into the coverage matrix.
- Response: Tier 1 triage: list the accounts the IP tried, check whether the source IP is internal or known, look for a successful logon (Event ID 4624) from the same IP to any of those accounts, then escalate to Tier 2 with the evidence. No high-impact response (IP block, password resets) is automated.

## Logic

- Rule file: detections/DE-102_password_spray.kql
- Filter first: TimeGenerated within lookback (20m), EventID == 4625, and rows with an empty or '-' IpAddress excluded (the same decision as DE-101, recorded in Known Gaps).
- Grouping: by IpAddress and bin(TimeGenerated, 10m) only. DE-101 groups by account and IP because brute force is many failures against one account. Spraying is few failures against many accounts from one IP, so the account is counted with dcount(TargetUserName), never grouped.
- Threshold: DistinctAccounts >= 5 in one 10-minute bin. 5 is a starting point and an assumption, not a standard. It is reviewed in tuning with measured numbers.
- FailureCount is shown for context only. It is never the threshold measure.
- Output: IpAddress, TargetedAccounts, Computer, DistinctAccounts, FailureCount, FirstSeen, LastSeen. TargetedAccounts is make_set(TargetUserName, 50): a list capped at 50 names, shown as a custom detail, not as an Account entity. The full count stays in DistinctAccounts.
- Cross-run evidence: XR-01 (DE-101 on the spray data) returned 0 rows, because no account has more than 2 failures. XR-02 (DE-102 on the brute-force data) returned 0 rows, because every IP tried only 1 account. With FailureCount as the threshold measure, XR-02 alerted on single-account brute force, so the measure must be DistinctAccounts. Each rule detects only its own pattern, so the pack needs both.

### Final Query

Copied from detections/DE-102_password_spray.kql. The rule file is the source.

```kql
let lookback = 20m;   // how much history one run reads (two bins)
let binSize = 10m;    // the length of one time window
let threshold = 5;    // distinct accounts per IP in one bin: a starting point (an assumption in the spec), not a standard
// For tests, replace only the next line with the dataset from tests/DE-102_events.kql
let Events = SecurityEvent;
Events
| where TimeGenerated > ago(lookback)
| where EventID == 4625
| where isnotempty(IpAddress) and IpAddress != "-"
| summarize DistinctAccounts = dcount(TargetUserName),
    TargetedAccounts = make_set(TargetUserName, 50),
    FailureCount = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    Computer = take_any(Computer)
    by IpAddress, bin(TimeGenerated, binSize)
| where DistinctAccounts >= threshold
| project IpAddress, TargetedAccounts, Computer, DistinctAccounts, FailureCount, FirstSeen, LastSeen
```

- Blocks: the let lines hold the tuning values; the filters run before summarize; summarize counts distinct accounts per IP and 10-minute bin; the threshold keeps bins with 5 or more accounts; project gives the analyst-ready columns.

## Test Results

Copied row by row from test_matrix.md, After-Tuning Summary (Run 2). test_matrix.md is the source.

| Test ID | Expected | Actual Run 1 (before) | Actual Run 2 (after) | Result Run 2 |
|---|---|---|---|---|
| DE102-01-TP-SPRAY | Alert | 1 row, 12 accounts | 1 row, 12 accounts | Pass |
| DE102-02-TP-2PER | Alert | 1 row, 8 accounts | 1 row, 8 accounts | Pass |
| DE102-03-AT | Alert | 1 row, 5 accounts | 1 row, 5 accounts | Pass |
| DE102-04-BELOW | No alert | 0 rows | 0 rows | Pass |
| DE102-05-BENIGN-NAT | No alert | 0 rows | 0 rows | Pass |
| DE102-06-NEG-4624 | No alert | 0 rows | 0 rows | Pass |
| XR-01 | No alert | 0 rows | 0 rows | Pass |
| XR-02 | No alert | 0 rows | 0 rows (DE101-09 included) | Pass |

- Run 2: 8 cases (6 DE-102 cases and 2 cross-runs), 8 Pass. XR-01 runs DE-101 on tests/DE-102_events.kql; XR-02 runs DE-102 on tests/DE-101_events.kql.
- How to repeat: in an Azure Data Explorer free cluster, copy tests/DE-102_events.kql up to the end of its let Events statement, use it in place of the line let Events = SecurityEvent; in the Final Query above, and run. Compare each alert's IpAddress and DistinctAccounts with the Data and Expected columns in test_matrix.md.

## Tuning Log

- Tuning: no change yet. No benign or negative case alerted in Run 1 or Run 2.
- Threshold: DistinctAccounts >= 5 is a starting assumption. It is to be reviewed with measured numbers from a baseline of distinct accounts per IP and bin before any change.
- Approval: pending with the detection engineer. Nothing is changed in production.

## Known Gaps

- Single-account brute force is not detected: one account always gives DistinctAccounts = 1. DE-101 covers this case.
- Low-and-slow sprays are not detected: fewer than 5 accounts per IP in each 10-minute bin, spread over hours, never reach the threshold.
- A shared NAT IP can add noise: many users behind one office address who mistype passwords in the same bin can reach the threshold. DE102-05 (3 users) stays below it; a busier NAT may not.
- A spray spread across many source IPs is not detected, because each IP is counted alone.
- Failures with an empty or '-' IpAddress are excluded, so this rule does not see them.
