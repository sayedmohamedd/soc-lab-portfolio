# Sentinel Analytics Rule Configuration Plan

All data in this project is synthetic and was created in an authorized lab.
This is a planned configuration. The detection engineer approves any rule before it runs in production. Nothing here is created in production.

## DE-101: Brute Force Against One Account

| Setting | Value | Reason |
|---|---|---|
| Rule name | DE-101 Brute Force Against One Account | The same ID and name as docs/DE-101_spec.md |
| Severity | Medium | Many failures against one account, but no successful logon is proven. Tier 1 raises it if a 4624 from the same IP follows the failures |
| Tactic | Credential Access (TA0006) | The tactic in the spec |
| Technique | T1110.001 Brute Force: Password Guessing | The technique in the spec |
| Rule query | detections/DE-101_brute_force.kql with let Events = SecurityEvent | The test datatable is never deployed |
| Run query every | 10 minutes | Equal to binSize, so each new bin is evaluated |
| Lookup data from the last | 20 minutes | Never smaller than the frequency, and equal to let lookback = 20m. A 5 minute lookback would leave gaps that are never evaluated |
| Lookback overlap | Each bin is read by two runs | The same row can alert twice. Alert grouping by IP keeps the repeats in one incident |
| Alert threshold | Number of query results greater than 0 | The wizard counts result rows, not failures. The detection threshold (10 failures) stays in let threshold inside the query |
| Event grouping | Trigger an alert for each event | One row is one account and IP pair, so each pair gets its own alert |
| Suppression | Off | Suppression cuts repeated alerts but can hide a continuing attack. Choice: Off. The overlap repeats are handled by alert grouping by IP |
| Entity: IP | Address = IpAddress | The source of the failures |
| Entity: Host | HostName = Computer | The machine that logged the failures |
| Entity: Account | FullName = Account | One value per row (DOMAIN\name), so it is a valid Account entity |
| Deployment difference | Computer = take_any(Computer) added to summarize, and Computer added to project | The rule file has no Computer column and the Host entity needs one. Counts, grouping and threshold do not change. The rule file gets this change only after approval and a full matrix re-run |
| Custom details | FailureCount, FirstSeen, LastSeen | The evidence Tier 1 needs inside the incident without opening the query |
| Alert grouping | Group alerts into one incident when the IP entity matches, within 5 hours | Repeats from the overlap and new bins from the same source land in one incident |
| Automated response | None (empty) | No account disable or IP block is automated from a rule |
| Allowlist | LAB\svc-backup from 10.0.5.20 only. Owner Lab IT Operations, ticket LAB-TKT-0001 (fictional). Expiry 2027-03-07, review 2027-02-21 | Same entry as docs/DE-101_spec.md. After the expiry the entry stops suppressing and the alert returns |
| Approval | Pending with the detection engineer | Planned only until approved |

## DE-102: Password Spraying From One IP

| Setting | Value | Reason |
|---|---|---|
| Rule name | DE-102 Password Spraying From One IP | The same ID and name as docs/DE-102_spec.md |
| Severity | Medium | Many accounts are tried, but every event is a failure. Tier 1 raises it if a 4624 from the same IP follows |
| Tactic | Credential Access (TA0006) | The tactic in the spec |
| Technique | T1110.003 Brute Force: Password Spraying | The technique in the spec |
| Rule query | detections/DE-102_password_spray.kql with let Events = SecurityEvent | The test datatable is never deployed |
| Run query every | 10 minutes | Equal to binSize |
| Lookup data from the last | 20 minutes | Never smaller than the frequency, and equal to let lookback = 20m |
| Alert threshold | Number of query results greater than 0 | The detection threshold (5 distinct accounts) lives in let threshold |
| Event grouping | Trigger an alert for each event | One row is one source IP in one bin |
| Suppression | Off | The same trade-off and choice as DE-101 |
| Entity: IP | Address = IpAddress | The spraying source |
| Entity: Host | HostName = Computer | The machine that logged the failures (already in the DE-102 output) |
| Entity: Account | None | TargetedAccounts is a list, so it cannot be an Account entity. There is no Account entity for this rule |
| Custom details | DistinctAccounts, TargetedAccounts | How many accounts and which ones, inside the incident. TargetedAccounts is shown as a custom detail |
| Alert grouping | Group alerts into one incident when the IP entity matches, within 5 hours | The same as DE-101 |
| Automated response | None (empty) | No high-impact response (IP block, password resets) is automated from this rule |
| Approval | Pending with the detection engineer | Planned only: not created in the lab workspace |

## Lab Verification of DE-101

- Path A, Sentinel lab workspace: not done. No Sentinel workspace was available, so DE-101 was not created and no incident was verified.
- Path B, Azure Data Explorer: the KQL logic was tested on synthetic data in the free cluster (nothing deployed as an analytics rule). Evidence: the tested KQL in detections/, the results in test_matrix.md and the screenshots in docs/screenshots/.
- Path used in this repository: Path B.
