# DE-SPRAY-001: Password Spraying From One IP

| Field | Value |
|---|---|
| Rule ID | DE-SPRAY-001 |
| Status | Testing |
| Proposed by | Sayed Mohamed, Tier 1 analyst, Contoso Lab SOC |
| Reviewer | Detection engineer (approves; this document only proposes with evidence) |
| Date | 2026-12-06 |
| Files | `spray_rule_v1.kql` (untuned), `spray_rule_v2.kql` (tuned), `results_v1.png`, `results_v2.png` |

All data in this document is synthetic and was created for a lab. No real systems, accounts or IP addresses are used, and no response action is taken.

## 1. Idea

- **Hypothesis:** one source IP fails to sign in to many different accounts (10 or more) inside one 10-minute window. This is password spraying: a few failures on many accounts from one source. It is different from brute force, which is many failures on one account.
- **ATT&CK mapping:** Credential Access (TA0006), T1110.003 Brute Force: Password Spraying (a sibling technique of T1110.001 Password Guessing).
- **Data source:** Windows Security Event ID 4625 (an account failed to log on).
- **Planned response:** Tier 1 triage only. Check whether the source IP is known (for example an approved scanner), check the accounts listed in the alert, and escalate to Tier 2 if a successful logon (Event ID 4624) follows from the same IP. Nothing is disabled, blocked or isolated automatically.

## 2. Logic

`spray_rule_v1.kql` holds the synthetic dataset at the top, then the rule. The rule reads from `Events`:

1. `let bin_size = 10m;` and `let account_threshold = 10;` are defined with `let`, so the tuning values live in one place.
2. `where EventID == 4625` keeps failed logons only. The 20 successful logons (4624) of SP-NEG-01 are ignored here.
3. `summarize ... by IpAddress, bin(TimeGenerated, bin_size)` groups by source IP and 10-minute bin **only**. `TargetUserName` is not in the `by` clause: if it were, every account would be its own row, `dcount` would always be 1 and the rule would never fire.
4. The summary computes `DistinctAccounts = dcount(TargetUserName)`, `FailedCount = count()`, `Accounts = make_set(TargetUserName, 50)` (limited to 50 so the column stays small), `FirstSeen = min(TimeGenerated)` and `LastSeen = max(TimeGenerated)`.
5. `where DistinctAccounts >= account_threshold` keeps rows at or above the threshold.
6. `project` returns `IpAddress, DistinctAccounts, FailedCount, Accounts, FirstSeen, LastSeen`.

**Entity:** `IpAddress` is mapped to the IP entity (`Address`). One row is one source IP in one bin.

**Why `Accounts` is not mapped as a single identifier:** `Accounts` is a list of up to 50 names. An Account entity needs one value per alert, so a list cannot be mapped. The list is shown instead as a custom detail inside the incident, for the analyst to read.

**What changes in production:** `Events` is replaced by `SecurityEvent`, and a time filter `| where TimeGenerated > ago(lookback)` is added right after it (see section 7 for the lookback). The synthetic dataset is not deployed.

## 3. Test Results

Dataset check before running anything (`Events | summarize count() by TestCase`, run in Azure Data Explorer, 7 records): SP-BN-01 = 3, SP-BN-02 = 25, SP-EDGE-01 = 10, SP-EDGE-02 = 9, SP-NEG-01 = 20, SP-TP-01 = 15, SP-TUNE-01 = 12. Every case has the row count intended.

**SP-TUNE-01 (my own case):** 12 distinct accounts (`tune1` to `tune12`) from 198.51.100.26, 30 seconds apart on 2026-04-06 from 14:00:30 to 14:06:00, so all rows sit inside the 14:00 bin. It looks like the scanner but is a different IP. It must alert in both v1 and v2, which proves the allowlist is narrow.

The Expected column was written from the brief before the rule was run. Both files were run in Azure Data Explorer exactly as submitted.

| Test ID | Case | Data | Expected | Actual v1 | Actual v2 | Result | Notes |
|---|---|---|---|---|---|---|---|
| SP-TP-01 | True positive | 15 distinct accounts, 203.0.113.77, 4625 | Alert | Alert (15 accounts, 15 failures) | Alert (15, 15) | Pass | A real spray pattern, must keep alerting after tuning |
| SP-BN-01 | Benign, one account | 3 failures on a.hassan, 10.10.5.40 | No alert | No alert (1 distinct account) | No alert | Pass | Failures on one account are brute force, not spraying; 1 is below 10 |
| SP-EDGE-01 | Edge, exactly at threshold | 10 distinct accounts, 203.0.113.78 | Alert | Alert (10, 10) | Alert (10, 10) | Pass | `>=` includes 10; `>` would have missed it |
| SP-EDGE-02 | Edge, one below threshold | 9 distinct accounts, 203.0.113.79 | No alert | No alert (9 is below 10) | No alert | Pass | Shows the threshold boundary |
| SP-BN-02 | Benign positive, approved scanner | 25 distinct accounts, 198.51.100.25 | No alert (approved scanner should be silent) | Alert (25, 25) | No alert | Fail in v1, Pass in v2 | The v1 Fail is expected: the logic is right but the source is a known scanner. This is the reason for tuning |
| SP-NEG-01 | Negative, successful logons | 20 successful logons (4624), 10.10.5.60 | No alert | No alert | No alert | Pass | Event ID 4624 is filtered out by `EventID == 4625` |
| SP-TUNE-01 | Narrowness test (my case) | 12 distinct accounts, 198.51.100.26, 4625 | Alert in v1 and v2 | Alert (12, 12) | Alert (12, 12) | Pass | Different IP from the scanner, so the exact-IP allowlist does not hide it |

**Totals:** v1 returns **4 rows** (198.51.100.25, 198.51.100.26, 203.0.113.77, 203.0.113.78): SP-BN-02, SP-TUNE-01, SP-TP-01 and SP-EDGE-01. v2 returns **3 rows** (198.51.100.26, 203.0.113.77, 203.0.113.78): SP-TUNE-01, SP-TP-01 and SP-EDGE-01. Screenshots: `results_v1.png` and `results_v2.png`.

## 4. Tuning Decision

**Classification of the 198.51.100.25 alert: benign positive.** The rule fired correctly (25 accounts failed from one IP in 4 minutes), but the cause is an approved vulnerability scanner that runs authentication tests, so no incident exists.

**Fix:** v2 adds a one-row allowlist (`datatable` with `IpAddress`, `Owner`, `Ticket`, `Expires`, `Reason`) for the exact IP 198.51.100.25, applied with `join kind=leftanti` on `IpAddress` and the condition `Expires > now()`. The threshold stays 10.

**Alternatives rejected:**

1. **Raising the threshold:** a threshold above 25 would hide the scanner but also hide every real attacker who sprays 10 to 24 accounts, including SP-TP-01 (15) and SP-EDGE-01 (10).
2. **Removing the scanner from the logic without a record:** deleting it from the rule leaves no owner, no ticket and no review date, so nobody knows later why that source is silent.
3. **Excluding a whole subnet:** a subnet exclusion creates a blind spot for every other host in that range, including SP-TUNE-01 at 198.51.100.26, which sits in the same /24.

**Evidence that the tuning is narrow:** after the change, SP-TP-01, SP-EDGE-01 and SP-TUNE-01 still alert, the scanner is silent, and SP-EDGE-02 (9 accounts) still does not alert. I also tested the expiry: with the `Expires` value changed to 2026-01-01 (in the past) v2 returned 4 rows again, so after the expiry date the alert for 198.51.100.25 comes back by itself.

## 5. Tuning Log

The ticket IDs below are made-up lab IDs, not real tickets.

| Version | Change | Reason and evidence | Risk | Owner | Ticket (lab only) | Review by |
|---|---|---|---|---|---|---|
| v1 | First version: 4625, group by IpAddress and 10-minute bin, `dcount >= 10` | Idea from T1110.003. Run on the 7-case dataset: 4 rows. 3 are expected alerts (SP-TP-01, SP-EDGE-01, SP-TUNE-01); 1 is the approved scanner (SP-BN-02) | Noise: one benign positive on every scanner run | Sayed Mohamed (proposer) | LAB-TKT-SPRAY-000 (lab) | 2026-12-13 |
| v2 | Added a one-row allowlist for 198.51.100.25, `join kind=leftanti`, `Expires > now()`, threshold unchanged at 10 | SP-BN-02 classified as benign positive. v2 run: 3 rows; SP-TP-01, SP-EDGE-01 and SP-TUNE-01 still alert; with an expired date the scanner alert returns (4 rows). Allowlist reason: approved scanner that runs authentication tests | **A real attack from 198.51.100.25 would be hidden until the entry expires on 2027-03-06.** The entry could also stay unreviewed if nobody checks it | Lab Vulnerability Management (lab) owns the entry; the detection engineer approves it | LAB-TKT-SPRAY-001 (lab) | 2027-02-20 |

**Expiry decision:** decided on 2026-12-06. The allowlist entry expires on 2027-03-06 (90 days) so the exception cannot live forever. The Review by date 2027-02-20 is after the decision date and 14 days before the expiry, so the owner and the detection engineer can renew or remove the entry on purpose before it lapses.

**Residual risk in plain language:** while the entry is active, spraying from 198.51.100.25 is not alerted. That is accepted only because the IP is an approved lab scanner with an owner and a ticket. If that IP is ever used by someone else, this rule will not show it.

## 6. Known Gaps

1. **Bin boundary.** Bins are fixed 10-minute windows, so an attack that crosses a boundary is split. I tested 12 accounts from 203.0.113.90 between 09:55:30 and 10:01:00 (about 5 minutes): the 09:50 bin had 9 distinct accounts and the 10:00 bin had 3, so neither reached 10 and **no alert fired** although 12 accounts were tried in 5.5 minutes. Fix to consider: overlapping windows (for example a run every 5 minutes) or a sliding window, tested before approval.
2. **Spraying slower than the threshold.** A slow spray stays under the rule. I tested 12 different accounts from 203.0.113.91, one every 15 minutes: every bin had 1 distinct account, so **no alert fired**. A longer window (for example 24 hours, with a higher threshold) would be a separate rule.
3. **Threshold is a starting point, not a standard.** SP-EDGE-02 shows that 9 accounts do not alert while 10 do (SP-EDGE-01). An attacker who sprays 9 accounts per window is never seen. The value 10 should be re-checked against a baseline of normal failures in the real environment.
4. **The allowlisted IP is a blind spot.** While the entry for 198.51.100.25 is active, a real spray from that IP is hidden. The entry has an owner, a ticket, an expiry (2027-03-06) and a review date (2027-02-20), but nobody watches it automatically.
5. **Only Windows 4625 is covered.** Sign-ins that do not create a 4625 on the monitored domain controller (for example cloud sign-ins, VPN, SSH or other identity sources) are not seen by this rule.
6. **Source IP quality.** Events with an empty or `-` `IpAddress` would be grouped together as one fake source. Many users behind one NAT address could also look like one spraying source. The rule does not filter or handle either case.
7. **Approximate counting.** `dcount` is an approximate function. With the small numbers in this dataset it returned exact values, but near the threshold with large volumes the result can differ slightly.

## 7. Planned Sentinel Settings

Planned only. Nothing is built in the portal and nothing is deployed.

| Setting | Planned value | Reason |
|---|---|---|
| Rule name | DE-SPRAY-001 Password Spraying From One IP | Same ID and name as this document |
| Severity | Medium | Many accounts are tried, but every event is a failure and no successful logon is proven. Tier 1 raises it to High if a 4624 from the same IP follows |
| Tactic and technique | Credential Access (TA0006), T1110.003 | Mapping from section 1 |
| Rule query | `spray_rule_v2.kql` rule part, with `Events` replaced by `SecurityEvent` and `TimeGenerated > ago(lookback)` added | The synthetic dataset is never deployed |
| Run frequency | Every 10 minutes | Equal to `bin_size`, so each new bin is evaluated |
| Lookback | 20 minutes (`let lookback = 20m;` in the query) | Never smaller than the run frequency, so there are no coverage gaps. It covers two bins, so the same row can appear in two runs |
| Alert threshold | Number of query results greater than 0 | The Sentinel threshold counts result rows, not failed logons. The real detection threshold (10 distinct accounts) lives inside the query as `account_threshold` |
| Event grouping | Trigger an alert for each event | One result row is one source IP in one bin, so each row deserves its own alert |
| Entity mapping | IP entity: `Address` = `IpAddress`. No Account entity | `Accounts` is a list, so it is shown as a custom detail, not mapped as one identifier. Other custom details: `DistinctAccounts`, `FailedCount`, `FirstSeen`, `LastSeen` |
| Alert grouping | Group alerts into one incident when the IP entity matches, within 5 hours | Overlapping lookbacks and later bins from the same source land in one incident |
| Suppression | Off | Suppression reduces repeated alerts but can hide a continuing attack after the first alert. The repeats from the overlap are handled by alert grouping instead |
| Allowlist | One row in the query: 198.51.100.25, owner Lab Vulnerability Management (lab), ticket LAB-TKT-SPRAY-001 (lab), expires 2027-03-06, review by 2027-02-20 | Narrow, expiring and reviewed |
| Automated response | **None.** No automatic high-impact response (disabling accounts, blocking IPs, isolating hosts) is attached | A person decides after triage |
| Approval | Waiting for the detection engineer | The rule is proposed with evidence, not approved by me |

## 8. AI use note

AI use note: the declaration is made in the LMS hand-in form. No correction to the rule logic was needed after testing: v1 returned 4 rows and v2 returned 3 rows on the first run, as expected, and all values in this document come from those runs in Azure Data Explorer.
