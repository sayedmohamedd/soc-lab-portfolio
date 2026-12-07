# DE-101 Tuning Log

Rule: detections/DE-101_brute_force.kql
All data is synthetic and was created in an authorized lab.
This log proposes tuning with evidence. The detection engineer approves any change to production.

## Change 1: triage of the Run 1 alerts

| Alert | Account | Source IP | Failures in bin | Class | Reason | Fix |
|---|---|---|---|---|---|---|
| DE101-01-TP | LAB\lab-user01 | 203.0.113.10 | 12 | TP | 12 failures against one account from one IP in under 2 minutes | None: must keep alerting |
| DE101-04-AT-THRESHOLD | LAB\lab-user04 | 198.51.100.30 | 10 | TP | 10 failures against one account from one IP, 10 s apart | None: must keep alerting |
| DE101-08-BENIGN-SVC | LAB\svc-backup | 10.0.5.20 | 12 | BP | Known backup service account with a stale password. The logic is right, but the alert needs no action | Narrow exception for this one account and IP pair (owner decision needed) |

False positives in Run 1: 0.

## Step 2: Normal-Day Baseline

- Data: tests/DE-101_baseline.kql. Synthetic and deterministic (i % 4, no rand()), so every run gives the same numbers.
- Population: 30 human accounts over 48 bins (8 hours), and svc-backup measured on its own. No attack rows.
- Measure: count() of Event ID 4625 by TargetAccount, IpAddress and bin(TimeGenerated, 10m), then percentiles(FailureCount, 50, 95, 99) and max().

| Population | p50 | p95 | p99 | max |
|---|---|---|---|---|
| human accounts | 2 | 3 | 3 | 3 |
| svc-backup (known benign) | 12 | 12 | 12 | 12 |

- Reading: human accounts reach at most 3 failures in one bin. svc-backup reaches 12 in every bin, the same count as DE101-01-TP.
- Discarded: a first measurement that included an attack sample gave p99 = 12 and max = 12. Attack data is never part of a baseline.

## Step 3: Threshold Decision

- Decision: keep threshold = 10.
- Reason: the human maximum is 3, so 10 leaves a margin of 7 failures above normal behaviour.
- Tested and rejected: threshold = 13 removes the svc-backup alert, but DE101-01-TP (12) and DE101-04-AT-THRESHOLD (10) stop alerting too. svc-backup and the attack have the same count, so no threshold can separate them.
- Next step: a narrow exception for the one pair LAB\svc-backup and 10.0.5.20 only, never the account alone or the whole subnet.
- Pending: the account owner decides whether to fix the stale password or accept a time-limited exception. Approval is pending with the detection engineer. The threshold in detections/DE-101_brute_force.kql stays 10 (git diff shows no change).

## Step 4: Narrow Allowlist

| Field | Value |
|---|---|
| Account | LAB\svc-backup |
| Source IP | 10.0.5.20 |
| Owner | Lab IT Operations |
| Ticket | LAB-TKT-0001 (fictional) |
| Expiry | 2027-03-07 |
| Review date | 2027-02-21 |

- Key: the account and IP pair together. DE101-09 proves it is narrow: the same account from 10.0.9.15 still alerts.
- Expiry: ActiveAllowlist keeps only rows with ExpiryDate > now(). DE101-10 proves it: with 2026-10-01 the svc-backup alert returns.
- Applied with join kind=leftanti ActiveAllowlist on TargetAccount, IpAddress, after the threshold filter and before project.

## Step 5: Results Before and After

- Baseline (Step 2): human accounts max 3 failures per bin; svc-backup 12 in every bin.
- Threshold (Step 3): kept at 10. No threshold separates svc-backup (12) from the attack (12).
- DE-101 alerts on the Run 1 cases: before 3 (2 TP, 1 BP), after 2 (2 TP, 0 BP).
- Effect on the 8-hour baseline (derived from Step 2, not a separate rule run): svc-backup 48 alerts before, 0 after; human accounts 0 before, 0 after.
- Full matrix: Run 1 19 of 21 matched Expected, Run 2 22 of 23. The only difference is DE101-05-BOUNDARY, a recorded known gap.

## Residual Risk

- Until the entry expires on 2027-03-07, a real attack on LAB\svc-backup from 10.0.5.20 does not alert.
- Attacks split across a 10-minute bin edge (DE101-05-BOUNDARY) or below 10 failures per bin are missed.
- All numbers come from synthetic data; no real 4625 data was measured.

## Status

- Approval: pending with the detection engineer. Nothing is changed in production.
- Review on 2027-02-21: remove the entry if the password is fixed, or renew it only with a new ticket and expiry.

## Before and After Results (for the README)

| Measure | Before tuning (Run 1) | After tuning (Run 2) |
|---|---|---|
| DE-101 alerts on the Run 1 cases | 3 (2 TP, 1 BP) | 2 (2 TP, 0 BP) |
| svc-backup alerts, 8-hour baseline (derived) | 48 | 0 |
| Matrix cases | 21 | 23 |
| Matched Expected | 19 | 22 |
| Differed | 2 (DE101-05, DE101-08) | 1 (DE101-05, known gap) |
