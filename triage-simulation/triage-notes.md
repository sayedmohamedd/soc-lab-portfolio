# Timed triage simulation

## Time record

- Date: 2026-12-07
- Start: 15:26:24 UTC. Stop: 15:31 UTC (about 5 minutes, one uninterrupted session).
- Budget allowed: 45 minutes (5 queue and priority, 30 triage at about 6 per alert, 10 review and handover).
- The session was run by an AI assistant, which is why it finished far inside the budget. It is not a measure of a person's triage speed.

## Data and method

Five alerts on synthetic data in Azure Data Explorer: the course files `auth-events-sample.csv` and `sample_signins.txt`, plus synthetic spray events from the DE-SPRAY-001 lab. The queue was composed from these files; it is not the output of a live SIEM. Each query in `queries.kql` carries its own data. Loop per alert: Read, Scope, Query, Verdict, Document.

Queue query result: 203.0.113.45 WinLogon 4 failed / 1 success; 203.0.113.45 SignIn 3 / 1; 203.0.113.77 15 / 0; 198.51.100.25 25 / 0; 198.51.100.26 12 / 0.

## Queue order

| Order | Alert | Reason |
|---|---|---|
| 1 | A-1 203.0.113.45, Windows logons | Same account failed then succeeded: possible compromise |
| 2 | A-2 203.0.113.45, sign-in log | Success from a source that had just failed on three other accounts |
| 3 | A-3 203.0.113.77 on LAB-DC01 | 15 accounts against a domain controller, a key server |
| 4 | A-4 198.51.100.26 | 12 accounts, unknown source close to the scanner address |
| 5 | A-5 198.51.100.25 | Highest volume, but it matches a known approved scanner |

## A-1: True Positive, confidence high

- Read: failed logons followed by a success from one source.
- Scope: 203.0.113.45, 2026-03-02 03:10:01 to 03:11:40 UTC, WinLogon.
- Query: block A-1.
- Verdict and evidence: 4625 for ahmed.k, sara.m, mona.a and youssef.t between 03:10:01 and 03:10:07, then 4624 for youssef.t from the same IP at 03:11:40 (93 seconds after that account's failure).
- Follow-on check: yes, the successful logon was found. Activity after the logon is not in this data.
- Uncertainty: whether the account owner made the 03:11:40 logon; what the session did.
- Next action (Tier 1): escalate to Tier 2; recommend, pending approval, resetting youssef.t's password, revoking sessions and blocking the IP.

## A-2: True Positive, confidence medium

- Read: success from a spraying source.
- Scope: 203.0.113.45, 2026-03-14 08:01:12 to 08:01:24 UTC, sign-in log.
- Query: block A-2.
- Verdict and evidence: failures for m.hassan, s.adel and k.nabil (08:01:12 to 08:01:19), then success for r.fathy at 08:01:24. Same IP as A-1, 12 days later.
- Follow-on check: yes, one success.
- Uncertainty: r.fathy had no earlier failure here, so a shared or NAT address cannot be ruled out; no device or MFA fields.
- Next action (Tier 1): escalate with A-1; ask r.fathy through an approved channel; recommend a password reset pending approval.

## A-3: True Positive (password spray attempt), confidence high

- Read: many accounts, one source.
- Scope: 203.0.113.77 and its target accounts, all events in the data.
- Query: block A-3.
- Verdict and evidence: 15 failures on 15 accounts, 2026-04-06 09:00:30 to 09:07:30 UTC.
- Follow-on check: 0 successes from the IP or on the 15 accounts within the data.
- Uncertainty: failure sub-status and later activity are not available.
- Next action (Tier 1): escalate; recommend blocking the IP pending approval and watching the 15 accounts for a success.

## A-4: True Positive (password spray attempt), confidence medium

- Read: many accounts from an address that is not the approved one.
- Scope: 198.51.100.26 and its target accounts.
- Query: block A-4.
- Verdict and evidence: 12 failures on 12 accounts, 14:00:30 to 14:06:00 UTC on 2026-04-06; 0 successes.
- Follow-on check: 0 successes.
- Uncertainty: it could be an unregistered second scanner.
- Next action (Tier 1): ask the vulnerability management owner whether the host is theirs; escalate if not. No block without approval.

## A-5: Benign Positive, confidence medium

- Read: spray-like volume from the lab scanner address.
- Scope: 198.51.100.25.
- Query: block A-5.
- Verdict and evidence: 25 failures on 25 accounts, 13:00:10 to 13:04:10 UTC, 0 successes; the lab allowlist names Lab Vulnerability Management as owner, entry active until 2027-03-06.
- Uncertainty: no scan schedule or change record was checked, so the activity is matched by address only.
- Next action (Tier 1): close as benign with the allowlist reference and ask the owner to confirm the scan time.

## Escalation summary (A-1)

1. 203.0.113.45 failed to log on to four accounts between 03:10:01 and 03:10:07 UTC on 2026-03-02.
2. The same source then logged on successfully as youssef.t at 03:11:40 UTC.
3. Verdict True Positive, high confidence; activity after that logon is not visible in the available data.
4. Recommend, pending approval: reset youssef.t's password, revoke sessions and block 203.0.113.45; Tier 2 to check post-logon activity.
