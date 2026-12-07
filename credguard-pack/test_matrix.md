# CredGuard Test Matrix

All test data is synthetic. Expected is written and committed before any rule runs.
Expected is never edited to match Actual. If they differ, Result records it and Notes explains why.

| Test ID | Rule | Case | Data | Expected | Actual | Result | Notes |
|---|---|---|---|---|---|---|---|
| DE101-01-TP | DE-101 | True positive: brute force | 12 x 4625, LAB\lab-user01 from 203.0.113.10, 10 s apart, one bin | Alert: 1 row, count 12 | Alert: 1 row, count 12 | Pass | |
| DE101-02-BENIGN-TYPOS | DE-101 | Benign: mistyped credentials | 3 x 4625, LAB\lab-user02 from 10.10.5.21 | No alert: 0 rows | No alert: 0 rows | Pass | |
| DE101-03-BELOW | DE-101 | Below threshold | 9 x 4625, LAB\lab-user03 from 198.51.100.20 | No alert: 0 rows | No alert: 0 rows | Pass | Threshold is 10 per bin |
| DE101-04-AT-THRESHOLD | DE-101 | At threshold | 10 x 4625, LAB\lab-user04 from 198.51.100.30 | Alert: 1 row, count 10 | Alert: 1 row, count 10 | Pass | Condition is >= 10 |
| DE101-05-BOUNDARY | DE-101 | Bin boundary | 12 x 4625, LAB\lab-user05 from 192.0.2.50, 6 before and 6 after a 10-minute bin edge | Alert: at least 1 row for LAB\lab-user05 from 192.0.2.50 | No alert: 0 rows (6 per bin) | Fail | Fixed 10-minute bins split the burst into 6 and 6; recorded known gap, kept. A human analyst would want an alert for 12 events in under 2 minutes |
| DE101-06-NEG-4624 | DE-101 | Negative: successful logons | 20 x 4624, LAB\lab-user06 from 203.0.113.60 | No alert: 0 rows | No alert: 0 rows | Pass | The EventID filter ignores 4624 |
| DE101-08-BENIGN-SVC | DE-101 | Benign: stale-credential service account | 12 x 4625, LAB\svc-backup from 10.0.5.20, 15 s apart, one bin | No alert: 0 rows (benign) | No alert: 0 rows | Pass | Run 1 alerted with count 12 (benign positive); the narrow allowlist removes it in Run 2 |
| DE101-09-SVC-OTHER-IP | DE-101 | Narrow exception: svc-backup from another IP | 12 x 4625, LAB\svc-backup from 10.0.9.15, 10 s apart, one bin | Alert: 1 row, count 12 | Alert: 1 row, count 12 | Pass | The allowlist covers only 10.0.5.20, so the same account from any other IP alerts |
| DE101-10-SVC-EXPIRED | DE-101 | Exception expires: allowlist entry with a past ExpiryDate | The DE101-08 rows, run with ExpiryDate set to 2026-10-01 in the test run only | Alert: 1 row, count 12 | Alert: 1 row, count 12 | Pass | An expired entry stops suppressing. The rule file keeps 2027-03-07 |
| DE102-01-TP-SPRAY | DE-102 | True positive: spraying | 12 x 4625, lab-user1 to lab-user12 (1 each) from 198.51.100.20, one bin | Alert: 1 row, 12 distinct accounts | Alert: 1 row, 12 accounts | Pass | |
| DE102-02-TP-2PER | DE-102 | True positive: low-rate spray | 16 x 4625, lab-user21 to lab-user28 (2 each) from 203.0.113.40, one bin | Alert: 1 row, 8 distinct accounts | Alert: 1 row, 8 accounts | Pass | 8 accounts, not 16: DE-102 counts accounts, not attempts |
| DE102-03-AT | DE-102 | At threshold | 5 x 4625, lab-user31 to lab-user35 from 198.51.100.50 | Alert: 1 row, 5 distinct accounts | Alert: 1 row, 5 accounts | Pass | Planned threshold: 5 distinct accounts in 10 minutes |
| DE102-04-BELOW | DE-102 | Below threshold | 4 x 4625, lab-user41 to lab-user44 from 198.51.100.60 | No alert: 0 rows | No alert: 0 rows | Pass | |
| DE102-05-BENIGN-NAT | DE-102 | Benign: shared office NAT | 3 x 4625, lab-user51 to lab-user53 from 10.10.8.1 | No alert: 0 rows | No alert: 0 rows | Pass | Three colleagues behind one office NAT address mistype their credentials |
| DE102-06-NEG-4624 | DE-102 | Negative: successful logons | 10 x 4624, lab-user61 to lab-user70 from 203.0.113.70 | No alert: 0 rows | No alert: 0 rows | Pass | |
| XR-01 | DE-101 | Cross-run: DE-101 on DE-102 data | tests/DE-102_events.kql, all 6 cases | No alert: 0 rows | No alert: 0 rows | Pass | DE-101 counts events per account and IP; no account here has more than 2, far below 10 |
| XR-02 | DE-102 | Cross-run: DE-102 on DE-101 data | tests/DE-101_events.kql, all cases | No alert: 0 rows | No alert: 0 rows (DE101-09 included) | Pass | Every IP in the DE-101 data targets only 1 account, so the distinct count is 1, below 5 |
| DE103-01-TP-SAVE | DE-103 | True positive: SAM hive saved | 1 process creation, reg.exe: `reg.exe save HKLM\SAM C:\Users\Public\sam.save` | Alert: 1 row | Alert: 1 row | Pass | Text in a table only. It is never executed |
| DE103-02-TP-CASE | DE-103 | True positive: mixed casing | 1 process creation, REG.EXE: `REG.EXE SaVe hklm\sam C:\Temp\s1.hiv` | Alert: 1 row | Alert: 1 row | Pass | Matching is not case sensitive |
| DE103-03-TP-EXPORT | DE-103 | True positive: export variant | 1 process creation, reg.exe: `reg.exe export HKLM\SAM C:\Temp\sam.reg` | Alert: 1 row | Alert: 1 row | Pass | The list save or export is an OR |
| DE103-04-BENIGN-QUERY | DE-103 | Benign: reg query | 1 process creation, reg.exe: `reg.exe query HKLM\SAM\SAM\Domains` | No alert: 0 rows | No alert: 0 rows | Pass | No save or export, so the AND does not hold |
| DE103-05-NEG-OTHER | DE-103 | Negative: unrelated process | 1 process creation, notepad.exe: `notepad.exe C:\Users\Public\notes.txt` | No alert: 0 rows | No alert: 0 rows | Pass | FolderPath does not end with \reg.exe |
| DE103-06-BENIGN-LABTOOL | DE-103 | Benign: approved lab tool | 1 process creation, reg.exe with parent `C:\LabTools\HiveBackup\hivebackup.exe`: `reg.exe save HKLM\SAM D:\LabBackup\sam.hiv` | No alert: 0 rows | No alert: 0 rows | Pass | Removed by the NOT filter on the exact parent path, change ticket LAB-CHG-0103 (fictional) |

## Summary

- Data: every dataset was run from its file in tests/ with summarize count() by TestCase before the rules ran.
- Rows per case, DE-101 file: 01-TP 12, 02-BENIGN-TYPOS 3, 03-BELOW 9, 04-AT-THRESHOLD 10, 05-BOUNDARY 12, 06-NEG-4624 20, 08-BENIGN-SVC 12, 09-SVC-OTHER-IP 12.
- Rows per case, DE-102 file: 01-TP-SPRAY 12, 02-TP-2PER 16, 03-AT 5, 04-BELOW 4, 05-BENIGN-NAT 3, 06-NEG-4624 10.
- Rows per case, DE-103 file: 1 row for each of the 6 cases.
- Run 1 (before tuning): 21 cases, 19 matched Expected, 2 differed (DE101-05-BOUNDARY, DE101-08-BENIGN-SVC).
- Run 2 (after tuning): 23 cases, 22 matched Expected, 1 differed (DE101-05-BOUNDARY, recorded known gap).
- Cases expected to alert that alert: 8 of 9 in Run 1, 10 of 11 in Run 2.
- The whole matrix was re-run after tuning, not only the case the change targets.
- Verification run: all datasets and rules were run again on 2026-12-07 in an Azure Data Explorer free cluster. Every Actual value above was reproduced. The DE-103 KQL tested is the conversion made by sigma-cli 2.0.1 (see conversions/DE-103_pipeline_note.md).
