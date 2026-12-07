# DE-103: SAM Hive Saved With reg.exe

## 1. Idea

- Hypothesis: When a process creation event on a Windows endpoint shows reg.exe with save or export and the SAM hive (HKLM\SAM) in its command line, it suggests an attempt to dump local account password hashes. One event is enough; no window is needed.
- ATT&CK mapping: Credential Access (TA0006), T1003.002 OS Credential Dumping: Security Account Manager
- Data source: Process creation logs that include the command line: Sysmon Event ID 1, or Windows Security Event ID 4688 with command line auditing turned on
- Key fields: process image (Image or NewProcessName), CommandLine, ParentImage, User, Computer
- Rule format: Sigma, converted to KQL and SPL
- Data check: Not verified for Event ID 4688 with a non-empty CommandLine and for Sysmon Event ID 1. No Sentinel workspace was used and no Sysmon data is connected. All tests use synthetic data. Carry the lower status into the coverage matrix.
- Response: Tier 1 triage: identify the host, the user and the parent process, check for an approved change ticket, look for the saved hive file, then escalate to Tier 2 at once as high priority with the command line and a short timeline. Host isolation is recommended to Tier 2, never automated.
- Status: Testing

## 2. Logic

- Rule file: sigma/rules/DE-103_proc_creation_win_sam_hive_export.yml

```yaml
detection:
    selection:
        Image|endswith: '\reg.exe'
        CommandLine|contains:
            - ' save '
            - ' export '
    selection_hive:
        CommandLine|contains:
            - 'hklm\sam'
            - 'hkey_local_machine\sam'
    filter_labtool:
        ParentImage: 'C:\LabTools\HiveBackup\hivebackup.exe'
    condition: selection and selection_hive and not filter_labtool
```

- A list inside one field means OR: ' save ' OR ' export '. Several fields inside one selection mean AND: Image ends with \reg.exe AND the command line has save or export.
- The condition is selection AND selection_hive AND NOT filter_labtool. Actions and hives are in separate selections so that reg save HKLM\SOFTWARE does not alert.
- The filter is narrow: the exact parent path of one approved tool (change ticket LAB-CHG-0103, fictional).
- contains is not case sensitive, so REG.EXE SaVe hklm\sam still matches.

### Conversions

- KQL (kusto backend, microsoft_xdr pipeline), saved in conversions/DE-103_kql.txt. Image becomes FolderPath, CommandLine becomes ProcessCommandLine, ParentImage becomes InitiatingProcessFolderPath, and the table is DeviceProcessEvents. The where line:

```kql
| where (FolderPath endswith "\\reg.exe" and (ProcessCommandLine contains " save " or ProcessCommandLine contains " export ")) and (ProcessCommandLine contains "hklm\\sam" or ProcessCommandLine contains "hkey_local_machine\\sam") and (not(InitiatingProcessFolderPath =~ "C:\\LabTools\\HiveBackup\\hivebackup.exe"))
```

- SPL (splunk backend, splunk_windows pipeline), saved in conversions/DE-103_spl.txt. It was converted for comparison only and was not run in Splunk.
- Pipelines, limits and tool versions: conversions/DE-103_pipeline_note.md.

## 3. Test Results

- Test data: tests/DE-103_events.kql, a datatable with 6 synthetic process creation rows, one per matrix case. The command lines are text only and were never executed.
- Query tested: tests/DE-103_converted_test.kql, the microsoft_xdr KQL conversion with the table name DeviceProcessEvents replaced by Events. Nothing else was changed.
- Columns used: FolderPath, ProcessCommandLine, InitiatingProcessFolderPath (the names in the converted output, not the Sigma names Image, CommandLine, ParentImage).
- Result: 6 of 6 cases match Expected. Alert (1 row each): DE103-01-TP-SAVE, DE103-02-TP-CASE, DE103-03-TP-EXPORT. No alert (0 rows): DE103-04-BENIGN-QUERY, DE103-05-NEG-OTHER, DE103-06-BENIGN-LABTOOL.
- Finding: the first run missed DE103-01 because its FolderPath was typed as reg.exe with no path, and the rule needs a path ending in \reg.exe. Real process creation events record the full path, so the test data was corrected, not the rule.
- Limitation: tested on synthetic rows in Azure Data Explorer only, not on DeviceProcessEvents in a workspace. A passing sigma check shows the rule is valid Sigma, not that it detects the behavior.

Copied row by row from test_matrix.md, After-Tuning Summary (Run 2). test_matrix.md is the source.

| Test ID | Expected | Actual Run 1 (before) | Actual Run 2 (after) | Result Run 2 |
|---|---|---|---|---|
| DE103-01-TP-SAVE | Alert | 1 row | 1 row | Pass |
| DE103-02-TP-CASE | Alert | 1 row | 1 row | Pass |
| DE103-03-TP-EXPORT | Alert | 1 row | 1 row | Pass |
| DE103-04-BENIGN-QUERY | No alert | 0 rows | 0 rows | Pass |
| DE103-05-NEG-OTHER | No alert | 0 rows | 0 rows | Pass |
| DE103-06-BENIGN-LABTOOL | No alert | 0 rows | 0 rows | Pass |

- How to repeat: in an Azure Data Explorer free cluster, run tests/DE-103_events.kql alone (one row for each of the 6 cases), then paste its let Events statement (everything above the data check) and tests/DE-103_converted_test.kql under it, select everything and run. Compare each result with Expected in test_matrix.md.

## 4. Tuning Log

- Tuning: no change in this pack.
- Reason: all 6 cases matched Expected in Run 1 and Run 2, and no benign or negative case alerted. The approved lab tool (DE103-06-BENIGN-LABTOOL) is excluded by filter_labtool on its exact parent path, written into the rule before the first run.
- Limit of this decision: the rule has not run on real process creation data, so no noise has been measured. Review it when the data source is connected.
- Approval: pending with the detection engineer.

## 5. Known Gaps

- Depends on command line logging: the rule needs Sysmon Event ID 1 or Event ID 4688 with command line auditing turned on. No process data with command lines was verified in the lab and no Sysmon data is connected, so today it cannot be shown to alert on real data.
- Renamed copies of reg.exe are not caught: Image must end with \reg.exe, so a copy saved under another name does not match.
- Other hives and tools are not covered: saving HKLM\SYSTEM or HKLM\SECURITY, and other tools or methods that read the SAM, are outside this rule.
- The SPL was not run: conversions/DE-103_spl.txt is untested in Splunk.
- The filter trusts one path: any process placed at C:\LabTools\HiveBackup\hivebackup.exe is treated as the approved tool.
