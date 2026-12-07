# CredGuard Coverage Matrix

All data in this project is synthetic and was created in an authorized lab.
Each score is backed by evidence in this repository. When the evidence is uncertain, the lower score is used.
Sources: the Data check line in each docs/DE-10x_spec.md, the After-Tuning Summary (Run 2) in test_matrix.md, and the Known Gaps in each spec.

## Score Key

- 0: No detection.
- 1: Detection tested on synthetic data only. The data in the workspace is empty or not verified.
- 2: Detection tested, and the data verified in the workspace (normal events in the last 7 days).
- 3: Detection approved by the detection engineer, running in production and tuned on real data.
- When the evidence fits two scores, use the lower one and write why in Notes.

## Coverage

| Technique | Required data | Workspace source | Data status | Detection status | Notes |
|---|---|---|---|---|---|
| T1110.001 Brute Force: Password Guessing | Windows Security Event ID 4625 with TargetAccount and IpAddress | Sentinel SecurityEvent | Not verified: no Sentinel workspace was used, so no 4625 data check was run | 1 Tested on synthetic data only: DE-101 (KQL), 8 of 9 cases match Expected | Known gaps: bin boundary (DE101-05 differs from Expected), low-and-slow, rows with an empty or '-' IpAddress excluded. Lower score: no real 4625 data verified |
| T1110.003 Brute Force: Password Spraying | Windows Security Event ID 4625 with TargetUserName and IpAddress | Sentinel SecurityEvent | Not verified: no Sentinel workspace was used, so no 4625 data check was run | 1 Tested on synthetic data only: DE-102 (KQL), 6 of 6 cases and both cross-runs match Expected | Known gaps: low-and-slow sprays, sprays across many IPs, shared NAT noise, rows with an empty or '-' IpAddress excluded. Lower score: no real 4625 data verified |
| T1003.002 OS Credential Dumping: Security Account Manager | Process creation with the command line: Sysmon Event ID 1, or Event ID 4688 with command line auditing on | SecurityEvent 4688 or Sysmon. The converted KQL (microsoft_xdr) reads DeviceProcessEvents, which may not exist in the workspace | Not verified: no workspace data check was run for 4688 with a command line, and no Sysmon data is connected | 1 Tested on synthetic data only: DE-103 (Sigma to KQL), 6 of 6 cases match Expected in Azure Data Explorer | Depends on command line logging, so it is not shown to work on real data today. Known gaps: renamed reg.exe, other hives and tools, SPL not run. Lower score: data not verified and the table may not exist |
