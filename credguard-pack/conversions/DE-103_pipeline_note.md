# DE-103 Conversion Pipeline Note

Source rule: sigma/rules/DE-103_proc_creation_win_sam_hive_export.yml
All test data in this project is synthetic and was created in an authorized lab.

## Conversions

| File | Target | Pipeline | Status |
|---|---|---|---|
| DE-103_kql.txt | kusto | microsoft_xdr | Converted with sigma-cli. Tested on synthetic data in Azure Data Explorer (6 of 6 cases match Expected, see test_matrix.md) |
| DE-103_spl.txt | splunk | splunk_windows | Converted. Not run in Splunk |

## Why These Pipelines

- microsoft_xdr: maps the Sigma process_creation fields to process table columns. Image becomes FolderPath, CommandLine becomes ProcessCommandLine and ParentImage becomes InitiatingProcessFolderPath. The query reads the DeviceProcessEvents table.
- splunk_windows: applies Windows field conventions for Splunk, so the same logic can be read in SPL at a comparison level.
- Without a pipeline, the output keeps the Sigma field names (Image, CommandLine, ParentImage) and names no table. Those names do not exist in our tables, so the query would fail or find nothing.

## Limitations

- The microsoft_xdr output uses process table names (DeviceProcessEvents and its columns). A workspace that only has SecurityEvent 4688 or Sysmon data may not have them, so this KQL is tested on synthetic data with matching columns only.
- The SPL was converted but not run in Splunk.
- Conversion output can change between versions, so the versions used are recorded below.

## Tool Versions

- Recorded on: 2026-12-07
- sigma-cli: 2.0.1
- kusto backend plugin: pySigma-backend-kusto 1.0.1 (state: stable, compatible: yes, from sigma plugin list); pySigma 1.5.1
- splunk backend plugin: pySigma-backend-splunk 2.1.0 (state: stable, compatible: yes, from sigma plugin list)
