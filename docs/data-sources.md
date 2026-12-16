# Data source prerequisites

| Table | Source / collection path | Verify before deployment |
|---|---|---|
| SigninLogs | Microsoft Entra ID sign-in logs | Diagnostic export/connector, license, ResultType and IP fields |
| AuditLogs | Microsoft Entra audit logs | Audit category, activity names, InitiatedBy and TargetResources |
| AzureActivity | Azure Activity connector / diagnostic settings | All intended subscriptions, administrative events and successful status values |
| SecurityEvent | Windows Security Events via AMA | DCR, Windows audit policy, event IDs 1102 and 4625, logon type |
| CommonSecurityLog | CEF via AMA on a Linux collector | Firewall forwarding, CEF parsing, destination ports, source IP and device action |
| EmailEvents | Microsoft Defender XDR connector with relevant advanced hunting data available in Sentinel | Defender licensing, selected event table, verdict and delivery action fields |

For each configured table run `<TableName> | where TimeGenerated > ago(24h) | summarize Events=count(), Latest=max(TimeGenerated)` after substituting the table name. Confirm expected volume, time range, schema, permissions, retention and analytics-tier availability.

Defender advanced hunting may use Timestamp and different rule requirements; these examples target Sentinel workspace logs with TimeGenerated. Do not paste into Defender custom detections without adapting and validating the query.

Reference: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables-index
