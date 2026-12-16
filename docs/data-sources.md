# Data source prerequisites

| Table | Source / collection path | Verify before deployment |
|---|---|---|
| SigninLogs | Microsoft Entra ID sign-in logs | Diagnostic export/connector, license, ResultType and IP fields |
| AuditLogs | Microsoft Entra audit logs | Audit category, activity names, InitiatedBy and TargetResources |
| AzureActivity | Azure Activity connector / diagnostic settings | All intended subscriptions, administrative events and successful status values |
| SecurityEvent | Windows Security Events via AMA | DCR, Windows audit policy, event IDs 1102 and 4625, logon type |
| CommonSecurityLog | CEF via AMA on a Linux collector | Firewall forwarding, CEF parsing, destination ports, source IP and device action |
| AWSCloudTrail | AWS S3 CloudTrail connector | Management events, account/region coverage, EventName, ErrorCode, UserIdentityArn |
| DeviceProcessEvents | Defender XDR endpoint advanced hunting events in Sentinel | DeviceName, process and parent names, ProcessCommandLine, hash fields |
| UrlClickEvents | Defender for Office 365 Safe Links telemetry | IsClickedThrough, ThreatTypes, AccountUpn, ReportId |
| EmailAttachmentInfo | Defender XDR email attachment events | NetworkMessageId, recipient, ThreatTypes and SHA256 |
| EmailPostDeliveryEvents | Defender XDR post-delivery actions | ActionType, ActionResult, recipient and NetworkMessageId |
| EmailEvents | Microsoft Defender XDR connector with relevant advanced hunting data available in Sentinel | Defender licensing, selected event table, verdict and delivery action fields |

For each configured table run `<TableName> | where TimeGenerated > ago(24h) | summarize Events=count(), Latest=max(TimeGenerated)` after substituting the table name. Confirm expected volume, time range, schema, permissions, retention and analytics-tier availability.

Defender advanced hunting may use Timestamp and different rule requirements; these examples target Sentinel workspace logs with TimeGenerated. Do not paste into Defender custom detections without adapting and validating the query.

Reference: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables-index

## Additional validation notes

- Palo Alto rules DE-030 through DE-038 assume DeviceVendor contains Palo Alto, and use vendor-dependent CEF actions/categories. Verify observed values, zone/NAT fields, session-end semantics and SentBytes direction before enabling. IPv4 non-private is not proof of a globally routable IP; IPv6 needs separate handling.
- AWS rules use CloudTrail management events where applicable. S3 event names and request fields vary by API; verify real events. Blank ErrorCode is used as a success proxy, not definitive state confirmation. SourceIpAddress may contain a service DNS name; validate before IP entity mapping.
- Correlation rules use same-account or same-entity joins and explicit temporal ordering. They are hypotheses, not proof of compromise. Ensure tables are available in the same workspace and measure join cardinality, event arrival delays and identity key completeness.
- For all tables confirm queryable analytics plan, retention, latency, licensing and access. Test audit operation labels, field casing and action values with tenant-specific samples. 
