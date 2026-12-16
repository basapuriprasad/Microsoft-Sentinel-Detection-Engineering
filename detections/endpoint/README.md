# Endpoint & Windows Security

[← Main portfolio](../../README.md) · [Data sources](../../docs/data-sources.md) · [Deployment guide](../../analytics-rules/README.md)

**10 detection candidates | 2 High · 7 Medium · 1 Low**

## Overview

Combine Windows Security audit events and Microsoft Defender for Endpoint process telemetry to identify account and group changes, remote logon attempts, security-control changes and potentially suspicious process relationships.

**Status:** Draft lab examples. Live KQL execution, tenant-specific schema checks and production validation are pending. Severity and MITRE ATT&CK mappings are suggested and contextual; a matching event is not automatically an incident.

## Detection catalog

| ID / KQL | Use case | Data source | Suggested severity | MITRE ATT&CK |
|---|---|---|---|---|
| [DE-006](./DE-006-windows-audit-log-cleared.kql) | Windows security audit log cleared | `SecurityEvent` | High | T1070.001 |
| [DE-007](./DE-007-rdp-failed-logons.kql) | Repeated failed remote interactive logons | `SecurityEvent` | Medium | T1110.001 (potential) |
| [DE-039](./DE-039-local-account-created.kql) | Windows user account created | `SecurityEvent` | Medium | T1136.001 (potential; domain context may differ) |
| [DE-040](./DE-040-security-group-member-added.kql) | Windows security-enabled group membership addition | `SecurityEvent` | Medium | T1098.007 (potential) |
| [DE-041](./DE-041-audit-policy-change.kql) | Windows audit policy changed | `SecurityEvent` | Medium | T1562.002 (potential) |
| [DE-042](./DE-042-scheduled-task-created.kql) | Windows scheduled task created | `SecurityEvent` | Medium | T1053.005 (potential) |
| [DE-043](./DE-043-service-installed.kql) | Windows service installation audit event | `SecurityEvent` | Medium | T1543.003 (potential) |
| [DE-044](./DE-044-explicit-credentials.kql) | Windows explicit credential use | `SecurityEvent` | Low | T1078 (contextual) |
| [DE-045](./DE-045-office-spawns-shell.kql) | Office application starts a command shell | `DeviceProcessEvents` | High | T1059 (potential) |
| [DE-046](./DE-046-powershell-encoded-argument.kql) | PowerShell process with encoded command argument | `DeviceProcessEvents` | Medium | T1059.001; T1027 (potential) |

Every linked query contains its own hypothesis, rule schedule, entity mapping, false positives, investigation steps and expected test scenarios.

## Telemetry and prerequisites

| Table | Collection source | Important fields |
|---|---|---|
| `SecurityEvent` | Windows Security Events via AMA | EventID, Computer, Account, IpAddress, LogonType, Activity |
| `DeviceProcessEvents` | Defender XDR advanced hunting telemetry available in Sentinel | DeviceName, DeviceId, FileName, ProcessCommandLine, InitiatingProcessFileName, SHA1 |

1. Configure Windows security event collection using AMA and DCR; for non-Azure machines confirm supported onboarding, including Azure Arc where applicable.
2. Verify Windows advanced audit policy generates the required event IDs; check that the DCR collects them.
3. Ensure relevant Defender XDR event tables are enabled and queryable in the Sentinel workspace.

### Telemetry health check

Run this example in the Sentinel Logs workspace before configuring rules. Repeat for each required table.

```kusto
SecurityEvent
| where TimeGenerated > ago(24h)
| summarize Events=count(), LatestEvent=max(TimeGenerated)
```

## Detection deployment

1. Open the linked KQL file and run the query in Logs against authorized data.
2. Confirm output columns, timestamps, event values and expected volume.
3. Configure a scheduled analytics rule using the frequency, lookback and suggested severity in the query header.
4. Map compatible entities, review incident grouping and overlap, and validate in a controlled pilot before enabling.
5. Record the rule version, owner, test evidence and approval; do not configure automatic containment from an unvalidated candidate.

See the [scheduled rule configuration guide](../../analytics-rules/README.md).

## False-positive tuning

- Baseline software installers, administrative tools, scheduled jobs and authorized helpdesk activity.
- Inspect raw audit fields to distinguish the subject from the target; not every group membership grant is privileged.
- Use parent-child context and signed software provenance for process detections; encoded command arguments alone do not prove malicious intent.

## Investigation workflow

1. Identify device, account, event ID and timestamp; review adjacent logon and process activity.
2. Inspect event details, task/service metadata or process tree and originating document as appropriate.
3. Confirm authorized administration and review Defender incidents; use approved containment workflows only if evidence warrants it.

## Validation and testing

- Build synthetic SecurityEvent rows for required event IDs and alternate IDs, plus threshold-boundary cases for failed logons.
- Use synthetic process rows for parent-child and argument tests; do not clear real audit logs or execute untrusted payloads.
- Test missing fields, threshold boundaries, duplicate events and ingestion delays where applicable.
- Record expected and observed output, UTC date, environment, query version and reviewer in the [validation matrix](../../docs/validation-matrix.md).
- See [synthetic tests](../../tests/README.md) for the two available executable fixtures. Other use cases have written test scenarios in their KQL headers.

## References

- [SecurityEvent schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- [DeviceProcessEvents schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)

## Responsible use

These are independently recreated portfolio examples. Use only in authorized environments; do not publish customer logs, credentials, proprietary configurations or personal data.
