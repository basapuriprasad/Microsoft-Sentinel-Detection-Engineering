# Azure Cloud Security

[← Main portfolio](../../README.md) · [Data sources](../../docs/data-sources.md) · [Deployment guide](../../analytics-rules/README.md)

**10 detection candidates | 2 High · 5 Medium · 3 Low**

## Overview

Monitor Azure Resource Manager control-plane activity for unexpected changes to privileges, network exposure, workloads and security controls. Resource writes indicate an operation, not necessarily resource creation or a confirmed misconfiguration.

**Status:** Draft lab examples. Live KQL execution, tenant-specific schema checks and production validation are pending. Severity and MITRE ATT&CK mappings are suggested and contextual; a matching event is not automatically an incident.

## Detection catalog

| ID / KQL | Use case | Data source | Suggested severity | MITRE ATT&CK |
|---|---|---|---|---|
| [DE-004](./DE-004-azure-rbac-write.kql) | Successful Azure RBAC role assignment write | `AzureActivity` | Medium | T1098.003 |
| [DE-005](./DE-005-public-ip-write.kql) | Successful public IP resource write | `AzureActivity` | Low | Contextual cloud exposure monitoring; no direct technique asserted |
| [DE-022](./DE-022-vm-write.kql) | Successful virtual machine resource write | `AzureActivity` | Low | Contextual cloud change; T1578.002 only if creation confirmed |
| [DE-023](./DE-023-nsg-rule-write.kql) | Successful network security group rule write or deletion | `AzureActivity` | Medium | T1562.007 (potential) |
| [DE-024](./DE-024-firewall-change.kql) | Azure Firewall or firewall policy modification | `AzureActivity` | Medium | T1562.007 (potential) |
| [DE-025](./DE-025-diagnostic-settings-delete.kql) | Azure diagnostic settings removed | `AzureActivity` | High | T1562.008 (potential) |
| [DE-026](./DE-026-sentinel-rule-delete.kql) | Sentinel analytics rule deletion | `AzureActivity` | High | T1562.001 (potential) |
| [DE-027](./DE-027-key-vault-access-policy-write.kql) | Key Vault access policy modification | `AzureActivity` | Medium | T1098.003 (potential) |
| [DE-028](./DE-028-storage-account-write.kql) | Storage account configuration write | `AzureActivity` | Low | Contextual exposure monitoring; no direct technique asserted |
| [DE-029](./DE-029-vm-extension-write.kql) | Virtual machine extension installation or update | `AzureActivity` | Medium | T1059 (contextual) |

Every linked query contains its own hypothesis, rule schedule, entity mapping, false positives, investigation steps and expected test scenarios.

## Telemetry and prerequisites

| Table | Collection source | Important fields |
|---|---|---|
| `AzureActivity` | Azure Activity connector / subscription diagnostic export | OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceId, CorrelationId, Properties |

1. Connect intended Azure subscriptions to the Sentinel workspace and ensure Administrative activity is collected.
2. Confirm successful operation status values and exact resource-provider operation names.
3. Inventory resource owners, approved deployment identities and change windows; distinguish Azure RBAC from Entra directory roles.

### Telemetry health check

Run this example in the Sentinel Logs workspace before configuring rules. Repeat for each required table.

```kusto
AzureActivity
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

- Correlate Terraform/ARM deployments, managed identities and approved change records; do not blanket-exclude automation principals.
- Differentiate resource creation from update, and policy writes from actual effective exposure.
- Prioritize deletion of telemetry and security rules, while checking legitimate retirement or migration.

## Investigation workflow

1. Identify subscription, resource ID, operation, caller and correlation ID.
2. Inspect related Activity Log records and resource configuration or change history; confirm role assignee, effective permissions and scope when relevant.
3. Review network exposure or security-control impact and approved change; coordinate authorized remediation with the resource owner.

## Validation and testing

- Use synthetic AzureActivity rows with exact operation names and successful versus failed status.
- In a disposable authorized lab, validate benign resource changes and compare actual log fields; avoid disabling logging or security controls to generate tests.
- Test missing fields, threshold boundaries, duplicate events and ingestion delays where applicable.
- Record expected and observed output, UTC date, environment, query version and reviewer in the [validation matrix](../../docs/validation-matrix.md).
- See [synthetic tests](../../tests/README.md) for the two available executable fixtures. Other use cases have written test scenarios in their KQL headers.

## References

- [AzureActivity schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)
- [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)

## Responsible use

These are independently recreated portfolio examples. Use only in authorized environments; do not publish customer logs, credentials, proprietary configurations or personal data.
