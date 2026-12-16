# Microsoft Sentinel | Detection Engineering

**Prasad Basapuri · Security Engineering Portfolio**

A practical library of Microsoft Sentinel detection concepts, Kusto Query Language (KQL) rules and investigation workflows covering identity, Azure control-plane, endpoint, Palo Alto network, email, AWS and correlation use cases.

This portfolio reflects areas of professional security engineering experience and independently recreated examples. It does not contain customer configurations or claim that these specific rules were deployed in production.

## Coverage overview

| Category | Candidates |
|---|---:|
| [Entra identity](detections/identity/README.md) | 15 |
| [Azure cloud](detections/cloud/README.md) | 10 |
| [Network / Palo Alto CEF](detections/network/README.md) | 10 |
| [Endpoint](detections/endpoint/README.md) | 10 |
| [Email](detections/email/README.md) | 10 |
| [AWS CloudTrail](detections/aws/README.md) | 10 |
| [Cross-event correlation](detections/correlation/README.md) | 5 |
| **Total** | **70** |

Each category has a dedicated README with a linked catalog, telemetry prerequisites, deployment guidance, tuning, investigation and testing notes.

## Detection catalog

| ID / KQL | Use case | Data source | Suggested severity | MITRE ATT&CK |
|---|---|---|---|---|
| [DE-001](detections/identity/DE-001-password-spray.kql) | Potential password spray | `SigninLogs` | Medium | T1110.003 |
| [DE-002](detections/identity/DE-002-guest-invitation.kql) | Successful external guest invitation | `AuditLogs` | Low | T1136.003 (contextual) |
| [DE-003](detections/identity/DE-003-directory-role-addition.kql) | Successful directory role membership addition | `AuditLogs` | Medium | T1098.003 |
| [DE-004](detections/cloud/DE-004-azure-rbac-write.kql) | Successful Azure RBAC role assignment write | `AzureActivity` | Medium | T1098.003 |
| [DE-005](detections/cloud/DE-005-public-ip-write.kql) | Successful public IP resource write | `AzureActivity` | Low | Contextual cloud exposure monitoring; no direct technique asserted |
| [DE-006](detections/endpoint/DE-006-windows-audit-log-cleared.kql) | Windows security audit log cleared | `SecurityEvent` | High | T1070.001 |
| [DE-007](detections/endpoint/DE-007-rdp-failed-logons.kql) | Repeated failed remote interactive logons | `SecurityEvent` | Medium | T1110.001 (potential) |
| [DE-008](detections/network/DE-008-multiple-destination-ports.kql) | Potential network port scan | `CommonSecurityLog` | Medium | T1046 (potential) |
| [DE-009](detections/email/DE-009-delivered-phishing.kql) | Phishing verdict on delivered email | `EmailEvents` | High | T1566 (potential) |
| [DE-010](detections/identity/DE-010-repeated-user-failures.kql) | Repeated invalid credentials against one account | `SigninLogs` | Medium | T1110.001 (potential) |
| [DE-011](detections/identity/DE-011-distributed-user-failures.kql) | Distributed invalid-credential attempts against one account | `SigninLogs` | Medium | T1110.001 (potential) |
| [DE-012](detections/identity/DE-012-mfa-denials.kql) | Repeated MFA denials or authentication failures | `SigninLogs` | Medium | T1621 (potential) |
| [DE-013](detections/identity/DE-013-high-risk-success.kql) | Successful sign-in with high sign-in risk | `SigninLogs` | High | T1078.004 (potential) |
| [DE-014](detections/identity/DE-014-ca-block-burst.kql) | Repeated Conditional Access blocked sign-ins | `SigninLogs` | Low | Contextual policy enforcement; no direct technique asserted |
| [DE-015](detections/identity/DE-015-multiple-countries.kql) | Successful sign-ins from multiple countries in one hour | `SigninLogs` | Medium | T1078.004 (potential) |
| [DE-016](detections/identity/DE-016-authentication-method-change.kql) | Authentication method registration or change | `AuditLogs` | Medium | T1098.005 (potential) |
| [DE-017](detections/identity/DE-017-application-consent.kql) | Application consent granted | `AuditLogs` | Medium | T1098 (potential) |
| [DE-018](detections/identity/DE-018-service-principal-credential.kql) | Application or service principal credential change | `AuditLogs` | Medium | T1098.001 (potential) |
| [DE-019](detections/identity/DE-019-conditional-access-change.kql) | Conditional Access policy added, updated or deleted | `AuditLogs` | Medium | T1556 (contextual) |
| [DE-020](detections/identity/DE-020-account-enabled.kql) | Directory user account enabled | `AuditLogs` | Low | T1098 (potential) |
| [DE-021](detections/identity/DE-021-password-reset.kql) | Administrative or self-service password reset | `AuditLogs` | Low | T1098 (potential) |
| [DE-022](detections/cloud/DE-022-vm-write.kql) | Successful virtual machine resource write | `AzureActivity` | Low | Contextual cloud change; T1578.002 only if creation confirmed |
| [DE-023](detections/cloud/DE-023-nsg-rule-write.kql) | Successful network security group rule write or deletion | `AzureActivity` | Medium | T1562.007 (potential) |
| [DE-024](detections/cloud/DE-024-firewall-change.kql) | Azure Firewall or firewall policy modification | `AzureActivity` | Medium | T1562.007 (potential) |
| [DE-025](detections/cloud/DE-025-diagnostic-settings-delete.kql) | Azure diagnostic settings removed | `AzureActivity` | High | T1562.008 (potential) |
| [DE-026](detections/cloud/DE-026-sentinel-rule-delete.kql) | Sentinel analytics rule deletion | `AzureActivity` | High | T1562.001 (potential) |
| [DE-027](detections/cloud/DE-027-key-vault-access-policy-write.kql) | Key Vault access policy modification | `AzureActivity` | Medium | T1098.003 (potential) |
| [DE-028](detections/cloud/DE-028-storage-account-write.kql) | Storage account configuration write | `AzureActivity` | Low | Contextual exposure monitoring; no direct technique asserted |
| [DE-029](detections/cloud/DE-029-vm-extension-write.kql) | Virtual machine extension installation or update | `AzureActivity` | Medium | T1059 (contextual) |
| [DE-030](detections/network/DE-030-denied-connection-burst.kql) | Palo Alto repeated denied connections to one destination | `CommonSecurityLog` | Medium | T1046 (potential) |
| [DE-031](detections/network/DE-031-horizontal-scan.kql) | Palo Alto one source contacting many hosts on one port | `CommonSecurityLog` | Medium | T1046 (potential) |
| [DE-032](detections/network/DE-032-outbound-volume.kql) | Palo Alto high outbound byte volume to public IP | `CommonSecurityLog` | Medium | T1041 (potential) |
| [DE-033](detections/network/DE-033-outbound-admin-ports.kql) | Palo Alto permitted outbound remote administration traffic | `CommonSecurityLog` | Low | T1021 (contextual) |
| [DE-034](detections/network/DE-034-inbound-admin-ports.kql) | Palo Alto permitted inbound remote administration traffic | `CommonSecurityLog` | Medium | T1133 (potential) |
| [DE-035](detections/network/DE-035-rare-egress-port.kql) | Palo Alto repeated allowed high-port egress | `CommonSecurityLog` | Low | Contextual network anomaly; no direct technique asserted |
| [DE-036](detections/network/DE-036-threat-log-allowed.kql) | Palo Alto threat-classified event with allowed action | `CommonSecurityLog` | High | Contextual threat telemetry; technique depends on signature |
| [DE-037](detections/network/DE-037-many-public-destinations.kql) | Palo Alto broad outbound destination fan-out | `CommonSecurityLog` | Low | T1071 (contextual) |
| [DE-038](detections/network/DE-038-denied-then-allowed.kql) | Palo Alto denied connections followed by allowed connection | `CommonSecurityLog` | Medium | Contextual policy change or access attempt; no direct technique asserted |
| [DE-039](detections/endpoint/DE-039-local-account-created.kql) | Windows user account created | `SecurityEvent` | Medium | T1136.001 (potential; domain context may differ) |
| [DE-040](detections/endpoint/DE-040-security-group-member-added.kql) | Windows security-enabled group membership addition | `SecurityEvent` | Medium | T1098.007 (potential) |
| [DE-041](detections/endpoint/DE-041-audit-policy-change.kql) | Windows audit policy changed | `SecurityEvent` | Medium | T1562.002 (potential) |
| [DE-042](detections/endpoint/DE-042-scheduled-task-created.kql) | Windows scheduled task created | `SecurityEvent` | Medium | T1053.005 (potential) |
| [DE-043](detections/endpoint/DE-043-service-installed.kql) | Windows service installation audit event | `SecurityEvent` | Medium | T1543.003 (potential) |
| [DE-044](detections/endpoint/DE-044-explicit-credentials.kql) | Windows explicit credential use | `SecurityEvent` | Low | T1078 (contextual) |
| [DE-045](detections/endpoint/DE-045-office-spawns-shell.kql) | Office application starts a command shell | `DeviceProcessEvents` | High | T1059 (potential) |
| [DE-046](detections/endpoint/DE-046-powershell-encoded-argument.kql) | PowerShell process with encoded command argument | `DeviceProcessEvents` | Medium | T1059.001; T1027 (potential) |
| [DE-047](detections/email/DE-047-delivered-malware.kql) | Malware verdict on delivered email | `EmailEvents` | High | T1566.001 (potential) |
| [DE-048](detections/email/DE-048-phish-campaign.kql) | Phishing verdict campaign targeting multiple recipients | `EmailEvents` | High | T1566 (potential) |
| [DE-049](detections/email/DE-049-first-contact-phish.kql) | First-contact inbound phishing verdict | `EmailEvents` | Medium | T1566 (potential) |
| [DE-050](detections/email/DE-050-impersonation-policy.kql) | Anti-phishing impersonation policy match | `EmailEvents` | Medium | T1656 (potential) |
| [DE-051](detections/email/DE-051-outbound-recipient-burst.kql) | Outbound sender with unusually broad recipient fan-out | `EmailEvents` | Medium | T1078.004 (contextual) |
| [DE-052](detections/email/DE-052-delivered-authentication-failure.kql) | Delivered inbound message with failed DMARC verdict | `EmailEvents` | Low | T1566 (contextual) |
| [DE-053](detections/email/DE-053-malicious-url-clickthrough.kql) | Threat-classified Safe Links click-through | `UrlClickEvents` | High | T1204.001 (potential) |
| [DE-054](detections/email/DE-054-malicious-attachment-verdict.kql) | Malicious attachment verdict in email telemetry | `EmailAttachmentInfo` | High | T1566.001 (potential) |
| [DE-055](detections/email/DE-055-post-delivery-phish-remediation.kql) | Post-delivery action on phishing-classified email | `EmailPostDeliveryEvents`, `EmailEvents` | Medium | T1566 (contextual) |
| [DE-056](detections/aws/DE-056-root-management-use.kql) | AWS root principal management activity | `AWSCloudTrail` | High | T1078.004 (potential) |
| [DE-057](detections/aws/DE-057-iam-user-created.kql) | AWS IAM user creation | `AWSCloudTrail` | Medium | T1136.003 (potential) |
| [DE-058](detections/aws/DE-058-access-key-created.kql) | AWS IAM access key creation | `AWSCloudTrail` | Medium | T1098.001 (potential) |
| [DE-059](detections/aws/DE-059-iam-policy-grant.kql) | AWS IAM managed or inline policy grant | `AWSCloudTrail` | Medium | T1098.003 (potential) |
| [DE-060](detections/aws/DE-060-cloudtrail-logging-disabled.kql) | AWS CloudTrail logging stop or trail deletion | `AWSCloudTrail` | High | T1562.008 (potential) |
| [DE-061](detections/aws/DE-061-security-group-ingress.kql) | AWS security group ingress authorization or modification | `AWSCloudTrail` | Medium | T1562.007 (potential) |
| [DE-062](detections/aws/DE-062-s3-public-block-change.kql) | AWS S3 public access block configuration change | `AWSCloudTrail` | Medium | T1530 (contextual exposure) |
| [DE-063](detections/aws/DE-063-kms-key-disable.kql) | AWS KMS key disabled or scheduled for deletion | `AWSCloudTrail` | High | T1485 (potential) |
| [DE-064](detections/aws/DE-064-guardduty-detector-change.kql) | AWS GuardDuty detector update or deletion | `AWSCloudTrail` | High | T1562.001 (potential) |
| [DE-065](detections/aws/DE-065-api-denial-burst.kql) | AWS principal with repeated authorization failures | `AWSCloudTrail` | Medium | T1087 / T1580 (contextual; depends on API) |
| [DE-066](detections/correlation/DE-066-password-failures-then-success.kql) | Entra repeated invalid credentials followed by success | `SigninLogs` | High | T1110.001; T1078.004 (potential) |
| [DE-067](detections/correlation/DE-067-risky-signin-then-rbac.kql) | High-risk successful sign-in followed by Azure RBAC write | `SigninLogs`, `AzureActivity` | High | T1078.004; T1098.003 (potential) |
| [DE-068](detections/correlation/DE-068-phish-click-then-risky-signin.kql) | Threat-classified click-through followed by high-risk sign-in | `UrlClickEvents`, `SigninLogs` | High | T1204.001; T1078.004 (potential) |
| [DE-069](detections/correlation/DE-069-guest-then-directory-role.kql) | External guest invitation followed by directory role addition | `AuditLogs` | High | T1136.003; T1098.003 (potential) |
| [DE-070](detections/correlation/DE-070-rdp-fail-then-success.kql) | Windows remote interactive failures followed by success | `SecurityEvent` | High | T1110.001; T1021.001 (potential) |

**Status:** v0.2 expanded library — 70 draft detection candidates. Selected schemas were checked against Microsoft Learn; neither full syntax execution nor live Sentinel validation has been performed. Thresholds and severity are starting points, not universal defaults. MITRE mappings are contextual where indicated.

## Repository layout

```text
detections/
  identity/    # Entra sign-in and directory audit events
  cloud/       # Azure control-plane monitoring
  endpoint/    # Windows Security events
  network/     # Firewall CEF events
  email/       # Defender for Office 365 telemetry
  aws/         # AWS CloudTrail management activity
  correlation/ # Ordered event correlation across data sources
hunting/       # Investigation pivots
analytics-rules/ # Configuration and deployment guide
tests/         # Synthetic validation queries
docs/          # Data onboarding, tuning, triage and roadmap
```

## How to use

1. Ensure the relevant connector is configured and the required table contains events in the Sentinel workspace.
2. Open Logs and run a selected KQL query. Verify columns, event values and output before using it as a rule.
3. Follow the per-query comments for severity, scheduling, suggested entity mappings, false positives, investigation and expected tests.
4. Configure a scheduled rule using the [deployment guide](analytics-rules/README.md). Review overlap, ingestion latency and incident grouping.
5. Validate using [synthetic fixtures](tests/README.md), then perform authorized lab testing and document the results.

## Engineering principles

- Use explicit detection hypotheses and scoped data sources.
- Prefer observable evidence over assumptions; a successful operation does not itself establish malicious intent.
- Return an event timestamp and useful investigation entities.
- Baseline noisy activity, tune thresholds and measure coverage before production use.
- Use change control and analyst approval before response or containment actions.
- Keep personal labs and professional experience clearly distinguished.

## Further reading

- [Microsoft Sentinel scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview)
- [Create scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules)
- [Azure Monitor table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables-index)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)
- [Connector and table mapping](https://learn.microsoft.com/en-us/azure/sentinel/sentinel-tables-connectors-reference)
- [Expansion validation checklist](docs/validation-matrix.md)
- [Validation and tuning](docs/detection-lifecycle.md) · [Data prerequisites](docs/data-sources.md) · [Roadmap](docs/roadmap.md)

## Responsible use

Use only in authorized environments. No customer identifiers, production logs, proprietary code, secrets or real user records are included. Sample IPs and names in fixtures are reserved or fictional. Review any employer confidentiality and intellectual property obligations before adding work-derived material.
