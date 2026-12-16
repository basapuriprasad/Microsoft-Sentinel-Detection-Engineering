# Validation matrix — v0.2

All 70 detections are draft candidates. No live results are claimed. The original two synthetic fixtures cover the aggregation logic of DE-001 and DE-008 only. Each detection header contains its own positive/negative validation guidance, false positives and investigation steps.

For each rule, record schema check, positive and negative tests, latency/boundary behavior, duplicate results, query cost, and analyst review before enabling. For long correlation rules, the rule lookback is one hour (or one day for email post-delivery); the recent-event filter reduces overlap but may miss delayed telemetry. Measure delays and tune it in the lab. 

| ID | Expected validation (see KQL header) | Live status |
|---|---|---|
| DE-001 | Positive/negative scenario in original rule header | Pending |
| DE-002 | Positive/negative scenario in original rule header | Pending |
| DE-003 | Positive/negative scenario in original rule header | Pending |
| DE-004 | Positive/negative scenario in original rule header | Pending |
| DE-005 | Positive/negative scenario in original rule header | Pending |
| DE-006 | Positive/negative scenario in original rule header | Pending |
| DE-007 | Positive/negative scenario in original rule header | Pending |
| DE-008 | Positive/negative scenario in original rule header | Pending |
| DE-009 | Positive/negative scenario in original rule header | Pending |
| [DE-010](../detections/identity/DE-010-repeated-user-failures.kql) | Repeated invalid credentials against one account — positive and negative scenarios in header | Pending |
| [DE-011](../detections/identity/DE-011-distributed-user-failures.kql) | Distributed invalid-credential attempts against one account — positive and negative scenarios in header | Pending |
| [DE-012](../detections/identity/DE-012-mfa-denials.kql) | Repeated MFA denials or authentication failures — positive and negative scenarios in header | Pending |
| [DE-013](../detections/identity/DE-013-high-risk-success.kql) | Successful sign-in with high sign-in risk — positive and negative scenarios in header | Pending |
| [DE-014](../detections/identity/DE-014-ca-block-burst.kql) | Repeated Conditional Access blocked sign-ins — positive and negative scenarios in header | Pending |
| [DE-015](../detections/identity/DE-015-multiple-countries.kql) | Successful sign-ins from multiple countries in one hour — positive and negative scenarios in header | Pending |
| [DE-016](../detections/identity/DE-016-authentication-method-change.kql) | Authentication method registration or change — positive and negative scenarios in header | Pending |
| [DE-017](../detections/identity/DE-017-application-consent.kql) | Application consent granted — positive and negative scenarios in header | Pending |
| [DE-018](../detections/identity/DE-018-service-principal-credential.kql) | Application or service principal credential change — positive and negative scenarios in header | Pending |
| [DE-019](../detections/identity/DE-019-conditional-access-change.kql) | Conditional Access policy added, updated or deleted — positive and negative scenarios in header | Pending |
| [DE-020](../detections/identity/DE-020-account-enabled.kql) | Directory user account enabled — positive and negative scenarios in header | Pending |
| [DE-021](../detections/identity/DE-021-password-reset.kql) | Administrative or self-service password reset — positive and negative scenarios in header | Pending |
| [DE-022](../detections/cloud/DE-022-vm-write.kql) | Successful virtual machine resource write — positive and negative scenarios in header | Pending |
| [DE-023](../detections/cloud/DE-023-nsg-rule-write.kql) | Successful network security group rule write or deletion — positive and negative scenarios in header | Pending |
| [DE-024](../detections/cloud/DE-024-firewall-change.kql) | Azure Firewall or firewall policy modification — positive and negative scenarios in header | Pending |
| [DE-025](../detections/cloud/DE-025-diagnostic-settings-delete.kql) | Azure diagnostic settings removed — positive and negative scenarios in header | Pending |
| [DE-026](../detections/cloud/DE-026-sentinel-rule-delete.kql) | Sentinel analytics rule deletion — positive and negative scenarios in header | Pending |
| [DE-027](../detections/cloud/DE-027-key-vault-access-policy-write.kql) | Key Vault access policy modification — positive and negative scenarios in header | Pending |
| [DE-028](../detections/cloud/DE-028-storage-account-write.kql) | Storage account configuration write — positive and negative scenarios in header | Pending |
| [DE-029](../detections/cloud/DE-029-vm-extension-write.kql) | Virtual machine extension installation or update — positive and negative scenarios in header | Pending |
| [DE-030](../detections/network/DE-030-denied-connection-burst.kql) | Palo Alto repeated denied connections to one destination — positive and negative scenarios in header | Pending |
| [DE-031](../detections/network/DE-031-horizontal-scan.kql) | Palo Alto one source contacting many hosts on one port — positive and negative scenarios in header | Pending |
| [DE-032](../detections/network/DE-032-outbound-volume.kql) | Palo Alto high outbound byte volume to public IP — positive and negative scenarios in header | Pending |
| [DE-033](../detections/network/DE-033-outbound-admin-ports.kql) | Palo Alto permitted outbound remote administration traffic — positive and negative scenarios in header | Pending |
| [DE-034](../detections/network/DE-034-inbound-admin-ports.kql) | Palo Alto permitted inbound remote administration traffic — positive and negative scenarios in header | Pending |
| [DE-035](../detections/network/DE-035-rare-egress-port.kql) | Palo Alto repeated allowed high-port egress — positive and negative scenarios in header | Pending |
| [DE-036](../detections/network/DE-036-threat-log-allowed.kql) | Palo Alto threat-classified event with allowed action — positive and negative scenarios in header | Pending |
| [DE-037](../detections/network/DE-037-many-public-destinations.kql) | Palo Alto broad outbound destination fan-out — positive and negative scenarios in header | Pending |
| [DE-038](../detections/network/DE-038-denied-then-allowed.kql) | Palo Alto denied connections followed by allowed connection — positive and negative scenarios in header | Pending |
| [DE-039](../detections/endpoint/DE-039-local-account-created.kql) | Windows user account created — positive and negative scenarios in header | Pending |
| [DE-040](../detections/endpoint/DE-040-security-group-member-added.kql) | Windows security-enabled group membership addition — positive and negative scenarios in header | Pending |
| [DE-041](../detections/endpoint/DE-041-audit-policy-change.kql) | Windows audit policy changed — positive and negative scenarios in header | Pending |
| [DE-042](../detections/endpoint/DE-042-scheduled-task-created.kql) | Windows scheduled task created — positive and negative scenarios in header | Pending |
| [DE-043](../detections/endpoint/DE-043-service-installed.kql) | Windows service installation audit event — positive and negative scenarios in header | Pending |
| [DE-044](../detections/endpoint/DE-044-explicit-credentials.kql) | Windows explicit credential use — positive and negative scenarios in header | Pending |
| [DE-045](../detections/endpoint/DE-045-office-spawns-shell.kql) | Office application starts a command shell — positive and negative scenarios in header | Pending |
| [DE-046](../detections/endpoint/DE-046-powershell-encoded-argument.kql) | PowerShell process with encoded command argument — positive and negative scenarios in header | Pending |
| [DE-047](../detections/email/DE-047-delivered-malware.kql) | Malware verdict on delivered email — positive and negative scenarios in header | Pending |
| [DE-048](../detections/email/DE-048-phish-campaign.kql) | Phishing verdict campaign targeting multiple recipients — positive and negative scenarios in header | Pending |
| [DE-049](../detections/email/DE-049-first-contact-phish.kql) | First-contact inbound phishing verdict — positive and negative scenarios in header | Pending |
| [DE-050](../detections/email/DE-050-impersonation-policy.kql) | Anti-phishing impersonation policy match — positive and negative scenarios in header | Pending |
| [DE-051](../detections/email/DE-051-outbound-recipient-burst.kql) | Outbound sender with unusually broad recipient fan-out — positive and negative scenarios in header | Pending |
| [DE-052](../detections/email/DE-052-delivered-authentication-failure.kql) | Delivered inbound message with failed DMARC verdict — positive and negative scenarios in header | Pending |
| [DE-053](../detections/email/DE-053-malicious-url-clickthrough.kql) | Threat-classified Safe Links click-through — positive and negative scenarios in header | Pending |
| [DE-054](../detections/email/DE-054-malicious-attachment-verdict.kql) | Malicious attachment verdict in email telemetry — positive and negative scenarios in header | Pending |
| [DE-055](../detections/email/DE-055-post-delivery-phish-remediation.kql) | Post-delivery action on phishing-classified email — positive and negative scenarios in header | Pending |
| [DE-056](../detections/aws/DE-056-root-management-use.kql) | AWS root principal management activity — positive and negative scenarios in header | Pending |
| [DE-057](../detections/aws/DE-057-iam-user-created.kql) | AWS IAM user creation — positive and negative scenarios in header | Pending |
| [DE-058](../detections/aws/DE-058-access-key-created.kql) | AWS IAM access key creation — positive and negative scenarios in header | Pending |
| [DE-059](../detections/aws/DE-059-iam-policy-grant.kql) | AWS IAM managed or inline policy grant — positive and negative scenarios in header | Pending |
| [DE-060](../detections/aws/DE-060-cloudtrail-logging-disabled.kql) | AWS CloudTrail logging stop or trail deletion — positive and negative scenarios in header | Pending |
| [DE-061](../detections/aws/DE-061-security-group-ingress.kql) | AWS security group ingress authorization or modification — positive and negative scenarios in header | Pending |
| [DE-062](../detections/aws/DE-062-s3-public-block-change.kql) | AWS S3 public access block configuration change — positive and negative scenarios in header | Pending |
| [DE-063](../detections/aws/DE-063-kms-key-disable.kql) | AWS KMS key disabled or scheduled for deletion — positive and negative scenarios in header | Pending |
| [DE-064](../detections/aws/DE-064-guardduty-detector-change.kql) | AWS GuardDuty detector update or deletion — positive and negative scenarios in header | Pending |
| [DE-065](../detections/aws/DE-065-api-denial-burst.kql) | AWS principal with repeated authorization failures — positive and negative scenarios in header | Pending |
| [DE-066](../detections/correlation/DE-066-password-failures-then-success.kql) | Entra repeated invalid credentials followed by success — positive and negative scenarios in header | Pending |
| [DE-067](../detections/correlation/DE-067-risky-signin-then-rbac.kql) | High-risk successful sign-in followed by Azure RBAC write — positive and negative scenarios in header | Pending |
| [DE-068](../detections/correlation/DE-068-phish-click-then-risky-signin.kql) | Threat-classified click-through followed by high-risk sign-in — positive and negative scenarios in header | Pending |
| [DE-069](../detections/correlation/DE-069-guest-then-directory-role.kql) | External guest invitation followed by directory role addition — positive and negative scenarios in header | Pending |
| [DE-070](../detections/correlation/DE-070-rdp-fail-then-success.kql) | Windows remote interactive failures followed by success — positive and negative scenarios in header | Pending |

For each executed test record UTC date, sanitized input, expected and actual row count, rule version, workspace type, outcome and reviewer. Do not publish real customer data.
