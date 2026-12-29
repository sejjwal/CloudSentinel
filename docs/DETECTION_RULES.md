# CloudSentinel Detection Rules

All rules are deterministic heuristics over normalised CloudTrail events and GuardDuty
findings. A match means **suspicious, requires investigation**. It is not proof of malicious
activity, and heuristic risk scores are not statistically validated probabilities.

## Rules

| Rule | Name | Telemetry | Default severity | Logic |
| --- | --- | --- | --- | --- |
| RULE-001 | Root Account Activity | CloudTrail | High | Any event whose principal type is `Root` or whose ARN ends in `:root`. |
| RULE-002 | Repeated Authentication Failures | CloudTrail | High | Failed `ConsoleLogin` events grouped by principal + source IP. One match per cluster that reaches the threshold inside the window (default: 5 failures in 10 minutes). Frequency = cluster size. |
| RULE-003 | IAM Policy Modification | CloudTrail | High | Successful `AttachUserPolicy`, `AttachRolePolicy`, `PutUserPolicy`, `PutRolePolicy`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`. |
| RULE-004 | Security Group Modification | CloudTrail | High | Successful `AuthorizeSecurityGroupIngress` or `ModifySecurityGroupRules` with `0.0.0.0/0` or `::/0`. Critical when a commonly attacked port or all protocols are exposed. |
| RULE-005 | CloudTrail Configuration Changes | CloudTrail | High | Successful `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `PutInsightSelectors`. Critical for `StopLogging` and `DeleteTrail`. |
| RULE-006 | Unusual API Activity | CloudTrail | Medium | A principal with at least 3 events normally uses one external source IP; an event from a different external IP seen at most once is flagged. No statistical model is used. |
| RULE-007 | Public S3 Exposure | CloudTrail | High | Successful `PutBucketAcl` with a public ACL or public grantee, `PutBucketPolicy` with `Principal: "*"` and Allow, or `DeletePublicAccessBlock`. |
| RULE-008 | GuardDuty High-Severity Findings | GuardDuty | High | `ACTIVE` findings with numeric severity >= 7.0. Critical when severity >= 9.0. |
| RULE-009 | Access Key Creation | CloudTrail | Medium | Successful `CreateAccessKey`. Records target user and access key ID, never secret key material. |
| RULE-010 | IAM Privilege Escalation Indicators | CloudTrail | High | Successful IAM changes that attach `AdministratorAccess`, grant wildcard admin (`Action` on `Resource "*"`), include privilege escalation actions, allow `Principal "*"` in a trust policy, or grant permissions to a user created by the same principal within 15 minutes. Critical for admin/wildcard grants. |

Configurable thresholds (environment variables, prefix `CLOUDSENTINEL_`):

- `DETECTION_AUTH_FAILURE_THRESHOLD` (default 5)
- `DETECTION_AUTH_FAILURE_WINDOW_MINUTES` (default 10)
- `DETECTION_UNUSUAL_MIN_PRINCIPAL_EVENTS` (default 3)
- `DETECTION_UNUSUAL_MAX_IP_OCCURRENCES` (default 1)
- `DETECTION_NEW_USER_GRANT_WINDOW_MINUTES` (default 15)

## Detection output

Every alert stores: rule ID, title, description, detection reason, severity, risk score and
scoring factors, confidence, source event or GuardDuty finding, detection timestamp, affected
resource, investigation steps, and a status history entry. Demo alerts carry `is_demo=true`.

## Risk scoring formula (version 1.0)

```
raw = severity_base[severity]
    + sensitivity_points[resource_sensitivity]
    + exposure_points[exposure]
    + round((clamp(confidence, 0, 1) - 0.5) * confidence_weight)
    + frequency_points[frequency]

score = clamp(raw, 0, 100)
final_severity = first band whose minimum <= score
```

Weights (defined in `backend/app/detections/risk.py`):

| Component | Values |
| --- | --- |
| Severity base | Critical 90, High 70, Medium 50, Low 30, Informational 10 |
| Resource sensitivity | low 0, medium 3, high 6, critical 10 |
| Exposure | none 0, internal 2, authenticated 4, public 10 |
| Confidence | weight 20; adjustment from -10 (confidence 0.0) to +10 (confidence 1.0) |
| Event frequency | 1: 0, 2-4: +3, 5-9: +6, 10+: +10 |
| Severity bands | Critical >= 95, High >= 75, Medium >= 50, Low >= 25, Informational < 25 |

Example: High + medium sensitivity + public exposure + confidence 0.75 + frequency 5 =
70 + 3 + 10 + 5 + 6 = **94 (High)**.

The model is configurable through `ScoringConfig`. It is designed for consistent triage
ordering and explainability, not for claiming a probability of compromise.

## Idempotency

Each alert has a unique key: `<rule_id>:event:<cloud_event.id>` or
`<rule_id>:finding:<guardduty_finding.id>`. Running detections again creates no duplicate
alerts.

## Demo dataset results (23 CloudTrail events, 6 GuardDuty findings)

| Rule | Matches |
| --- | --- |
| RULE-001 | 2 |
| RULE-002 | 1 |
| RULE-003 | 5 |
| RULE-004 | 1 |
| RULE-005 | 2 |
| RULE-006 | 2 |
| RULE-007 | 2 |
| RULE-008 | 3 |
| RULE-009 | 2 |
| RULE-010 | 6 |
| **Total** | **26** |
