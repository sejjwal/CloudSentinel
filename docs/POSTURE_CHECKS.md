# CloudSentinel — Configuration Posture Checks (Phase 4)

Phase 4 adds read-only configuration analysis for IAM, S3 and CloudTrail.

- **Read-only:** collectors use read APIs only. No code path changes AWS resources.
- **Demo vs live:** demo mode analyzes labelled synthetic snapshots in `sample_data/`.
  Live mode calls AWS with the configured read-only credentials. The two sources are
  never mixed.
- **Findings are signals:** each finding explains the observed configuration, gives
  evidence and recommends a human remediation. Findings are not proof of compromise.
- **No secrets in output:** the IAM collector reads metadata only. It never reads or
  returns access key secrets or passwords.

## Endpoints

| Endpoint | Description |
| --- | --- |
| `GET /api/aws/iam` | IAM configuration findings |
| `GET /api/aws/s3` | S3 bucket configuration findings |
| `GET /api/aws/cloudtrail/configuration` | CloudTrail trail configuration findings |

Each endpoint returns:

```json
{
  "category": "iam",
  "mode": "demo",
  "is_demo": true,
  "account_id": "111122223333",
  "region": "us-east-1",
  "generated_at": "2026-12-20T14:00:00Z",
  "summary": {
    "checks_evaluated": 35,
    "checks_passed": 20,
    "checks_failed": 15,
    "by_severity": {"Critical": 1, "High": 8, "Medium": 6, "Low": 0, "Informational": 0}
  },
  "findings": [
    {
      "check_id": "IAM-001",
      "category": "iam",
      "title": "Root account does not have MFA enabled",
      "resource": "111122223333",
      "resource_type": "AWS account",
      "severity": "Critical",
      "description": "...",
      "evidence": {"root_mfa_enabled": false},
      "remediation": "..."
    }
  ]
}
```

`summary.checks_evaluated` counts every check applied to every resource. Checks that
cannot be evaluated are skipped and not counted. `findings` contains failed checks only.

Error mapping: live mode without credentials returns `503`. An AWS API failure returns
`502`.

## IAM checks

| ID | Check | Severity | Logic |
| --- | --- | --- | --- |
| IAM-001 | Root account MFA | Critical | `GetAccountSummary.AccountMFAEnabled` must be true |
| IAM-002 | Account password policy baseline | Medium (High when no policy exists) | Length >= 14, upper, lower, number, symbol, reuse prevention >= 24, max age 1-90 days |
| IAM-003 | Console user without MFA | High | User has a login profile and no MFA device |
| IAM-004 | Active access key older than 90 days | Medium | Age is measured from key `CreateDate` to the snapshot evaluation time |
| IAM-005 | More than one active access key | Medium | Count of keys with status `Active` > 1 |
| IAM-006 | Credentials unused for 45 days or more | Medium | CIS AWS Foundations Benchmark v2.0 control 1.12. User account is at least 45 days old, has a console password or active key, and no recorded use in the last 45 days |
| IAM-007 | Wildcard or full administrative permissions | High | Attached `AdministratorAccess`, or an attached/inline policy allowing `*` or `service:*` |
| IAM-008 | Risky role trust policy | High (public) / Medium (external account) | `sts:AssumeRole` Allow statement with no `Condition` and Principal `*` or an external AWS account |

Notes:

- IAM-006 uses `PasswordLastUsed` and `GetAccessKeyLastUsed`. When a live account has
  no recorded use, AWS returns no date. The check reports this as "no recorded use"
  and asks for a human review, not a conclusion that the credential is malicious.
- IAM-007 does not fetch AWS-managed policy documents. It recognizes
  `AdministratorAccess` by name and checks customer-managed and inline documents.
- Demo evaluation time is the snapshot's `generated_at` time. This keeps demo results
  deterministic. Live evaluation uses the collection time.
- Read APIs used: `GetAccountSummary`, `GetAccountPasswordPolicy`, `ListUsers`,
  `ListRoles`, `ListPolicies`, `ListAttachedUserPolicies`, `ListAttachedRolePolicies`,
  `ListUserPolicies`, `ListRolePolicies`, `GetUserPolicy`, `GetRolePolicy`,
  `GetPolicyVersion`, `ListAccessKeys`, `GetAccessKeyLastUsed`, `ListMFADevices`,
  `GetLoginProfile`, `GetRole`.

### Demo IAM result

`sample_data/iam_demo.json` has 6 users and 3 roles: 35 checks evaluated, 20 passed,
15 failed.

- IAM-001: 1 (root MFA disabled)
- IAM-002: 1 (password policy below baseline)
- IAM-003: 3 (cloud-ops, svc-backup, temp-admin)
- IAM-004: 3 (analyst-svc key, two ci-deployer keys)
- IAM-005: 1 (ci-deployer)
- IAM-006: 1 (svc-backup)
- IAM-007: 4 (analyst-svc, ci-deployer, temp-admin, ci-deployer-role)
- IAM-008: 1 (demo-cross-account-role trust policy allows any principal)

## S3 checks

| ID | Check | Severity | Logic |
| --- | --- | --- | --- |
| S3-001 | S3 Block Public Access fully enabled | High | All four bucket settings are true |
| S3-002 | Bucket ACL grants access to public groups | High | Any grant to `AllUsers` or `AuthenticatedUsers` |
| S3-003 | Bucket policy allows public access | Critical | Allow statement with public principal and no `Condition` |
| S3-004 | Default encryption enabled | Medium | At least one default encryption rule with an algorithm |
| S3-005 | Versioning enabled | Low | Versioning status is `Enabled` |
| S3-006 | Server access logging enabled | Medium | Bucket logging has a target bucket |

Notes:

- Deny statements and Allow statements with a `Condition` are not treated as public
  access.
- Read APIs used: `ListBuckets`, `GetBucketLocation`, `GetPublicAccessBlock`,
  `GetBucketPolicy`, `GetBucketAcl`, `GetBucketEncryption`, `GetBucketVersioning`,
  `GetBucketLogging`.

### Demo S3 result

`sample_data/s3_demo.json` has 4 buckets: 24 checks evaluated, 13 passed, 11 failed.

- `cloudsentinel-demo-public-bucket`: 6 failures (S3-001..S3-006)
- `cloudsentinel-demo-logs`: 0 failures (Deny statement with a TLS condition is not
  flagged)
- `cloudsentinel-demo-backups`: 4 failures (S3-001, S3-004, S3-005, S3-006)
- `cloudsentinel-demo-archive`: 1 failure (S3-006)

## CloudTrail checks

| ID | Check | Severity | Logic |
| --- | --- | --- | --- |
| CT-001 | Trail logging enabled | High | Trail exists and `IsLogging` is true. Reports one account-level finding when no trail exists |
| CT-002 | Multi-region trail | Medium | `IsMultiRegionTrail` is true |
| CT-003 | Log file validation | Medium | `LogFileValidationEnabled` is true |
| CT-004 | Trail S3 bucket server access logging | Medium | Trail bucket exists and has server access logging enabled |

Notes:

- CT-001 uses `DescribeTrails` and `GetTrailStatus`. CT-004 calls S3 `GetBucketLogging`
  for each trail bucket.
- Data event logging and CloudWatch Logs integration are not checked in Phase 4.
- Read APIs used: `DescribeTrails`, `GetTrailStatus`, S3 `GetBucketLogging`.

### Demo CloudTrail result

`sample_data/cloudtrail_config_demo.json` has 2 trails: 8 checks evaluated, 4 passed,
4 failed.

- `cloudsentinel-demo-trail`: 3 failures (CT-001, CT-002, CT-003)
- `cloudsentinel-org-trail`: 1 failure (CT-004)

## Required live AWS permissions (read-only)

The IAM identity used in live mode needs only these read actions:

- IAM: `iam:GetAccountSummary`, `iam:GetAccountPasswordPolicy`, `iam:ListUsers`,
  `iam:ListRoles`, `iam:ListPolicies`, `iam:ListAttachedUserPolicies`,
  `iam:ListAttachedRolePolicies`, `iam:ListUserPolicies`, `iam:ListRolePolicies`,
  `iam:GetUserPolicy`, `iam:GetRolePolicy`, `iam:GetPolicyVersion`,
  `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`, `iam:ListMFADevices`,
  `iam:GetLoginProfile`, `iam:GetRole`
- S3: `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketPublicAccessBlock`,
  `s3:GetBucketPolicy`, `s3:GetBucketAcl`, `s3:GetEncryptionConfiguration`,
  `s3:GetBucketVersioning`, `s3:GetBucketLogging`
- CloudTrail: `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`
- STS: `sts:GetCallerIdentity`

## Tests

- `backend/tests/test_posture_analyzers.py`: analyzer logic and demo expectations
  (pass, fail, threshold, trust policy, conditional policy cases).
- `backend/tests/test_posture_collectors.py`: Moto-backed collectors, Moto-backed
  live-mode service, and demo/live isolation.
- `backend/tests/test_posture_api.py`: endpoint responses and error mapping.

Moto does not implement every API detail: tests create real Moto IAM/S3/CloudTrail
resources, then feed the collected snapshots through the same analyzers used in live
mode.
