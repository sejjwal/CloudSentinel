"""IAM configuration checks.

Checks use IAM metadata only. They never change IAM resources. A finding means
the configuration does not meet the baseline and needs review.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

from app.posture.base import (
    PostureAccumulator,
    actions_of,
    age_days,
    as_list,
    iso,
    is_public_principal,
    parse_datetime,
    policy_statements,
    wildcard_actions,
)

CATEGORY = "iam"

ACCESS_KEY_MAX_AGE_DAYS = 90
UNUSED_CREDENTIAL_DAYS = 45
PASSWORD_MIN_LENGTH = 14
PASSWORD_REUSE_MIN = 24
PASSWORD_MAX_AGE_DAYS = 90
ADMIN_MANAGED_POLICIES = {"AdministratorAccess"}

_ACCOUNT_ID = re.compile(r"(?<!\d)(\d{12})(?!\d)")


def _arn_name(arn: str) -> str:
    return arn.rsplit("/", 1)[-1]


def _wildcard_actions_for(document: Any) -> list[str]:
    return wildcard_actions(document)


def _permission_reasons(
    attached_policies: list[Any],
    inline_policies: dict[str, Any] | None,
    policy_documents: dict[str, Any],
) -> list[str]:
    """Explain why a principal has wildcard or full administrative permissions."""
    reasons: list[str] = []
    for arn in attached_policies:
        arn_text = str(arn)
        entry = policy_documents.get(arn_text)
        if isinstance(entry, dict):
            wildcard = _wildcard_actions_for(entry.get("document"))
            if wildcard:
                name = entry.get("name") or _arn_name(arn_text)
                reasons.append(
                    f"Customer managed policy '{name}' allows wildcard action(s): "
                    f"{', '.join(wildcard)}."
                )
        elif _arn_name(arn_text) in ADMIN_MANAGED_POLICIES:
            reasons.append(
                f"AWS managed policy '{_arn_name(arn_text)}' grants full administrative permissions."
            )
    for policy_name, document in (inline_policies or {}).items():
        wildcard = _wildcard_actions_for(document)
        if wildcard:
            reasons.append(
                f"Inline policy '{policy_name}' allows wildcard action(s): "
                f"{', '.join(wildcard)}."
            )
    return reasons


def _aws_account_from_principal(entry: Any) -> str | None:
    if not isinstance(entry, str):
        return None
    match = _ACCOUNT_ID.search(entry)
    return match.group(1) if match else None


def _trust_reasons(role: dict[str, Any], own_account_id: str | None) -> tuple[list[str], bool]:
    """Return (reasons, allows_any_principal) for risky role trust policies."""
    reasons: list[str] = []
    public = False
    for statement in policy_statements(role.get("trust_policy")):
        if statement.get("Effect") != "Allow":
            continue
        actions = [item.strip().lower() for item in actions_of(statement)]
        assumes_role = any(
            action in {"*", "sts:*", "sts:assumerole"} or action.endswith(":assumerole")
            for action in actions
        )
        if not assumes_role or statement.get("Condition"):
            continue
        principal = statement.get("Principal")
        if is_public_principal(principal):
            public = True
            reasons.append(
                'Trust policy allows any AWS principal (Principal "*") to assume the role '
                "without conditions."
            )
            continue
        if isinstance(principal, dict):
            for entry in as_list(principal.get("AWS")):
                account = _aws_account_from_principal(entry)
                if own_account_id and account and account != own_account_id:
                    reasons.append(
                        f"Trust policy allows external AWS account {account} to assume the role "
                        "without conditions."
                    )
    return reasons, public


def _password_policy_requirements(policy: dict[str, Any]) -> dict[str, bool]:
    return {
        f"Minimum password length is at least {PASSWORD_MIN_LENGTH} characters": int(
            policy.get("minimum_password_length") or 0
        )
        >= PASSWORD_MIN_LENGTH,
        "Uppercase letters are required": bool(policy.get("require_uppercase_characters")),
        "Lowercase letters are required": bool(policy.get("require_lowercase_characters")),
        "Numbers are required": bool(policy.get("require_numbers")),
        "Symbols are required": bool(policy.get("require_symbols")),
        f"Password reuse prevention is at least {PASSWORD_REUSE_MIN}": int(
            policy.get("password_reuse_prevention") or 0
        )
        >= PASSWORD_REUSE_MIN,
        f"Maximum password age is between 1 and {PASSWORD_MAX_AGE_DAYS} days": 0
        < int(policy.get("max_password_age") or 0)
        <= PASSWORD_MAX_AGE_DAYS,
    }


def _last_used_evidence(activity: dict[str, datetime | None]) -> dict[str, str | None]:
    return {label: iso(value) for label, value in activity.items()}


def analyze_iam(snapshot: dict[str, Any], *, now: datetime | None = None) -> PostureAccumulator:
    """Evaluate IAM checks against a read-only configuration snapshot."""
    acc = PostureAccumulator()
    account_id = str(snapshot.get("account_id") or "unknown-account")
    effective_now = (
        parse_datetime(now)
        or parse_datetime(snapshot.get("generated_at"))
        or datetime.now(timezone.utc)
    )
    policy_documents = snapshot.get("policies") or {}

    # IAM-001: root account MFA.
    if snapshot.get("root_mfa_enabled"):
        acc.pass_check()
    else:
        acc.fail(
            check_id="IAM-001",
            category=CATEGORY,
            title="Root account does not have MFA enabled",
            resource=account_id,
            resource_type="AWS account",
            severity="Critical",
            description=(
                "The root account can perform any action in the account and does not have "
                "multi-factor authentication enabled."
            ),
            evidence={"root_mfa_enabled": False},
            remediation=(
                "Enable a hardware MFA device for the root user in the IAM console. "
                "Use root credentials only for tasks that require root access."
            ),
        )

    # IAM-002: account password policy baseline.
    password_policy = snapshot.get("password_policy")
    if not isinstance(password_policy, dict):
        acc.fail(
            check_id="IAM-002",
            category=CATEGORY,
            title="No IAM account password policy is configured",
            resource=account_id,
            resource_type="AWS account",
            severity="High",
            description=(
                "The account uses the default IAM password policy, which does not require "
                "strong passwords or rotation."
            ),
            evidence={"password_policy": None},
            remediation=(
                "Set an IAM account password policy with a minimum length of 14 characters, "
                "all character types, reuse prevention of at least 24 and a maximum age of 90 days."
            ),
        )
    else:
        requirements = _password_policy_requirements(password_policy)
        failed = [label for label, ok in requirements.items() if not ok]
        if failed:
            acc.fail(
                check_id="IAM-002",
                category=CATEGORY,
                title="Account password policy does not meet the baseline",
                resource=account_id,
                resource_type="AWS account",
                severity="Medium",
                description=(
                    "The IAM account password policy does not meet one or more baseline "
                    "requirements."
                ),
                evidence={
                    "failed_requirements": failed,
                    "requirements": requirements,
                    "password_policy": password_policy,
                },
                remediation=(
                    "Update the IAM account password policy to meet every listed requirement "
                    "in the IAM console."
                ),
            )
        else:
            acc.pass_check()

    for user in snapshot.get("users") or []:
        name = str(user.get("name") or "unknown")
        arn = user.get("arn")
        console_access = bool(user.get("console_access"))
        mfa_enabled = bool(user.get("mfa_enabled"))
        keys = user.get("access_keys") or []
        active_keys = [
            key for key in keys if str(key.get("status") or "").lower() == "active"
        ]

        # IAM-003: console users must have MFA.
        if console_access:
            if mfa_enabled:
                acc.pass_check()
            else:
                acc.fail(
                    check_id="IAM-003",
                    category=CATEGORY,
                    title="Console user does not have MFA enabled",
                    resource=name,
                    resource_type="IAM user",
                    severity="High",
                    description=(
                        "This IAM user can sign in to the AWS console and does not have a "
                        "multi-factor authentication device."
                    ),
                    evidence={"arn": arn, "console_access": True, "mfa_enabled": False},
                    remediation=(
                        "Register an MFA device for the user and require MFA for console access."
                    ),
                )

        # IAM-004: active access keys rotate within 90 days.
        for key in active_keys:
            key_age = age_days(key.get("create_date"), effective_now)
            if key_age is None:
                continue
            if key_age <= ACCESS_KEY_MAX_AGE_DAYS:
                acc.pass_check()
            else:
                acc.fail(
                    check_id="IAM-004",
                    category=CATEGORY,
                    title="Active access key is older than 90 days",
                    resource=name,
                    resource_type="IAM user",
                    severity="Medium",
                    description=(
                        f"Access key {key.get('access_key_id')} is active and is "
                        f"{key_age} days old, which is more than {ACCESS_KEY_MAX_AGE_DAYS} days."
                    ),
                    evidence={
                        "arn": arn,
                        "access_key_id": key.get("access_key_id"),
                        "status": key.get("status"),
                        "create_date": key.get("create_date"),
                        "age_days": key_age,
                        "last_used_date": key.get("last_used_date"),
                        "threshold_days": ACCESS_KEY_MAX_AGE_DAYS,
                    },
                    remediation=(
                        "Create a replacement access key, update the workload to use it, then "
                        "deactivate and delete the old key."
                    ),
                )

        # IAM-005: at most one active access key per user.
        if len(active_keys) > 1:
            acc.fail(
                check_id="IAM-005",
                category=CATEGORY,
                title="User has more than one active access key",
                resource=name,
                resource_type="IAM user",
                severity="Medium",
                description=(
                    f"This user has {len(active_keys)} active access keys. Extra keys increase "
                    "the impact of a leaked credential."
                ),
                evidence={
                    "arn": arn,
                    "active_access_key_count": len(active_keys),
                    "access_key_ids": [key.get("access_key_id") for key in active_keys],
                },
                remediation=(
                    "Keep one active access key per user. Deactivate keys that are no longer "
                    "needed."
                ),
            )
        else:
            acc.pass_check()

        # CIS AWS Foundations Benchmark v2.0 control 1.12: unused for 45+ days.
        has_credentials = console_access or bool(active_keys)
        user_age = age_days(user.get("create_date"), effective_now)
        if has_credentials:
            activity: dict[str, datetime | None] = {}
            if console_access:
                activity["console_password"] = (
                    parse_datetime(user.get("password_last_used"))
                    or parse_datetime(user.get("create_date"))
                )
            for key in active_keys:
                activity[f"access_key:{key.get('access_key_id')}"] = (
                    parse_datetime(key.get("last_used_date"))
                    or parse_datetime(key.get("create_date"))
                )
            stale = [
                label
                for label, used_at in activity.items()
                if used_at is None
                or effective_now - used_at >= timedelta(days=UNUSED_CREDENTIAL_DAYS)
            ]
            if stale:
                acc.fail(
                    check_id="IAM-006",
                    category=CATEGORY,
                    title="Credentials have not been used for 45 days or more",
                    resource=name,
                    resource_type="IAM user",
                    severity="Medium",
                    description=(
                        "This user has credentials (a console password or an active access key) "
                        "and no recorded use in the last 45 days."
                    ),
                    evidence={
                        "arn": arn,
                        "user_age_days": user_age,
                        "threshold_days": UNUSED_CREDENTIAL_DAYS,
                        "last_used": _last_used_evidence(activity),
                        "stale_credentials": stale,
                    },
                    remediation=(
                        "Confirm that the user is still needed. If it is not, remove its "
                        "credentials and attach the user to a review process."
                    ),
                )
            else:
                acc.pass_check()

        # IAM-007: wildcard or full administrative permissions.
        reasons = _permission_reasons(
            user.get("attached_policies") or [],
            user.get("inline_policies"),
            policy_documents,
        )
        if reasons:
            acc.fail(
                check_id="IAM-007",
                category=CATEGORY,
                title="User has wildcard or full administrative permissions",
                resource=name,
                resource_type="IAM user",
                severity="High",
                description=(
                    "This user can perform all actions or wildcard actions on resources. "
                    "A leaked credential would give broad control of the account."
                ),
                evidence={
                    "arn": arn,
                    "reasons": reasons,
                    "attached_policies": list(user.get("attached_policies") or []),
                    "inline_policies": sorted((user.get("inline_policies") or {}).keys()),
                },
                remediation=(
                    "Replace administrative policies with least-privilege policies for the tasks "
                    "the user performs."
                ),
            )
        else:
            acc.pass_check()

    for role in snapshot.get("roles") or []:
        name = str(role.get("name") or "unknown")
        arn = role.get("arn")

        # IAM-007 (roles): wildcard or full administrative permissions.
        reasons = _permission_reasons(
            role.get("attached_policies") or [],
            role.get("inline_policies"),
            policy_documents,
        )
        if reasons:
            acc.fail(
                check_id="IAM-007",
                category=CATEGORY,
                title="Role has wildcard or full administrative permissions",
                resource=name,
                resource_type="IAM role",
                severity="High",
                description=(
                    "This role can perform all actions or wildcard actions on resources. "
                    "A compromised session would give broad control of the account."
                ),
                evidence={
                    "arn": arn,
                    "reasons": reasons,
                    "attached_policies": list(role.get("attached_policies") or []),
                    "inline_policies": sorted((role.get("inline_policies") or {}).keys()),
                },
                remediation=(
                    "Replace administrative policies with least-privilege policies for the tasks "
                    "the role performs."
                ),
            )
        else:
            acc.pass_check()

        # IAM-008: risky trust policies.
        trust_reasons, public = _trust_reasons(role, snapshot.get("account_id"))
        if trust_reasons:
            acc.fail(
                check_id="IAM-008",
                category=CATEGORY,
                title="Role trust policy allows risky assumption",
                resource=name,
                resource_type="IAM role",
                severity="High" if public else "Medium",
                description=(
                    "The role trust policy allows principals to assume the role without "
                    "conditions. Review whether this access is required."
                ),
                evidence={
                    "arn": arn,
                    "reasons": trust_reasons,
                    "trust_policy": role.get("trust_policy"),
                },
                remediation=(
                    "Restrict the trust policy to specific IAM principals in known accounts. "
                    "Add conditions such as aws:PrincipalArn or an external ID where supported."
                ),
            )
        else:
            acc.pass_check()

    acc.findings.sort(key=lambda item: (item.check_id, item.resource, item.title))
    return acc
