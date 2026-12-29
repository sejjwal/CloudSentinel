"""Read-only IAM configuration snapshot collector.

Only read APIs are used: get_account_summary, get_account_password_policy,
list_users, list_roles, list_policies, list_*_policies, list_access_keys,
list_mfa_devices, get_login_profile, get_policy_version, get_*_policy and
get_access_key_last_used. Nothing in IAM is modified.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from botocore.exceptions import ClientError

from app.aws.client import get_aws_client


def _iso(value: Any) -> str | None:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if value in (None, ""):
        return None
    return str(value)


def _code(exc: ClientError) -> str:
    return str((exc.response or {}).get("Error", {}).get("Code", "Unknown"))


def decode_policy_document(document: Any) -> dict[str, Any]:
    """Decode an IAM policy document (URL-encoded JSON or dict) into a dict."""
    if isinstance(document, dict):
        return document
    if not isinstance(document, str):
        return {}
    try:
        parsed = json.loads(unquote(document))
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _paged(api: Any, operation: str, key: str, **kwargs: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params = dict(kwargs)
        if marker:
            params["Marker"] = marker
        response = getattr(api, operation)(**params)
        items.extend(response.get(key, []))
        if not response.get("IsTruncated"):
            break
        marker = response.get("Marker")
        if not marker:
            break
    return items


def _has_login_profile(api: Any, user_name: str) -> bool:
    try:
        api.get_login_profile(UserName=user_name)
        return True
    except ClientError as exc:
        if _code(exc) == "NoSuchEntity":
            return False
        raise


def _access_keys(api: Any, user_name: str) -> list[dict[str, Any]]:
    keys = _paged(api, "list_access_keys", "AccessKeyMetadata", UserName=user_name)
    result: list[dict[str, Any]] = []
    for key in keys:
        last_used_date: Any = None
        last_used_service: Any = None
        try:
            usage = api.get_access_key_last_used(AccessKeyId=key["AccessKeyId"]).get(
                "AccessKeyLastUsed", {}
            )
            last_used_date = usage.get("LastUsedDate")
            service = usage.get("ServiceName")
            if service and service != "N/A":
                last_used_service = service
        except ClientError as exc:
            if _code(exc) not in {"AccessDenied", "AccessDeniedException", "NoSuchEntity"}:
                raise
        result.append(
            {
                "access_key_id": key.get("AccessKeyId"),
                "status": key.get("Status"),
                "create_date": _iso(key.get("CreateDate")),
                "last_used_date": _iso(last_used_date),
                "last_used_service": last_used_service,
            }
        )
    return result


def _user_inline_policies(api: Any, user_name: str) -> dict[str, dict[str, Any]]:
    names = _paged(api, "list_user_policies", "PolicyNames", UserName=user_name)
    documents: dict[str, dict[str, Any]] = {}
    for policy_name in names:
        response = api.get_user_policy(UserName=user_name, PolicyName=policy_name)
        documents[policy_name] = decode_policy_document(response.get("PolicyDocument"))
    return documents


def _role_inline_policies(api: Any, role_name: str) -> dict[str, dict[str, Any]]:
    names = _paged(api, "list_role_policies", "PolicyNames", RoleName=role_name)
    documents: dict[str, dict[str, Any]] = {}
    for policy_name in names:
        response = api.get_role_policy(RoleName=role_name, PolicyName=policy_name)
        documents[policy_name] = decode_policy_document(response.get("PolicyDocument"))
    return documents


def _customer_policy_documents(api: Any) -> dict[str, dict[str, Any]]:
    documents: dict[str, dict[str, Any]] = {}
    policies = _paged(api, "list_policies", "Policies", Scope="Local", OnlyAttached=True)
    for policy in policies:
        arn = policy.get("Arn")
        version_id = policy.get("DefaultVersionId")
        if not arn or not version_id:
            continue
        response = api.get_policy_version(PolicyArn=arn, VersionId=version_id)
        document = decode_policy_document(
            (response.get("PolicyVersion") or {}).get("Document")
        )
        documents[arn] = {
            "name": policy.get("PolicyName"),
            "arn": arn,
            "document": document,
        }
    return documents


def _password_policy(api: Any) -> dict[str, Any] | None:
    try:
        raw = api.get_account_password_policy().get("PasswordPolicy")
    except ClientError as exc:
        if _code(exc) == "NoSuchEntity":
            return None
        raise
    if not raw:
        return None
    return {
        "minimum_password_length": raw.get("MinimumPasswordLength", 0),
        "require_symbols": bool(raw.get("RequireSymbols", False)),
        "require_numbers": bool(raw.get("RequireNumbers", False)),
        "require_uppercase_characters": bool(raw.get("RequireUppercaseCharacters", False)),
        "require_lowercase_characters": bool(raw.get("RequireLowercaseCharacters", False)),
        "allow_users_to_change_password": bool(raw.get("AllowUsersToChangePassword", False)),
        "expire_passwords": bool(raw.get("ExpirePasswords", False)),
        "password_reuse_prevention": raw.get("PasswordReusePrevention", 0),
        "max_password_age": raw.get("MaxPasswordAge", 0),
    }


def fetch_iam_snapshot(
    *, client: Any | None = None, now: datetime | None = None
) -> dict[str, Any]:
    """Return a read-only snapshot of IAM configuration for the account."""
    api = client or get_aws_client("iam")
    generated_at = now or datetime.now(timezone.utc)

    summary = api.get_account_summary().get("SummaryMap", {})
    root_mfa_enabled = bool(summary.get("AccountMFAEnabled"))

    users: list[dict[str, Any]] = []
    for raw in _paged(api, "list_users", "Users"):
        name = raw["UserName"]
        attached = _paged(api, "list_attached_user_policies", "AttachedPolicies", UserName=name)
        mfa_devices = _paged(api, "list_mfa_devices", "MFADevices", UserName=name)
        users.append(
            {
                "name": name,
                "arn": raw.get("Arn"),
                "user_id": raw.get("UserId"),
                "create_date": _iso(raw.get("CreateDate")),
                "password_last_used": _iso(raw.get("PasswordLastUsed")),
                "console_access": _has_login_profile(api, name),
                "mfa_enabled": len(mfa_devices) > 0,
                "attached_policies": [
                    policy.get("PolicyArn")
                    for policy in attached
                    if policy.get("PolicyArn")
                ],
                "inline_policies": _user_inline_policies(api, name),
                "access_keys": _access_keys(api, name),
            }
        )

    roles: list[dict[str, Any]] = []
    for raw in _paged(api, "list_roles", "Roles"):
        name = raw["RoleName"]
        trust_document = raw.get("AssumeRolePolicyDocument")
        if trust_document is None:
            detail = api.get_role(RoleName=name).get("Role", {})
            trust_document = detail.get("AssumeRolePolicyDocument")
        attached = _paged(api, "list_attached_role_policies", "AttachedPolicies", RoleName=name)
        roles.append(
            {
                "name": name,
                "arn": raw.get("Arn"),
                "role_id": raw.get("RoleId"),
                "create_date": _iso(raw.get("CreateDate")),
                "trust_policy": decode_policy_document(trust_document),
                "attached_policies": [
                    policy.get("PolicyArn")
                    for policy in attached
                    if policy.get("PolicyArn")
                ],
                "inline_policies": _role_inline_policies(api, name),
            }
        )

    return {
        "account_id": None,
        "region": getattr(getattr(api, "meta", None), "region_name", None),
        "generated_at": _iso(generated_at),
        "root_mfa_enabled": root_mfa_enabled,
        "password_policy": _password_policy(api),
        "policies": _customer_policy_documents(api),
        "users": users,
        "roles": roles,
    }
