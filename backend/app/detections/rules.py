"""The ten CloudSentinel detection rules.

Rules are deterministic heuristics over normalised telemetry. A match means
"suspicious, requires investigation", never proof of malicious activity.
"""

from __future__ import annotations

import ipaddress
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import unquote

from app.detections.base import BaseRule, DetectionContext, RuleMatch
from app.models.telemetry import CloudEvent

CAVEAT = "This heuristic does not prove malicious activity. Analyst investigation is required."

SENSITIVE_PORTS = {22, 3389, 1433, 1521, 3306, 5432, 6379, 9200, 27017}
PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}
PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}
IAM_POLICY_EVENTS = {
    "AttachUserPolicy",
    "AttachRolePolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
}
CLOUDTRAIL_SENSITIVE_EVENTS = {"StopLogging", "DeleteTrail"}
CLOUDTRAIL_CHANGE_EVENTS = CLOUDTRAIL_SENSITIVE_EVENTS | {
    "UpdateTrail",
    "PutEventSelectors",
    "PutInsightSelectors",
}
ESCALATION_ACTIONS = {
    "iam:createaccesskey",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:updateassumerolepolicy",
    "iam:addusertogroup",
    "iam:passrole",
    "sts:assumerole",
}
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


# --------------------------------------------------------------------------- helpers


def _params(event: CloudEvent) -> dict[str, Any]:
    return event.request_parameters if isinstance(event.request_parameters, dict) else {}


def _param(params: Any, *names: str) -> Any:
    if not isinstance(params, dict):
        return None
    lowered = {str(key).lower(): value for key, value in params.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def _actor(event: CloudEvent) -> str:
    return event.principal_arn or event.principal_name or event.principal_type or "unknown principal"


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _parse_policy_document(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.lower().startswith("%7b"):
        text = unquote(text)
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _statements(document: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not document:
        return []
    return [item for item in _as_list(document.get("Statement")) if isinstance(item, dict)]


def _is_allow(statement: dict[str, Any]) -> bool:
    return str(statement.get("Effect", "")).lower() == "allow"


def _statement_actions(statement: dict[str, Any]) -> list[str]:
    return [item for item in _as_list(statement.get("Action")) if isinstance(item, str)]


def _allows_wildcard_admin(statements: list[dict[str, Any]]) -> bool:
    for statement in statements:
        if not _is_allow(statement):
            continue
        actions = [item.lower() for item in _statement_actions(statement)]
        resources = [item for item in _as_list(statement.get("Resource")) if isinstance(item, str)]
        wildcard_action = any(item in {"*", "iam:*", "*:*"} for item in actions)
        wildcard_resource = any(item == "*" for item in resources)
        if wildcard_action and wildcard_resource:
            return True
    return False


def _escalation_actions_in(statements: list[dict[str, Any]]) -> list[str]:
    found: set[str] = set()
    for statement in statements:
        if not _is_allow(statement):
            continue
        for action in _statement_actions(statement):
            if action.lower() in ESCALATION_ACTIONS:
                found.add(action.lower())
    return sorted(found)


def _allows_any_principal(statements: list[dict[str, Any]]) -> bool:
    for statement in statements:
        if not _is_allow(statement):
            continue
        principal = statement.get("Principal")
        if principal == "*":
            return True
        if isinstance(principal, dict):
            for value in _as_list(principal.get("AWS")):
                if isinstance(value, str) and value.strip() == "*":
                    return True
    return False


def _iter_values(value: Any, keys: set[str]):
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in keys:
                yield item
            yield from _iter_values(item, keys)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_values(item, keys)


def _is_external_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if (
        address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address.is_multicast
    ):
        return False
    if isinstance(address, ipaddress.IPv4Address) and any(
        address in network for network in PRIVATE_NETWORKS
    ):
        return False
    return True


def _iam_target(event: CloudEvent) -> tuple[str | None, str]:
    params = _params(event)
    user = _param(params, "userName")
    role = _param(params, "roleName")
    policy_arn = _param(params, "policyArn")
    policy_name = _param(params, "policyName")
    resource: str | None = None
    if isinstance(user, str) and user:
        resource = f"user/{user}"
    elif isinstance(role, str) and role:
        resource = f"role/{role}"
    elif isinstance(policy_arn, str) and policy_arn:
        resource = policy_arn
    elif isinstance(policy_name, str) and policy_name:
        resource = f"policy/{policy_name}"
    detail = str(policy_arn or policy_name or user or role or "unknown target")
    return resource, detail


# --------------------------------------------------------------------------- rules


class RootAccountActivityRule(BaseRule):
    rule_id = "RULE-001"
    name = "Root Account Activity"
    description = "Detects AWS API activity performed by the root user identity."
    category = "identity"
    default_severity = "High"

    def evaluate(self, ctx: DetectionContext) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for event in ctx.events():
            is_root = event.principal_type == "Root" or (event.principal_arn or "").endswith(":root")
            if not is_root:
                continue
            exposure = "public" if _is_external_ip(event.source_ip) else "internal"
            matches.append(
                RuleMatch(
                    rule_id=self.rule_id,
                    event=event,
                    finding=None,
                    severity="High",
                    title=f"Root account activity: {event.event_name}"[:250],
                    description=(
                        f"The AWS root identity performed {event.event_name} from "
                        f"{event.source_ip or 'an unknown source'} in "
                        f"{event.aws_region or 'an unknown region'}."
                    ),
                    detection_reason=(
                        "The CloudTrail event principal is the AWS root identity "
                        "(principal type Root or ARN ending in ':root')."
                    ),
                    affected_resource=event.principal_arn or "arn:aws:iam::root",
                    investigation_steps=[
                        "Confirm whether the root user action was planned and approved.",
                        "Check the source IP address, user agent and time against change records.",
                        "If not approved, begin root credential compromise procedures and rotate credentials.",
                        "Review other root activity and IAM changes in the same time window.",
                    ],
                    confidence=0.9,
                    sensitivity="critical",
                    exposure=exposure,
                )
            )
        return matches


class RepeatedAuthenticationFailuresRule(BaseRule):
    rule_id = "RULE-002"
    name = "Repeated Authentication Failures"
    description = (
        "Detects repeated failed ConsoleLogin attempts by one principal or source IP "
        "inside a configurable time window."
    )
    category = "authentication"
    default_severity = "High"

    def evaluate(self, ctx: DetectionContext) -> list[RuleMatch]:
        window = timedelta(minutes=max(1, ctx.auth_failure_window_minutes))
        threshold = max(2, ctx.auth_failure_threshold)
        groups: dict[tuple[str, str], list[CloudEvent]] = defaultdict(list)
        for event in ctx.events():
            if event.event_name != "ConsoleLogin" or event.success is not False:
                continue
            principal = event.principal_arn or event.principal_name or "unknown principal"
            groups[(principal, event.source_ip or "unknown IP")].append(event)

        matches: list[RuleMatch] = []
        for (principal, source_ip), group in groups.items():
            group.sort(key=lambda item: (item.event_time, item.id or 0))
            index = 0
            while index < len(group):
                start = group[index].event_time
                end = index
                while end + 1 < len(group) and group[end + 1].event_time - start <= window:
                    end += 1
                cluster = group[index : end + 1]
                if len(cluster) >= threshold:
                    last = cluster[-1]
                    display = last.principal_name or principal
                    matches.append(
                        RuleMatch(
                            rule_id=self.rule_id,
                            event=last,
                            finding=None,
                            severity="High",
                            title=f"Repeated authentication failures for {display}"[:250],
                            description=(
                                f"{len(cluster)} failed ConsoleLogin attempts were made by {display} "
                                f"from {source_ip} within {ctx.auth_failure_window_minutes} minutes."
                            ),
                            detection_reason=(
                                f"{len(cluster)} failed ConsoleLogin events for the same principal and "
                                f"source IP occurred within a {window} window (threshold: {threshold})."
                            ),
                            affected_resource=principal,
                            investigation_steps=[
                                "Confirm whether the failed logins came from a known user or service.",
                                "Check whether a successful login followed the failures.",
                                "Review source IP reputation and other activity from that IP.",
                                "Consider password reset and MFA enforcement if the activity is unexpected.",
                            ],
                            confidence=0.75,
                            sensitivity="medium",
                            exposure="public",
                            frequency=len(cluster),
                        )
                    )
                index = end + 1
        return matches


class IamPolicyModificationRule(BaseRule):
    rule_id = "RULE-003"
    name = "IAM Policy Modification"
    description = (
        "Detects successful IAM policy attachment, inline policy changes and policy "
        "version creation events."
    )
    category = "identity"
    default_severity = "High"

    def evaluate(self, ctx: DetectionContext) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for event in ctx.events():
            if event.aws_service != "iam" or event.event_name not in IAM_POLICY_EVENTS:
                continue
            if event.success is not True:
                continue
            resource, detail = _iam_target(event)
            matches.append(
                RuleMatch(
                    rule_id=self.rule_id,
                    event=event,
                    finding=None,
                    severity="High",
                    title=f"IAM policy modification: {event.event_name}"[:250],
                    description=(
                        f"{_actor(event)} performed {event.event_name} affecting {detail}."
                    ),
                    detection_reason=(
                        f"Successful IAM policy change API call {event.event_name} on {detail}. "
                        "Policy changes can grant new permissions and require review."
                    ),
                    affected_resource=resource or detail,
                    investigation_steps=[
                        "Review the policy document and the resulting effective permissions.",
                        "Confirm the change matches an approved change request.",
                        "Check whether the caller identity normally changes IAM policies.",
                        "Revert the change only after human approval if it is not authorised.",
                    ],
                    confidence=0.8,
                    sensitivity="high",
                    exposure="authenticated",
                )
            )
        return matches


class SecurityGroupModificationRule(BaseRule):
    rule_id = "RULE-004"
    name = "Security Group Modification"
    description = (
        "Detects security group ingress changes that expose services to the internet "
        "through 0.0.0.0/0 or ::/0."
    )
    category = "network"
    default_severity = "High"

    def evaluate(self, ctx: DetectionContext) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for event in ctx.events():
            if event.aws_service != "ec2" or event.success is not True:
                continue
            if event.event_name not in {"AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"}:
                continue
            params = _params(event)

            public_cidrs: set[str] = set()
            for key in ("cidrip", "cidripv4", "cidripv6"):
                for value in _iter_values(params, {key}):
                    if isinstance(value, str) and value.strip() in PUBLIC_CIDRS:
                        public_cidrs.add(value.strip())
            if not public_cidrs:
                continue

            ports: set[int] = set()
            for value in _iter_values(params, {"fromport", "toport"}):
                try:
                    ports.add(int(value))
                except (TypeError, ValueError):
                    continue
            protocols = {
                str(value).lower()
                for value in _iter_values(params, {"ipprotocol"})
                if value is not None
            }
            sensitive = bool(ports & SENSITIVE_PORTS) or bool(protocols & {"-1", "all"})
            group = _param(params, "groupId", "groupName") or "unknown security group"
            cidr_text = ", ".join(sorted(public_cidrs))
            port_text = ", ".join(str(port) for port in sorted(ports)) or "all ports"
            severity = "Critical" if sensitive else "High"

            matches.append(
                RuleMatch(
                    rule_id=self.rule_id,
                    event=event,
                    finding=None,
                    severity=severity,
                    title=f"Security group opened to the internet: {group}"[:250],
                    description=(
                        f"{_actor(event)} allowed traffic from {cidr_text} to {group} "
                        f"on port(s) {port_text}."
                    ),
                    detection_reason=(
                        f"{event.event_name} added a public CIDR ({cidr_text}) for port(s) "
                        f"{port_text}. "
                        + (
                            "A commonly attacked port or all protocols are exposed."
                            if sensitive
                            else "No commonly attacked port was identified, but exposure is public."
                        )
                    ),
                    affected_resource=f"security-group/{group}",
                    investigation_steps=[
                        "Identify the resources attached to the security group.",
                        "Confirm whether public access is required and approved.",
                        "Review network ACLs, logs and recent connections to exposed ports.",
                        "Recommend removing or restricting the rule after human approval.",
                    ],
                    confidence=0.85,
                    sensitivity="high",
                    exposure="public",
                )
            )
        return matches


class CloudTrailConfigurationChangeRule(BaseRule):
    rule_id = "RULE-005"
    name = "CloudTrail Configuration Changes"
    description = (
        "Detects changes to CloudTrail trails, logging state or event selectors that "
        "can reduce audit visibility."
    )
    category = "logging"
    default_severity = "High"

    def evaluate(self, ctx: DetectionContext) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for event in ctx.events():
            if event.aws_service != "cloudtrail" or event.success is not True:
                continue
            if event.event_name not in CLOUDTRAIL_CHANGE_EVENTS:
                continue
            params = _params(event)
            trail = _param(params, "name", "trailName", "trailARN") or "unknown trail"
            severity = "Critical" if event.event_name in CLOUDTRAIL_SENSITIVE_EVENTS else "High"
            matches.append(
                RuleMatch(
                    rule_id=self.rule_id,
                    event=event,
                    finding=None,
                    severity=severity,
                    title=f"CloudTrail configuration change: {event.event_name}"[:250],
                    description=(
                        f"{_actor(event)} performed {event.event_name} on CloudTrail trail {trail}."
                    ),
                    detection_reason=(
                        f"Successful CloudTrail configuration change {event.event_name} affecting "
                        f"trail {trail}. Logging changes can reduce audit coverage."
                    ),
                    affected_resource=f"trail/{trail}" if not str(trail).startswith("arn:") else str(trail),
                    investigation_steps=[
                        "Confirm whether the CloudTrail change was approved.",
                        "Check CloudTrail logging status and event selectors for the trail.",
                        "Verify whether logging is still active in all expected regions.",
                        "Restore logging after human approval if the change was not authorised.",
                    ],
                    confidence=0.85,
                    sensitivity="critical",
                    exposure="authenticated",
                )
            )
        return matches


class UnusualApiActivityRule(BaseRule):
    rule_id = "RULE-006"
    name = "Unusual API Activity"
    description = (
        "Flags activity from a source IP that is rare for a principal with an "
        "established baseline. Transparent heuristic, not anomaly detection statistics."
    )
    category = "behavior"
    default_severity = "Medium"

    def evaluate(self, ctx: DetectionContext) -> list[RuleMatch]:
        by_principal: dict[str, list[CloudEvent]] = defaultdict(list)
        for event in ctx.events():
            key = event.principal_arn or event.principal_name
            if key:
                by_principal[key].append(event)

        matches: list[RuleMatch] = []
        minimum_events = max(2, ctx.unusual_min_principal_events)
        rare_limit = max(1, ctx.unusual_max_ip_occurrences)

        for principal, group in by_principal.items():
            if len(group) < minimum_events:
                continue
            ip_counts = Counter(
                event.source_ip
                for event in group
                if event.source_ip and _is_external_ip(event.source_ip)
            )
            if len(ip_counts) < 2:
                continue
            common_ip, common_count = ip_counts.most_common(1)[0]
            if common_count <= rare_limit:
                continue
            for event in group:
                if not event.source_ip or not _is_external_ip(event.source_ip):
                    continue
                if ip_counts[event.source_ip] > rare_limit:
                    continue
                display = event.principal_name or principal
                matches.append(
                    RuleMatch(
                        rule_id=self.rule_id,
                        event=event,
                        finding=None,
                        severity="Medium",
                        title=f"Unusual source IP for {display}"[:250],
                        description=(
                            f"{display} called {event.event_name} from {event.source_ip}, "
                            f"an IP rarely used by this principal. {CAVEAT}"
                        ),
                        detection_reason=(
                            f"Principal {principal} has {len(group)} events in the analysed data "
                            f"and normally uses {common_ip} ({common_count} events). "
                            f"Source IP {event.source_ip} appears {ip_counts[event.source_ip]} time(s), "
                            f"at or below the rare threshold of {rare_limit}."
                        ),
                        affected_resource=principal,
                        investigation_steps=[
                            "Confirm with the principal owner whether the source IP is expected.",
                            "Check for other activity from this IP and any failed calls.",
                            "Compare the API call with the principal's normal duties.",
                            "Review authentication context such as access key and user agent.",
                        ],
                        confidence=0.55,
                        sensitivity="medium",
                        exposure="authenticated",
                    )
                )
        return matches


class PublicS3ExposureRule(BaseRule):
    rule_id = "RULE-007"
    name = "Public S3 Exposure"
    description = (
        "Detects S3 bucket ACLs, bucket policies and public access block changes that "
        "can expose bucket data publicly."
    )
    category = "storage"
    default_severity = "High"

    def evaluate(self, ctx: DetectionContext) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for event in ctx.events():
            if event.aws_service != "s3" or event.success is not True:
                continue
            params = _params(event)
            bucket = _param(params, "bucketName", "bucket")
            bucket_name = str(bucket) if bucket else None
            reason: str | None = None

            if event.event_name == "PutBucketAcl":
                acl = _param(params, "x-amz-acl", "acl")
                public_acl = isinstance(acl, str) and acl.lower() in PUBLIC_ACLS
                grantee_uris = [
                    str(value)
                    for value in _iter_values(params, {"uri"})
                    if isinstance(value, str)
                ]
                public_acl = public_acl or any(
                    "AllUsers" in uri or "AuthenticatedUsers" in uri for uri in grantee_uris
                )
                if public_acl:
                    label = acl if isinstance(acl, str) else "public grantee"
                    reason = f"Bucket ACL was set to {label}, which can grant public access."
            elif event.event_name == "PutBucketPolicy":
                document = _parse_policy_document(
                    _param(params, "policyDocument", "policy")
                )
                if _allows_any_principal(_statements(document)):
                    reason = (
                        "Bucket policy allows access to any principal (Principal '*') "
                        "with an Allow statement."
                    )
            elif event.event_name == "DeletePublicAccessBlock":
                reason = "S3 public access block configuration was removed for the bucket."

            if not reason:
                continue
            label = bucket_name or "unknown bucket"
            matches.append(
                RuleMatch(
                    rule_id=self.rule_id,
                    event=event,
                    finding=None,
                    severity="High",
                    title=f"Public S3 bucket exposure: {label}"[:250],
                    description=f"{_actor(event)} performed {event.event_name} on bucket {label}. {reason}",
                    detection_reason=f"{event.event_name} on {label}: {reason}",
                    affected_resource=f"arn:aws:s3:::{bucket_name}" if bucket_name else "s3 bucket (unknown)",
                    investigation_steps=[
                        "Confirm whether public access is intended for this bucket.",
                        "Inspect the bucket policy and ACL for remaining public grants.",
                        "Check S3 access logs and data events for unexpected reads.",
                        "Recommend restoring public access block after human approval.",
                    ],
                    confidence=0.85,
                    sensitivity="high",
                    exposure="public",
                )
            )
        return matches


class GuardDutyHighSeverityRule(BaseRule):
    rule_id = "RULE-008"
    name = "GuardDuty High-Severity Findings"
    description = (
        "Generates alerts for ACTIVE GuardDuty findings with High or Critical severity "
        "(numeric score 7.0 or above)."
    )
    category = "threat"
    default_severity = "High"

    def evaluate(self, ctx: DetectionContext) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for finding in ctx.findings():
            if finding.status != "ACTIVE" or finding.severity < 7.0:
                continue
            severity = "Critical" if finding.severity >= 9.0 else "High"
            exposure = (
                "public"
                if finding.finding_type.startswith(("UnauthorizedAccess", "Policy:S3"))
                else "authenticated"
            )
            resource = finding.resource_id or finding.resource_type or "unknown resource"
            matches.append(
                RuleMatch(
                    rule_id=self.rule_id,
                    event=None,
                    finding=finding,
                    severity=severity,
                    title=finding.title[:250],
                    description=(
                        f"GuardDuty reported an ACTIVE {finding.severity_label} finding "
                        f"({finding.finding_type}) with severity {finding.severity} affecting {resource}."
                    ),
                    detection_reason=(
                        f"GuardDuty finding {finding.finding_id} is ACTIVE with severity "
                        f"{finding.severity} ({finding.severity_label}) and type {finding.finding_type}."
                    ),
                    affected_resource=resource[:500],
                    investigation_steps=[
                        "Open the finding in GuardDuty and review the full evidence.",
                        "Identify the affected resource and its owner.",
                        "Check related CloudTrail events and network activity around the finding time.",
                        "Follow the GuardDuty remediation recommendation after human approval.",
                    ],
                    confidence=0.85,
                    sensitivity="high",
                    exposure=exposure,
                )
            )
        return matches


class AccessKeyCreationRule(BaseRule):
    rule_id = "RULE-009"
    name = "Access Key Creation"
    description = (
        "Detects successful IAM CreateAccessKey events and records the target principal "
        "and key identifier (never secret key material)."
    )
    category = "credentials"
    default_severity = "Medium"

    def evaluate(self, ctx: DetectionContext) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for event in ctx.events():
            if (
                event.aws_service != "iam"
                or event.event_name != "CreateAccessKey"
                or event.success is not True
            ):
                continue
            params = _params(event)
            user = _param(params, "userName")
            target = str(user) if isinstance(user, str) and user else (event.principal_name or "unknown user")
            key_id: str | None = None
            access_key = _param(event.response_elements, "accessKey")
            if isinstance(access_key, dict):
                value = _param(access_key, "accessKeyId")
                if isinstance(value, str) and value:
                    key_id = value
            reason = (
                f"CreateAccessKey succeeded for IAM user {target}"
                + (f" (access key ID {key_id})" if key_id else "")
                + f". Caller: {_actor(event)}."
            )
            matches.append(
                RuleMatch(
                    rule_id=self.rule_id,
                    event=event,
                    finding=None,
                    severity="Medium",
                    title=f"Access key created for IAM user {target}"[:250],
                    description=reason,
                    detection_reason=reason,
                    affected_resource=f"user/{target}",
                    investigation_steps=[
                        "Confirm that the new access key is expected and assigned to an owner.",
                        "Check where the access key has been stored and used.",
                        "Review recent API activity performed with the key.",
                        "Recommend deactivating unused keys after human approval.",
                    ],
                    confidence=0.8,
                    sensitivity="high",
                    exposure="authenticated",
                )
            )
        return matches


class IamPrivilegeEscalationRule(BaseRule):
    rule_id = "RULE-010"
    name = "IAM Privilege Escalation Indicators"
    description = (
        "Detects IAM permission changes and trust policies that could enable privilege "
        "escalation, including admin grants, wildcard policies and risky role trust."
    )
    category = "identity"
    default_severity = "High"

    def evaluate(self, ctx: DetectionContext) -> list[RuleMatch]:
        events = ctx.events()
        matches: list[RuleMatch] = []
        window = timedelta(minutes=max(1, ctx.new_user_grant_window_minutes))

        for event in events:
            if event.aws_service != "iam" or event.success is not True:
                continue
            params = _params(event)
            reasons: list[str] = []
            resource, detail = _iam_target(event)

            if event.event_name in {"AttachUserPolicy", "AttachRolePolicy"}:
                policy_arn = _param(params, "policyArn")
                if isinstance(policy_arn, str) and policy_arn.lower().endswith(
                    "/administratoraccess"
                ):
                    reasons.append(
                        f"Attaches the AdministratorAccess policy ({policy_arn}) to {detail}."
                    )

            if event.event_name in {
                "PutUserPolicy",
                "PutRolePolicy",
                "CreatePolicyVersion",
                "CreatePolicy",
            }:
                document = _parse_policy_document(
                    _param(params, "policyDocument", "policyDocument")
                )
                statements = _statements(document)
                if _allows_wildcard_admin(statements):
                    reasons.append(
                        "Policy document grants wildcard administrator permissions "
                        "(Action on Resource '*')."
                    )
                escalation = _escalation_actions_in(statements)
                if escalation:
                    reasons.append(
                        "Policy document includes privilege escalation actions: "
                        + ", ".join(escalation)
                        + "."
                    )

            if event.event_name in {"UpdateAssumeRolePolicy", "CreateRole"}:
                document = _parse_policy_document(
                    _param(params, "assumeRolePolicyDocument", "policyDocument")
                )
                if _allows_any_principal(_statements(document)):
                    reasons.append(
                        f"Trust policy allows any principal (Principal '*') for {detail}."
                    )

            if event.event_name in {"AttachUserPolicy", "AddUserToGroup"}:
                target_user = _param(params, "userName")
                if isinstance(target_user, str) and target_user:
                    created_before = any(
                        previous.id != event.id
                        and previous.event_name == "CreateUser"
                        and previous.success is True
                        and _actor(previous) == _actor(event)
                        and previous.event_time <= event.event_time
                        and previous.event_time >= event.event_time - window
                        and str(_param(_params(previous), "userName") or "") == target_user
                        for previous in events
                    )
                    if created_before:
                        reasons.append(
                            f"User {target_user} was created and granted permissions within "
                            f"{ctx.new_user_grant_window_minutes} minutes by the same principal."
                        )

            if not reasons:
                continue

            critical = any(
                "AdministratorAccess" in reason or "wildcard administrator" in reason
                for reason in reasons
            )
            matches.append(
                RuleMatch(
                    rule_id=self.rule_id,
                    event=event,
                    finding=None,
                    severity="Critical" if critical else "High",
                    title=f"IAM privilege escalation indicator: {event.event_name}"[:250],
                    description=(
                        f"{_actor(event)} performed a suspicious IAM change on {detail}. "
                        f"{CAVEAT}"
                    ),
                    detection_reason=" ".join(reasons),
                    affected_resource=(resource or detail)[:500],
                    investigation_steps=[
                        "Review the principal, target identity and full policy document.",
                        "Determine whether the granted permissions are required for the role.",
                        "Check for follow-up use of the new permissions, such as CreateAccessKey or PassRole.",
                        "Recommend removing excessive permissions after human approval.",
                    ],
                    confidence=0.8,
                    sensitivity="critical",
                    exposure="authenticated",
                )
            )
        return matches


RULE_CLASSES: tuple[type[BaseRule], ...] = (
    RootAccountActivityRule,
    RepeatedAuthenticationFailuresRule,
    IamPolicyModificationRule,
    SecurityGroupModificationRule,
    CloudTrailConfigurationChangeRule,
    UnusualApiActivityRule,
    PublicS3ExposureRule,
    GuardDutyHighSeverityRule,
    AccessKeyCreationRule,
    IamPrivilegeEscalationRule,
)


def get_rules() -> list[BaseRule]:
    return [rule_class() for rule_class in RULE_CLASSES]


def get_rule_map() -> dict[str, type[BaseRule]]:
    return {rule_class.rule_id: rule_class for rule_class in RULE_CLASSES}


def utcnow() -> datetime:  # small helper kept for tests that build fixtures
    from datetime import timezone

    return datetime.now(timezone.utc)
