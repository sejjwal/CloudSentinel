"""Compliance control catalog for CloudSentinel (Phase 7).

Each mapping links one compliance control to existing automated evidence:

- posture check IDs from the Phase 4 analyzers (IAM-*, S3-*, CT-*)
- operational check IDs computed from alerts and incidents (ALERT-*, INCIDENT-*)

Mappings are indicative. They help an analyst review coverage. They are not a
certification and not an audit opinion. Verify mappings with a compliance team
before you rely on them.
"""

from __future__ import annotations

from dataclasses import dataclass

DISCLAIMER = (
    "Indicative mapping only. CloudSentinel maps automated evidence to selected "
    "controls from public frameworks. It is not a certification or an audit "
    "opinion. Verify mappings with your compliance team before you rely on them."
)

POSTURE_CATEGORIES = ("iam", "s3", "cloudtrail")
ALLOWED_SCOPES = ("full", "posture", "operations")


@dataclass(frozen=True)
class Framework:
    key: str
    name: str
    description: str


@dataclass(frozen=True)
class ControlMapping:
    framework: str
    control_id: str
    description: str
    check_keys: tuple[str, ...]
    risk_level: str
    remediation: str
    source: str  # "posture" or "operations"
    automated: bool = True


FRAMEWORKS: tuple[Framework, ...] = (
    Framework(
        key="CIS",
        name="CIS AWS Foundations Benchmark v2.0",
        description=(
            "Selected Amazon Web Services Foundations Benchmark v2.0 controls "
            "that CloudSentinel can evaluate from its posture checks."
        ),
    ),
    Framework(
        key="NIST",
        name="NIST SP 800-53 Rev. 5",
        description=(
            "Selected access control, audit, and incident response controls "
            "from NIST SP 800-53 Revision 5."
        ),
    ),
    Framework(
        key="SOC2",
        name="SOC 2 Trust Services Criteria (2017)",
        description=(
            "Selected common criteria and availability controls from the "
            "AICPA 2017 Trust Services Criteria."
        ),
    ),
)

KNOWN_POSTURE_CHECK_IDS: tuple[str, ...] = (
    "IAM-001",
    "IAM-002",
    "IAM-003",
    "IAM-004",
    "IAM-005",
    "IAM-006",
    "IAM-007",
    "IAM-008",
    "S3-001",
    "S3-002",
    "S3-003",
    "S3-004",
    "S3-005",
    "S3-006",
    "CT-001",
    "CT-002",
    "CT-003",
    "CT-004",
)

KNOWN_OPERATIONAL_CHECK_IDS: tuple[str, ...] = (
    "ALERT-001",
    "ALERT-002",
    "INCIDENT-001",
    "INCIDENT-002",
)

CONTROL_MAPPINGS: tuple[ControlMapping, ...] = (
    # CIS AWS Foundations Benchmark v2.0
    ControlMapping(
        framework="CIS",
        control_id="1.05",
        description="Ensure MFA is enabled for the 'root' user account",
        check_keys=("IAM-001",),
        risk_level="Critical",
        remediation="Enable MFA for the root user account and store the device offline.",
        source="posture",
    ),
    ControlMapping(
        framework="CIS",
        control_id="1.08",
        description="Ensure IAM password policy requires minimum length of 14 or greater",
        check_keys=("IAM-002",),
        risk_level="High",
        remediation=(
            "Set the IAM password policy to require at least 14 characters, "
            "complexity, reuse prevention, and a maximum age of 90 days or less."
        ),
        source="posture",
    ),
    ControlMapping(
        framework="CIS",
        control_id="1.10",
        description=(
            "Ensure multi-factor authentication (MFA) is enabled for all IAM "
            "users that have a console password"
        ),
        check_keys=("IAM-003",),
        risk_level="High",
        remediation="Require MFA for every IAM user with console access.",
        source="posture",
    ),
    ControlMapping(
        framework="CIS",
        control_id="1.12",
        description="Ensure credentials unused for 45 days or greater are disabled",
        check_keys=("IAM-006",),
        risk_level="Medium",
        remediation=(
            "Disable credentials unused for 45 days or more, as required by CIS AWS "
            "Foundations Benchmark v2.0 control 1.12."
        ),
        source="posture",
    ),
    ControlMapping(
        framework="CIS",
        control_id="1.13",
        description=(
            "Ensure there is only one active access key available for any "
            "single IAM user"
        ),
        check_keys=("IAM-005",),
        risk_level="Medium",
        remediation="Deactivate extra access keys and keep one active key per user.",
        source="posture",
    ),
    ControlMapping(
        framework="CIS",
        control_id="1.14",
        description="Ensure access keys are rotated every 90 days or less",
        check_keys=("IAM-004",),
        risk_level="Medium",
        remediation="Rotate or replace access keys that are older than 90 days.",
        source="posture",
    ),
    ControlMapping(
        framework="CIS",
        control_id="1.16",
        description=(
            "Ensure IAM policies that allow full \"*:*\" administrative "
            "privileges are not attached"
        ),
        check_keys=("IAM-007",),
        risk_level="High",
        remediation="Replace broad administrative policies with least-privilege permissions.",
        source="posture",
    ),
    ControlMapping(
        framework="CIS",
        control_id="2.01.04",
        description=(
            "Ensure that S3 Buckets are configured with "
            "'Block public access (bucket settings)'"
        ),
        check_keys=("S3-001",),
        risk_level="High",
        remediation="Enable all four S3 Block Public Access settings on every bucket.",
        source="posture",
    ),
    ControlMapping(
        framework="CIS",
        control_id="3.01",
        description="Ensure CloudTrail is enabled in all regions",
        check_keys=("CT-001", "CT-002"),
        risk_level="High",
        remediation="Enable logging on a multi-region CloudTrail trail.",
        source="posture",
    ),
    ControlMapping(
        framework="CIS",
        control_id="3.02",
        description="Ensure CloudTrail log file validation is enabled",
        check_keys=("CT-003",),
        risk_level="Medium",
        remediation="Enable log file validation on every CloudTrail trail.",
        source="posture",
    ),
    ControlMapping(
        framework="CIS",
        control_id="3.06",
        description=(
            "Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket"
        ),
        check_keys=("CT-004",),
        risk_level="Medium",
        remediation="Enable server access logging on the bucket that receives CloudTrail logs.",
        source="posture",
    ),
    # NIST SP 800-53 Rev. 5
    ControlMapping(
        framework="NIST",
        control_id="IA-2(1)",
        description="Multi-factor authentication to privileged accounts",
        check_keys=("IAM-001", "IAM-003"),
        risk_level="Critical",
        remediation="Require MFA for the root user and for IAM users with console access.",
        source="posture",
    ),
    ControlMapping(
        framework="NIST",
        control_id="IA-5",
        description="Authenticator management",
        check_keys=("IAM-002", "IAM-004", "IAM-005"),
        risk_level="High",
        remediation=(
            "Enforce the password policy, rotate access keys, and keep one "
            "active key per user."
        ),
        source="posture",
    ),
    ControlMapping(
        framework="NIST",
        control_id="AC-2(3)",
        description="Disable accounts after inactivity",
        check_keys=("IAM-006",),
        risk_level="Medium",
        remediation="Disable credentials and users that have been inactive for more than 90 days.",
        source="posture",
    ),
    ControlMapping(
        framework="NIST",
        control_id="AC-6",
        description="Least privilege",
        check_keys=("IAM-007", "IAM-008"),
        risk_level="High",
        remediation="Remove broad permissions and restrict role trust policies to known principals.",
        source="posture",
    ),
    ControlMapping(
        framework="NIST",
        control_id="AC-3",
        description="Access enforcement",
        check_keys=("S3-001", "S3-002", "S3-003"),
        risk_level="Critical",
        remediation="Block public access and remove public S3 ACLs and bucket policy statements.",
        source="posture",
    ),
    ControlMapping(
        framework="NIST",
        control_id="SC-28",
        description="Protection of information at rest",
        check_keys=("S3-004",),
        risk_level="Medium",
        remediation="Enable default encryption on every S3 bucket.",
        source="posture",
    ),
    ControlMapping(
        framework="NIST",
        control_id="CP-9",
        description="System backup",
        check_keys=("S3-005",),
        risk_level="Low",
        remediation="Enable versioning on buckets that store important data.",
        source="posture",
    ),
    ControlMapping(
        framework="NIST",
        control_id="AU-12",
        description="Audit record generation",
        check_keys=("S3-006", "CT-001", "CT-002"),
        risk_level="High",
        remediation="Enable CloudTrail logging in all regions and S3 server access logging.",
        source="posture",
    ),
    ControlMapping(
        framework="NIST",
        control_id="AU-9",
        description="Protection of audit information",
        check_keys=("CT-003", "CT-004"),
        risk_level="Medium",
        remediation="Enable CloudTrail log file validation and access logging on the trail bucket.",
        source="posture",
    ),
    ControlMapping(
        framework="NIST",
        control_id="AU-6",
        description="Audit record review, analysis, and reporting",
        check_keys=("ALERT-001", "ALERT-002"),
        risk_level="High",
        remediation=(
            "Triage Critical and High alerts and record a note when you resolve "
            "or dismiss an alert."
        ),
        source="operations",
    ),
    ControlMapping(
        framework="NIST",
        control_id="IR-4",
        description="Incident handling",
        check_keys=("INCIDENT-001", "INCIDENT-002"),
        risk_level="High",
        remediation=(
            "Add an investigation note to each open incident and record resolution "
            "details before you close an incident."
        ),
        source="operations",
    ),
    # SOC 2 Trust Services Criteria (2017)
    ControlMapping(
        framework="SOC2",
        control_id="CC6.1",
        description="Logical and physical access controls",
        check_keys=("IAM-001", "IAM-002", "IAM-003", "IAM-004", "IAM-005"),
        risk_level="Critical",
        remediation="Enforce MFA, password policy, and access key hygiene for all identities.",
        source="posture",
    ),
    ControlMapping(
        framework="SOC2",
        control_id="CC6.3",
        description="Authorizes, modifies, or removes access",
        check_keys=("IAM-006", "IAM-007", "IAM-008"),
        risk_level="High",
        remediation="Remove unused credentials, broad permissions, and risky role trust policies.",
        source="posture",
    ),
    ControlMapping(
        framework="SOC2",
        control_id="CC6.6",
        description="System boundaries and protection from external threats",
        check_keys=("S3-001", "S3-002", "S3-003"),
        risk_level="Critical",
        remediation="Block public S3 access and remove public ACLs and bucket policies.",
        source="posture",
    ),
    ControlMapping(
        framework="SOC2",
        control_id="C1.1",
        description="Confidentiality commitments",
        check_keys=("S3-004",),
        risk_level="Medium",
        remediation="Enable default encryption on every S3 bucket.",
        source="posture",
    ),
    ControlMapping(
        framework="SOC2",
        control_id="A1.2",
        description="Backup, recovery, and contingency plans",
        check_keys=("S3-005",),
        risk_level="Low",
        remediation="Enable versioning on buckets that store important data.",
        source="posture",
    ),
    ControlMapping(
        framework="SOC2",
        control_id="CC7.2",
        description="Monitors system components for security events",
        check_keys=("S3-006", "CT-001", "CT-002", "CT-003", "CT-004"),
        risk_level="High",
        remediation="Enable CloudTrail logging, log validation, and S3 access logging for audit trails.",
        source="posture",
    ),
    ControlMapping(
        framework="SOC2",
        control_id="CC7.3",
        description="Evaluates security events",
        check_keys=("ALERT-001", "ALERT-002"),
        risk_level="High",
        remediation="Triage Critical and High alerts and document alert resolutions.",
        source="operations",
    ),
    ControlMapping(
        framework="SOC2",
        control_id="CC7.4",
        description="Responds to identified security incidents",
        check_keys=("INCIDENT-001", "INCIDENT-002"),
        risk_level="High",
        remediation=(
            "Document investigation notes for open incidents and resolution "
            "details for closed incidents."
        ),
        source="operations",
    ),
)


def posture_category(check_id: str) -> str:
    """Return the posture category for a check ID such as ``IAM-001``."""
    prefix = check_id.split("-", 1)[0]
    categories = {"IAM": "iam", "S3": "s3", "CT": "cloudtrail"}
    if prefix not in categories:
        raise ValueError(f"Unknown posture check ID: {check_id!r}.")
    return categories[prefix]
