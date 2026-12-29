from enum import Enum


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


SEVERITY_VALUES = [item.value for item in Severity]


class AlertStatus(str, Enum):
    NEW = "New"
    ACKNOWLEDGED = "Acknowledged"
    INVESTIGATING = "Investigating"
    RESOLVED = "Resolved"
    FALSE_POSITIVE = "False Positive"


ALERT_STATUS_VALUES = [item.value for item in AlertStatus]


class IncidentStatus(str, Enum):
    DETECTION = "Detection"
    TRIAGE = "Triage"
    INVESTIGATION = "Investigation"
    CONTAINMENT_RECOMMENDATION = "Containment Recommendation"
    RESOLUTION = "Resolution"
    CLOSURE = "Closure"


INCIDENT_STATUS_VALUES = [item.value for item in IncidentStatus]


class UserRole(str, Enum):
    ADMINISTRATOR = "Administrator"
    SECURITY_ANALYST = "Security Analyst"
    VIEWER = "Read-only Viewer"


USER_ROLE_VALUES = [item.value for item in UserRole]


class OperatingMode(str, Enum):
    DEMO = "demo"
    LIVE = "live"
