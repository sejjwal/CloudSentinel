"""Domain exceptions raised by service modules."""


class ServiceError(RuntimeError):
    """Base class for expected service errors."""


class ModeIsolationError(ServiceError):
    """Raised when demo data and live telemetry would be mixed."""


class AwsNotConfiguredError(ServiceError):
    """Raised when live mode has no usable AWS configuration."""


class AwsRequestError(ServiceError):
    """Raised when an AWS API call fails."""


class AlertNotFoundError(ServiceError):
    """Raised when an alert does not exist in the current operating mode."""


class AlertValidationError(ServiceError):
    """Raised when an alert status change payload is not acceptable."""


class AlertStatusTransitionError(ServiceError):
    """Raised when an alert status change is not allowed by the workflow."""


class IncidentNotFoundError(ServiceError):
    """Raised when an incident does not exist in the current operating mode."""


class IncidentValidationError(ServiceError):
    """Raised when incident input is not acceptable."""


class IncidentStatusTransitionError(ServiceError):
    """Raised when an incident status change is not allowed by the workflow."""


class IncidentConflictError(ServiceError):
    """Raised when an incident action conflicts with existing links or records."""


class ComplianceAssessmentNotFoundError(ServiceError):
    """Raised when a compliance assessment does not exist in the current mode."""


class ComplianceValidationError(ServiceError):
    """Raised when a compliance assessment request is not acceptable."""


class ReportNotFoundError(ServiceError):
    """Raised when a requested report type does not exist."""


class ReportValidationError(ServiceError):
    """Raised when a report export request is not acceptable."""
