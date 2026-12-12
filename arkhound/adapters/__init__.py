"""Competition platform state-machine adapter and PII-compliant audit report packager."""

from .platform_client import (
    CaptchaRequiredError,
    CompetitionPlatformClient,
    SubmissionGuardError,
    encrypt_api_data,
    redact_sensitive,
)
from .report_packager import ComplianceViolationError, PIISanitizer, ReportPackager

__all__ = [
    "CaptchaRequiredError",
    "CompetitionPlatformClient",
    "ComplianceViolationError",
    "PIISanitizer",
    "ReportPackager",
    "SubmissionGuardError",
    "encrypt_api_data",
    "redact_sensitive",
]
