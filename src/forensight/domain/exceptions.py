"""Explicit domain exceptions with sanitized user-facing messages."""


class ForensightError(Exception):
    """Base exception for all FORENSIGHT domain and service errors."""

    def __init__(self, message: str, *, user_message: str | None = None) -> None:
        super().__init__(message)
        self.user_message = user_message or message


class ValidationError(ForensightError):
    """Raised when untrusted input fails schema, filename, or content validation."""


class SecurityLimitError(ForensightError):
    """Raised when an input exceeds configured size, time, or parser safety budgets."""


class ZipBombError(SecurityLimitError):
    """Raised when an archive exceeds member count, uncompressed size, or ratio limits."""


class EvidenceIntegrityError(ForensightError):
    """Raised when stored evidence digest verification fails or copy integrity breaks."""


class EvidenceNotFoundError(ForensightError):
    """Raised when an evidence record or its backing file cannot be located."""


class CaseNotFoundError(ForensightError):
    """Raised when a requested forensic case does not exist."""


class AuditChainError(ForensightError):
    """Raised when the hash-chained audit log is broken, tampered, or out of order."""


class SignatureError(ForensightError):
    """Raised when Ed25519 manifest signing or signature verification fails."""


class AuthenticationError(ForensightError):
    """Raised when examiner authentication fails or credentials are misconfigured."""


class RateLimitError(ForensightError):
    """Raised when an expensive operation is invoked faster than the configured cooldown."""
