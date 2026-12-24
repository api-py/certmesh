"""Every failure certmesh reports.

Provider and transport libraries raise their own exceptions. Each boundary
module translates them into one of these types, so callers never need to know
which library sits underneath.
"""


class CertmeshError(Exception):
    """Base class of every error raised by certmesh.

    ``code`` carries the machine readable reason of the upstream, if it sent one.
    ``unclear`` is true when an earlier attempt of the same request may have been
    processed, so this error alone does not prove that nothing happened.
    """

    unclear = False

    def __init__(self, message: str, *, code: str = "") -> None:
        super().__init__(message)
        self.code = code


class ConfigurationError(CertmeshError):
    """A setting is missing, malformed or contradictory."""


class InputError(ConfigurationError):
    """A value given by the caller is malformed."""


class AuthenticationError(CertmeshError):
    """An upstream refused the credentials or their permissions."""


class NotFoundError(CertmeshError):
    """The requested object does not exist."""


class RejectedError(CertmeshError):
    """The upstream understood the request and refused it. Retrying is pointless."""


class ValidationError(CertmeshError):
    """Certificate material does not hold together, for example a mismatched key."""


class ConflictError(CertmeshError):
    """Another process changed the same record first."""


class DeliveryError(CertmeshError):
    """Issued material could not be written to the configured destinations."""


class OutcomeUnknownError(CertmeshError):
    """A request may or may not have been processed, so it must not be sent again."""


class PartialFailureError(CertmeshError):
    """Some items of a batch failed."""


class TransientError(CertmeshError):
    """A failure that may disappear by itself.

    ``not_processed`` is true when the upstream certainly did not act on the
    request, which makes sending it again safe even if it creates something.
    """

    def __init__(
        self,
        message: str,
        *,
        not_processed: bool = False,
        retry_after: float | None = None,
        code: str = "",
    ) -> None:
        super().__init__(message, code=code)
        self.not_processed = not_processed
        self.retry_after = retry_after


class NotSentError(TransientError):
    """certmesh was too busy or too late to send the request. The upstream is not to blame."""

    def __init__(self, message: str) -> None:
        super().__init__(message, not_processed=True)


class CircuitOpenError(TransientError):
    """The circuit breaker is open, so no request was sent."""

    def __init__(self, message: str, *, retry_after: float) -> None:
        super().__init__(message, not_processed=True, retry_after=retry_after)


class StillPendingError(TransientError):
    """The certificate authority has not issued yet. The request is recorded."""
