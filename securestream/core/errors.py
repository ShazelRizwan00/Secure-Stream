"""Exception hierarchy for SecureStream.

Every failure that reaches the command line is one of these types, so the terminal
layer maps errors to messages and exit codes in exactly one place. Cryptographic
failures are never silently converted into success: an authentication failure always
raises :class:`AuthError`, which always exits non-zero.
"""

from __future__ import annotations

__all__ = [
    "SecureStreamError",
    "UsageError",
    "FormatError",
    "AuthError",
    "NetworkError",
    "ProtocolError",
    "Rejected",
    "Cancelled",
]


class SecureStreamError(Exception):
    """Base class for all SecureStream failures.

    ``exit_code`` is the process exit status the CLI should return:

    ================  =========
    ``0``             success (not an error)
    ``2``             authentication or container-format failure
    ``3``             network failure
    ``4``             usage error
    ``130``           interrupted by the user
    ================  =========
    """

    exit_code: int = 1

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.message


class UsageError(SecureStreamError):
    """The user asked for something invalid (bad path, existing output, bad flag)."""

    exit_code = 4


class FormatError(SecureStreamError):
    """A container, header or offering is malformed or of an unsupported version.

    Raised *before* any expensive key derivation or allocation wherever the check
    allows it, so a hostile container cannot force work by declaring absurd
    parameters.
    """

    exit_code = 2

    def __init__(self, message: str, *, field: str | None = None) -> None:
        super().__init__(message)
        self.field = field


class AuthError(SecureStreamError):
    """Authentication failed: wrong password, bad tag, or modified container.

    Carries the chunk index when the failure is attributable to a specific record,
    so the UI can report precisely where verification failed.
    """

    exit_code = 2

    def __init__(self, message: str, *, chunk_index: int | None = None) -> None:
        super().__init__(message)
        self.chunk_index = chunk_index


class NetworkError(SecureStreamError):
    """A transport-level failure: connection refused, reset, or timeout."""

    exit_code = 3


class ProtocolError(NetworkError):
    """The peer violated the framed protocol (bad frame, illegal state, oversize)."""

    exit_code = 3


class Rejected(NetworkError):
    """The receiver declined the transfer."""

    exit_code = 3


class Cancelled(SecureStreamError):
    """The operation was cancelled by the user (Ctrl+C or a cancel token)."""

    exit_code = 130
