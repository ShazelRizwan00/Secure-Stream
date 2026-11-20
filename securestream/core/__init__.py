"""Core contract: errors, progress events, and filesystem helpers.

Re-exported here so later layers import from one place::

    from securestream.core import AuthError, Phase, atomic_output
"""

from __future__ import annotations

from securestream.core.errors import (
    AuthError,
    Cancelled,
    FormatError,
    NetworkError,
    ProtocolError,
    Rejected,
    SecureStreamError,
    UsageError,
)
from securestream.core.events import (
    NULL_SINK,
    CancelToken,
    Phase,
    ProgressEvent,
    ProgressSink,
    report,
)
from securestream.core.fsutil import (
    PART_SUFFIX,
    atomic_output,
    free_space,
    peak_rss,
    sanitize_name,
    unique_path,
    validate_offered_name,
)

__all__ = [
    # errors
    "SecureStreamError",
    "UsageError",
    "FormatError",
    "AuthError",
    "NetworkError",
    "ProtocolError",
    "Rejected",
    "Cancelled",
    # events
    "Phase",
    "ProgressEvent",
    "ProgressSink",
    "NULL_SINK",
    "report",
    "CancelToken",
    # filesystem
    "PART_SUFFIX",
    "atomic_output",
    "free_space",
    "peak_rss",
    "sanitize_name",
    "unique_path",
    "validate_offered_name",
]
