"""Progress and cancellation primitives.

These types are the only channel between the cryptographic and network layers and the
terminal UI. Crypto never imports Rich and never knows how progress is rendered; the
UI supplies a callable. Progress reporting is advisory: a sink that raises must never
abort or corrupt an operation, so producers call :func:`report` which swallows and
ignores sink failures.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from enum import StrEnum

from securestream.core.errors import Cancelled

__all__ = [
    "Phase",
    "ProgressEvent",
    "ProgressSink",
    "NULL_SINK",
    "report",
    "CancelToken",
]


class Phase(StrEnum):
    """Which part of the pipeline an event belongs to."""

    KDF = "kdf"
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"
    SEND = "send"
    RECEIVE = "receive"
    VERIFY = "verify"
    BENCH = "bench"


@dataclass(frozen=True, slots=True)
class ProgressEvent:
    """One progress observation.

    ``done``/``total`` are byte counts for the file phases and step counts for the
    others; ``total`` is ``None`` when the final size is not known yet.
    """

    phase: Phase
    done: int
    total: int | None = None
    message: str = ""

    @property
    def fraction(self) -> float | None:
        """Completion in ``0.0..1.0``, or ``None`` when the total is unknown."""
        if not self.total:
            return None
        return min(1.0, self.done / self.total)


ProgressSink = Callable[[ProgressEvent], None]


def NULL_SINK(_event: ProgressEvent) -> None:
    """Sink used when the caller does not want progress reporting."""


def report(sink: ProgressSink, event: ProgressEvent) -> None:
    """Deliver ``event`` to ``sink``, ignoring any failure the sink raises.

    A broken or slow renderer must not turn a successful decryption into a failure,
    and must not be able to hide an authentication error from the caller.
    """
    with suppress(Exception):  # rendering problems never abort crypto
        sink(event)


class CancelToken:
    """A thread-safe one-shot cancellation flag.

    Producers call :meth:`raise_if_cancelled` once per chunk; the UI calls
    :meth:`cancel` from a signal handler or another thread.
    """

    __slots__ = ("_event",)

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        """Request cancellation. Safe to call repeatedly and from any thread."""
        self._event.set()

    @property
    def cancelled(self) -> bool:
        """Whether cancellation has been requested."""
        return self._event.is_set()

    def raise_if_cancelled(self) -> None:
        """Raise :class:`Cancelled` if cancellation has been requested."""
        if self._event.is_set():
            raise Cancelled("operation cancelled by user")
