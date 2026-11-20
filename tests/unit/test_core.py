"""Unit tests for filesystem helpers, progress reporting, cancellation, and errors."""

from __future__ import annotations

import pytest

from securestream.core import (
    PART_SUFFIX,
    CancelToken,
    Cancelled,
    FormatError,
    NetworkError,
    ProgressEvent,
    UsageError,
    atomic_output,
    report,
    sanitize_name,
    unique_path,
    validate_offered_name,
)


class TestAtomicOutput:
    def test_success_commits_destination(self, tmp_path) -> None:
        dest = tmp_path / "out.bin"
        with atomic_output(dest) as handle:
            handle.write(b"payload")
        assert dest.read_bytes() == b"payload"
        assert not any(p.name.endswith(PART_SUFFIX) for p in tmp_path.iterdir())

    def test_exception_leaves_nothing(self, tmp_path) -> None:
        dest = tmp_path / "out.bin"
        with pytest.raises(RuntimeError):
            with atomic_output(dest) as handle:
                handle.write(b"partial")
                raise RuntimeError("boom")
        assert not dest.exists()
        assert not any(p.name.endswith(PART_SUFFIX) for p in tmp_path.iterdir())

    def test_existing_destination_refused(self, tmp_path) -> None:
        dest = tmp_path / "out.bin"
        dest.write_bytes(b"original")
        with pytest.raises(UsageError):
            with atomic_output(dest) as handle:
                handle.write(b"new")
        assert dest.read_bytes() == b"original"

    def test_existing_destination_overwrite(self, tmp_path) -> None:
        dest = tmp_path / "out.bin"
        dest.write_bytes(b"original")
        with atomic_output(dest, overwrite=True) as handle:
            handle.write(b"new")
        assert dest.read_bytes() == b"new"

    def test_missing_parent_refused(self, tmp_path) -> None:
        dest = tmp_path / "nope" / "out.bin"
        with pytest.raises(UsageError):
            with atomic_output(dest) as handle:
                handle.write(b"x")


class TestSanitizeName:
    def test_traversal(self) -> None:
        assert sanitize_name("../../etc/passwd") == "passwd"

    def test_backslash_paths(self) -> None:
        assert sanitize_name("a\\b\\c.txt") == "c.txt"

    def test_reserved_device(self) -> None:
        assert sanitize_name("CON") == "_CON"

    def test_empty(self) -> None:
        assert sanitize_name("") == "recovered"

    def test_dotdot(self) -> None:
        assert sanitize_name("..") == "recovered"

    def test_unsafe_characters(self) -> None:
        cleaned = sanitize_name('a<b>c:d"e|f?g*h.txt')
        assert cleaned == "a_b_c_d_e_f_g_h.txt"

    def test_long_name_truncated_to_255(self) -> None:
        long_name = "a" * 400 + ".txt"
        cleaned = sanitize_name(long_name)
        assert len(cleaned) == 255
        assert cleaned.endswith(".txt")


class TestValidateOfferedName:
    def test_accepts_plain_name(self) -> None:
        assert validate_offered_name("x.secure") == "x.secure"

    @pytest.mark.parametrize(
        "bad",
        [
            "../x.secure",
            "a/b.secure",
            "CON.secure",
            "x.txt",
            "",
            "x" * 256 + ".secure",
            "x.secure ",
            "x..y.secure",
        ],
    )
    def test_rejections(self, bad: str) -> None:
        with pytest.raises(FormatError):
            validate_offered_name(bad)


def test_unique_path_bumps_counter(tmp_path) -> None:
    first = tmp_path / "report.secure"
    first.write_bytes(b"x")
    second = unique_path(first)
    assert second == tmp_path / "report (1).secure"
    second.write_bytes(b"x")
    third = unique_path(first)
    assert third == tmp_path / "report (2).secure"


def test_report_swallows_raising_sink() -> None:
    def sink(event: ProgressEvent) -> None:
        raise ValueError("renderer broke")

    report(sink, ProgressEvent("encrypt", 1, 2))  # must not raise


def test_cancel_token_idempotent() -> None:
    token = CancelToken()
    assert not token.cancelled
    token.cancel()
    token.cancel()  # second call is a no-op
    assert token.cancelled
    with pytest.raises(Cancelled):
        token.raise_if_cancelled()


def test_exit_code_mapping() -> None:
    assert UsageError("x").exit_code == 4
    assert FormatError("x").exit_code == 2
    assert NetworkError("x").exit_code == 3
    assert Cancelled("x").exit_code == 130
