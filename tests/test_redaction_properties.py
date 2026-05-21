import pytest

pytest.importorskip("hypothesis")

from hypothesis import given, strategies as st

from footprint.redact import redact_text


@given(st.integers(min_value=100000000000, max_value=999999999999))
def test_generated_aadhaar_like_values_do_not_leak(value: int) -> None:
    raw = str(value)
    assert raw not in redact_text(raw)


@given(st.from_regex(r"[A-Z]{5}[0-9]{4}[A-Z]", fullmatch=True))
def test_generated_pan_values_do_not_leak(value: str) -> None:
    assert value not in redact_text(value)


@given(st.integers(min_value=6000000000, max_value=9999999999))
def test_generated_mobile_values_do_not_leak(value: int) -> None:
    raw = str(value)
    assert raw not in redact_text(raw)
