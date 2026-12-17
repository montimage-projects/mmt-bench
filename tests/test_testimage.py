"""tests/testimage.py (#84): the Docker tests' tag, its override and the guard.

No docker needed: ``image_tag`` only reads the environment and compares
strings, and ``probe_adapter`` is exercised with a fake adapter.
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from typing import BinaryIO

import pytest
import testimage

from mbench.adapters.base import InvalidValue
from mbench.adapters.mmt_probe import DEFAULT_IMAGE


def test_the_default_tag_is_test_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MBENCH_TEST_IMAGE", raising=False)
    assert testimage.image_tag() == testimage.TEST_IMAGE
    assert testimage.TEST_IMAGE != DEFAULT_IMAGE


def test_mbench_test_image_selects_the_tag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MBENCH_TEST_IMAGE", "mmt-bench/mmt-probe:scratch")
    assert testimage.image_tag() == "mmt-bench/mmt-probe:scratch"


def test_an_explicit_measurement_tag_is_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    # CI's pick: ``:local`` passes when MBENCH_TEST_IMAGE asks for it.
    monkeypatch.setenv("MBENCH_TEST_IMAGE", DEFAULT_IMAGE)
    assert testimage.image_tag() == DEFAULT_IMAGE


def test_the_measurement_tag_is_never_a_silent_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The guard: with no explicit pick, resolving to DEFAULT_IMAGE is a
    # bug — the tests would create or overwrite the tag measurements pin.
    monkeypatch.delenv("MBENCH_TEST_IMAGE", raising=False)
    monkeypatch.setattr(testimage, "TEST_IMAGE", DEFAULT_IMAGE)
    with pytest.raises(RuntimeError, match="measurement tag"):
        testimage.image_tag()


class _NoDocker:
    """A ``Docker`` that must never be called."""

    def run(
        self, argv: Sequence[str], timeout: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        raise AssertionError(f"unexpected docker call: {argv}")

    def spawn(self, argv: Sequence[str], stdout: BinaryIO) -> subprocess.Popen[bytes]:
        raise AssertionError(f"unexpected docker call: {argv}")


class _FakeAdapter:
    """An ``MmtProbeAdapter`` stand-in: ``__init__`` raises ``InvalidValue``
    for a tag that is absent — i.e. not in ``present`` — and ``build``
    creates it."""

    present: set[str]
    calls: list[tuple[str, str]]

    def __init__(self, image: str, *, docker: object = None) -> None:
        self.calls.append(("init", image))
        if image not in self.present:
            raise InvalidValue(f"the tag {image!r} is absent")

    @classmethod
    def build(cls, tag: str, *, docker: object = None) -> None:
        cls.calls.append(("build", tag))
        cls.present.add(tag)


def test_probe_adapter_builds_only_the_resolved_tag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ``:local`` exists, the resolved tag does not: the absent case.
    _FakeAdapter.present = {DEFAULT_IMAGE}
    _FakeAdapter.calls = []
    monkeypatch.setattr(testimage, "MmtProbeAdapter", _FakeAdapter)

    testimage.probe_adapter("mmt-bench/mmt-probe:scratch", _NoDocker())

    assert _FakeAdapter.calls == [
        ("init", "mmt-bench/mmt-probe:scratch"),
        ("build", "mmt-bench/mmt-probe:scratch"),
        ("init", "mmt-bench/mmt-probe:scratch"),
    ]
    assert ("build", DEFAULT_IMAGE) not in _FakeAdapter.calls


def test_probe_adapter_never_builds_a_present_tag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _FakeAdapter.present = {"mmt-bench/mmt-probe:test"}
    _FakeAdapter.calls = []
    monkeypatch.setattr(testimage, "MmtProbeAdapter", _FakeAdapter)

    testimage.probe_adapter("mmt-bench/mmt-probe:test", _NoDocker())

    assert _FakeAdapter.calls == [("init", "mmt-bench/mmt-probe:test")]
