"""Access to the LGram fixtures under ``tests/fixtures/lgram/``.

``sources.json`` is a sanitised :class:`~mbench.hostsrc.RecordingSource`
snapshot of one ``mbench sut`` run on LGram, the x86 bench host (#57).
``sut.json`` is the record the collector builds when it replays that snapshot;
regenerate it with ``MBENCH_REGEN_FIXTURES=1``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

from mbench import sut
from mbench.hostsrc import SnapshotSource

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "lgram"
SOURCES = FIXTURES / "sources.json"
GOLDEN = FIXTURES / "sut.json"
ALIAS = "lgram"

HARNESS = sut.HarnessInfo(
    mbench_version="0.1.0",
    mbench_commit="0" * 40,
    mbench_dirty=False,
    python_version="3.12.0",
    python_implementation="CPython",
)


@cache
def snapshot() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(SOURCES.read_text(encoding="utf-8"))
    return data


def source() -> SnapshotSource:
    return SnapshotSource(snapshot())


def fixed_clock() -> datetime:
    return datetime(2026, 11, 28, 22, 0, 0, tzinfo=UTC)


def replay_options(**overrides: Any) -> sut.Options:
    options = sut.Options(alias=ALIAS, harness=HARNESS, clock=fixed_clock)
    for key, value in overrides.items():
        setattr(options, key, value)
    return options


def replay(**overrides: Any) -> dict[str, Any]:
    return sut.collect(source(), replay_options(**overrides))
