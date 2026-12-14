"""The quiet-host ``mmt-probe`` pause: every path unpauses (review B1).

The subprocess tests run ``runner.run_campaign`` for real — the signal
handlers install for the process — with a fake ``docker`` on ``PATH``
that logs every call. Each scenario arms one fault — a planted raise or
a real SIGINT/SIGTERM/SIGHUP — at one step from just before the pause to
the end of the ``finally`` (``_pause_stack_probe``, ``perf.Probe()``,
``perf.enable_note``, ``offline.tmpfs_dir()``, ``_getaffinity``,
``collect_sut``, ``run_cell``, ``render_dir``,
``_unpause_stack_probe``). The docker log is the verdict: a run that
paused the stack's ``mmt-probe`` must also log ``unpause mmt-probe``.

The unit tests pin the helper's contract with a fake ``docker_run``
(review L3): an already-paused probe is never touched, and a failed
``docker unpause`` is loud.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from campaignfiles import campaign_doc, layout
from fakeadapter import FakeAdapter
from modelsrc import quiet as quiet_source
from sutfixtures import replay

from mbench import adapters, matrix, runner

TESTS = Path(__file__).resolve().parent
DRIVER = TESTS / "probe_pause_driver.py"
CLOCK = datetime(2026, 1, 5, 12, 0, 0, tzinfo=UTC)

#: The fake ``docker``: logs every call to ``DOCKER_LOG``, answers the
#: probe-state inspect with ``INSPECT_STATE`` (a running, unpaused
#: ``mmt-probe`` by default), and sends ``DOCKER_KILL_SIG`` to its parent
#: when the call is ``DOCKER_KILL_ON`` — a real signal delivered while
#: the harness waits on the ``docker`` subprocess.
FAKE_DOCKER = """#!/bin/sh
echo "$@" >> "$DOCKER_LOG"
if [ "$1" = "inspect" ]; then
  printf '%s\\n' "${INSPECT_STATE:-true false}"
fi
if [ -n "$DOCKER_KILL_ON" ] && [ "$1" = "$DOCKER_KILL_ON" ]; then
  kill -"${DOCKER_KILL_SIG:-TERM}" "$PPID" 2>/dev/null
fi
if [ "$1" = "unpause" ]; then
  sleep "${UNPAUSE_SLEEP:-0}"
  exit "${UNPAUSE_RC:-0}"
fi
exit 0
"""

#: scenario -> env for the fake docker / the driver.
SCENARIO_ENV: dict[str, dict[str, str]] = {
    "normal": {},
    "pre_pause_sigterm": {},
    "inspect_sigterm": {"DOCKER_KILL_ON": "inspect", "DOCKER_KILL_SIG": "TERM"},
    "pause_sigterm": {"DOCKER_KILL_ON": "pause", "DOCKER_KILL_SIG": "TERM"},
    "pause_sighup": {"DOCKER_KILL_ON": "pause", "DOCKER_KILL_SIG": "HUP"},
    "pause_sigint": {"DOCKER_KILL_ON": "pause", "DOCKER_KILL_SIG": "INT"},
    "perf_probe_raise": {},
    "perf_probe_sigterm": {},
    "enable_note_sighup": {},
    "tmpfs_sigterm": {},
    "tmpfs_raise": {},
    "getaffinity_sighup": {},
    "getaffinity_raise": {},
    "collect_sigterm": {},
    "collect_raise": {},
    "cell_sigint": {},
    "finally_sighup": {},
    "unpause_sighup": {},
    "already_paused": {"INSPECT_STATE": "true true"},
    "unpause_fails": {"UNPAUSE_RC": "1"},
}


def _run_scenario(tmp_path: Path, scenario: str) -> tuple[list[str], str]:
    """Run the driver in a subprocess; return the docker log and stdout."""
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    docker = fakebin / "docker"
    docker.write_text(FAKE_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    log = tmp_path / "docker.log"
    env = dict(os.environ)
    env["PATH"] = f"{fakebin}{os.pathsep}{env['PATH']}"
    env["DOCKER_LOG"] = str(log)
    env.update(SCENARIO_ENV[scenario])
    proc = subprocess.run(
        [sys.executable, str(DRIVER), scenario],
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
    )
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    out = f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}\nexit: {proc.returncode}"
    return calls, out


@pytest.mark.parametrize("scenario", sorted(SCENARIO_ENV))
def test_a_pause_window_fault_still_unpauses(tmp_path: Path, scenario: str) -> None:
    """Every path that pauses the probe unpauses it (review B1).

    On the reviewed head the ``docker pause`` ran before the signal
    handlers and the ``try``/``finally`` that owns the unpause, so the
    raise/signal cases left ``pause mmt-probe`` the last line of the log.
    """
    calls, out = _run_scenario(tmp_path, scenario)
    assert "unpause mmt-probe" in calls or "pause mmt-probe" not in calls, (
        f"{scenario}: the probe was paused and never unpaused; calls: {calls}\n{out}"
    )
    if scenario == "already_paused":
        assert "pause mmt-probe" not in calls and "unpause mmt-probe" not in calls


def test_the_normal_window_pauses_unpauses_and_records(tmp_path: Path) -> None:
    calls, out = _run_scenario(tmp_path, "normal")
    assert calls == [
        "inspect -f {{.State.Running}} {{.State.Paused}} mmt-probe",
        "pause mmt-probe",
        "unpause mmt-probe",
    ], out
    assert "EXIT clean" in out
    # review L2: the record proves the window ran with the probe paused.
    assert 'STACK_PROBE {"container": "mmt-probe", "state": "paused"}' in out


def test_an_already_paused_probe_records_already_paused(tmp_path: Path) -> None:
    calls, out = _run_scenario(tmp_path, "already_paused")
    assert 'STACK_PROBE {"container": "mmt-probe", "state": "already_paused"}' in out
    assert calls == ["inspect -f {{.State.Running}} {{.State.Paused}} mmt-probe"]


def test_a_failed_unpause_is_loud_in_the_driver(tmp_path: Path) -> None:
    calls, out = _run_scenario(tmp_path, "unpause_fails")
    assert "unpause mmt-probe" in calls  # the attempt was made
    assert "unpause it manually" in out  # and its failure is loud


# --- the helper's contract, unit level (review L3) -----------------------------


def _docker(
    calls: list[list[str]],
    *,
    inspect_rc: int = 0,
    inspect_out: bytes = b"true false\n",
    pause_rc: int = 0,
    unpause_rc: int = 0,
) -> Any:
    """A fake ``docker_run``: logs argv, answers the probe-state inspect."""

    def run(
        argv: Sequence[str], timeout: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        calls.append(list(argv))
        if argv[0] == "inspect":
            return subprocess.CompletedProcess(argv, inspect_rc, inspect_out, b"No such container")
        if argv[0] == "pause":
            return subprocess.CompletedProcess(argv, pause_rc, b"", b"pause: boom")
        if argv[0] == "unpause":
            return subprocess.CompletedProcess(argv, unpause_rc, b"", b"unpause: boom")
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    return run


def _quiet_campaign(tmp_path: Path) -> matrix.Campaign:
    parts = layout(tmp_path, campaign_doc([{"label": "x"}], quiet_host=True))
    return matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])


def _run(campaign: matrix.Campaign, tmp_path: Path, **kwargs: Any) -> runner.CampaignOutcome:
    logs: list[str] = []
    errs: list[str] = []
    outcome = runner.run_campaign(
        campaign,
        results_dir=tmp_path / "results",
        adapters={"fake": FakeAdapter},
        collect=replay,
        model_source=kwargs.pop("model_source", quiet_source()),
        clock=lambda: CLOCK,
        monotonic=iter(range(10**6)).__next__,
        out=logs.append,
        err=errs.append,
        **kwargs,
    )
    outcome.logs = logs  # type: ignore[attr-defined]
    outcome.errs = errs  # type: ignore[attr-defined]
    return outcome


def _host_record(outcome: runner.CampaignOutcome) -> dict[str, Any]:
    assert outcome.sut_file is not None
    record: dict[str, Any] = json.loads(outcome.sut_file.read_text(encoding="utf-8"))
    return record


def test_quiet_host_records_the_pause_state_in_the_sut(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # review L2: the run's SUT record proves the probe was paused.
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)
    calls: list[list[str]] = []
    outcome = _run(_quiet_campaign(tmp_path), tmp_path, docker_run=_docker(calls))
    record = _host_record(outcome)
    assert record["noise"]["stack_probe"] == {
        "container": "mmt-probe",
        "state": "paused",
    }
    # and the run-scope record embeds the same fact
    run = json.loads(outcome.run_files[0].read_text(encoding="utf-8"))
    assert run["sut"]["noise"]["stack_probe"]["state"] == "paused"
    assert [c[0] for c in calls] == ["inspect", "pause", "unpause"]


def test_an_already_paused_probe_is_never_touched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # review L3: a pause that belongs to someone else stays — no pause,
    # no unpause — and the record says so (L2).
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)
    calls: list[list[str]] = []
    outcome = _run(
        _quiet_campaign(tmp_path),
        tmp_path,
        docker_run=_docker(calls, inspect_out=b"true true\n"),
    )
    assert [c[0] for c in calls] == ["inspect"]
    record = _host_record(outcome)
    assert record["noise"]["stack_probe"] == {
        "container": "mmt-probe",
        "state": "already_paused",
    }


def test_a_failed_unpause_is_loud_and_nonzero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # review L3: a failed ``docker unpause`` must never pass silently.
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)
    calls: list[list[str]] = []
    outcome = _run(
        _quiet_campaign(tmp_path),
        tmp_path,
        docker_run=_docker(calls, unpause_rc=1),
    )
    assert [c[0] for c in calls] == ["inspect", "pause", "unpause"]
    assert any(
        "docker unpause mmt-probe failed" in e and "unpause it manually" in e
        for e in outcome.errs  # type: ignore[attr-defined]
    )


def test_a_failed_pause_leaves_nothing_to_undo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)
    calls: list[list[str]] = []
    outcome = _run(
        _quiet_campaign(tmp_path),
        tmp_path,
        docker_run=_docker(calls, pause_rc=1),
    )
    assert [c[0] for c in calls] == ["inspect", "pause"]
    record = _host_record(outcome)
    assert record["noise"]["stack_probe"]["state"] == "not_paused"
    assert any("docker pause mmt-probe failed" in e for e in outcome.errs)  # type: ignore[attr-defined]


def test_an_absent_probe_pauses_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)
    calls: list[list[str]] = []
    outcome = _run(
        _quiet_campaign(tmp_path),
        tmp_path,
        docker_run=_docker(calls, inspect_rc=1),
    )
    assert [c[0] for c in calls] == ["inspect"]
    assert _host_record(outcome)["noise"]["stack_probe"]["state"] == "not_paused"


def test_a_non_quiet_campaign_keeps_the_stack_probe_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)
    parts = layout(tmp_path, campaign_doc([{"label": "x"}]))
    campaign = matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])
    calls: list[list[str]] = []
    outcome = _run(campaign, tmp_path, docker_run=_docker(calls))
    assert calls == []  # a non-quiet campaign never talks to docker
    marker = _host_record(outcome)["noise"]["stack_probe"]
    assert marker["unavailable"] == "not_applicable"
