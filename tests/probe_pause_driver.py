"""Subprocess driver for the quiet-host pause-window proof (review B1).

``tests/test_probe_pause.py`` runs this as ``<python>
probe_pause_driver.py SCENARIO`` with a fake ``docker`` on PATH
(``DOCKER_LOG`` collects its argv). Each scenario arms one fault — a
planted raise or a real SIGINT/SIGTERM/SIGHUP — at one step of
``runner.run_campaign`` from just before the ``docker pause`` to the end
of the ``finally`` (``_pause_stack_probe``, ``perf.Probe()``,
``perf.enable_note``, ``offline.tmpfs_dir()``, ``_getaffinity``,
``collect_sut``, ``run_cell``, ``render_dir``,
``_unpause_stack_probe``). The docker log is the verdict: a run that
paused the stack's ``mmt-probe`` must also log the ``unpause``.

After the campaign the driver prints ``STACK_PROBE <json>`` — the
``noise.stack_probe`` of the campaign's SUT record (review L2).
"""

from __future__ import annotations

import json
import os
import signal
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaignfiles import campaign_doc, layout
from fakeadapter import FakeAdapter
from modelsrc import quiet as quiet_source
from sutfixtures import replay

from mbench import adapters, matrix, runner
from mbench.metrics import perf
from mbench.modes import offline
from mbench.report import render

adapters.ADAPTERS["fake"] = FakeAdapter

SCENARIO = sys.argv[1]
PERF_SCENARIOS = {"perf_probe_raise", "perf_probe_sigterm", "enable_note_sighup"}

tmp = Path(tempfile.mkdtemp(prefix="pause58-"))
doc = campaign_doc([{"label": "x"}], quiet_host=True, perf=SCENARIO in PERF_SCENARIOS)
parts = layout(tmp, doc)
campaign = matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])


def selfkill(signum: int) -> None:
    os.kill(os.getpid(), signum)


def collect() -> dict[str, Any]:
    if SCENARIO == "collect_sigterm":
        selfkill(signal.SIGTERM)
    elif SCENARIO == "collect_raise":
        raise RuntimeError("planted: collect_sut blew up")
    return replay()


kwargs: dict[str, Any] = {}
if SCENARIO == "pre_pause_sigterm":
    real_pause = runner._pause_stack_probe

    def pause_then(*a: Any, **k: Any) -> None:
        selfkill(signal.SIGTERM)
        real_pause(*a, **k)

    vars(runner)["_pause_stack_probe"] = pause_then
elif SCENARIO in PERF_SCENARIOS:
    real_probe = perf.Probe
    if SCENARIO == "perf_probe_raise":

        def probe_boom() -> perf.Probe:
            raise RuntimeError("planted: perf.Probe blew up")

        vars(perf)["Probe"] = probe_boom
    elif SCENARIO == "perf_probe_sigterm":

        def probe_sigterm() -> perf.Probe:
            selfkill(signal.SIGTERM)
            return real_probe.disabled("planted")

        vars(perf)["Probe"] = probe_sigterm
    elif SCENARIO == "enable_note_sighup":

        def probe_disabled() -> perf.Probe:
            return real_probe.disabled("planted")

        def note_sighup(*a: Any, **k: Any) -> list[str]:
            selfkill(signal.SIGHUP)
            return real_note(*a, **k)

        real_note = perf.enable_note
        vars(perf)["Probe"] = probe_disabled
        vars(perf)["enable_note"] = note_sighup
elif SCENARIO == "tmpfs_sigterm":

    def tmpfs_sig(*a: Any, **k: Any) -> Path | None:
        selfkill(signal.SIGTERM)
        return None

    vars(offline)["tmpfs_dir"] = tmpfs_sig
elif SCENARIO == "tmpfs_raise":

    def tmpfs_boom(*a: Any, **k: Any) -> Path | None:
        raise RuntimeError("planted: tmpfs_dir blew up")

    vars(offline)["tmpfs_dir"] = tmpfs_boom
elif SCENARIO in {"getaffinity_sighup", "getaffinity_raise"}:
    real_getaffinity = runner._getaffinity
    kwargs["pin_harness"] = True
    if SCENARIO == "getaffinity_sighup":

        def getaffinity_sig(pid: int) -> set[int]:
            selfkill(signal.SIGHUP)
            assert real_getaffinity is not None
            return real_getaffinity(pid)

        vars(runner)["_getaffinity"] = getaffinity_sig
    else:

        def getaffinity_boom(pid: int) -> set[int]:
            raise RuntimeError("planted: sched_getaffinity blew up")

        vars(runner)["_getaffinity"] = getaffinity_boom
elif SCENARIO == "cell_sigint":
    real_cell = runner.run_cell

    def cell_sig(*a: Any, **k: Any) -> Any:
        selfkill(signal.SIGINT)
        return real_cell(*a, **k)

    vars(runner)["run_cell"] = cell_sig
elif SCENARIO == "finally_sighup":
    real_render = render.render_dir

    def render_sig(*a: Any, **k: Any) -> str:
        selfkill(signal.SIGHUP)
        return real_render(*a, **k)

    vars(render)["render_dir"] = render_sig
elif SCENARIO == "unpause_sighup":
    real_unpause = runner._unpause_stack_probe

    def unpause_sig(*a: Any, **k: Any) -> None:
        selfkill(signal.SIGHUP)
        real_unpause(*a, **k)

    vars(runner)["_unpause_stack_probe"] = unpause_sig

outcome: runner.CampaignOutcome | None
try:
    outcome = runner.run_campaign(
        campaign,
        results_dir=tmp / "results",
        adapters={"fake": FakeAdapter},
        collect=collect,
        model_source=quiet_source(),
        clock=lambda: datetime(2026, 1, 5, tzinfo=UTC),
        monotonic=iter(range(10**6)).__next__,
        out=lambda s: print("OUT", s),
        err=lambda s: print("ERR", s),
        **kwargs,
    )
except BaseException as exc:
    print(f"EXIT {type(exc).__name__}: {exc}")
    outcome = None
else:
    print("EXIT clean")

# The record of the measured window says how the probe stood (L2).
results = tmp / "results"
if results.exists():
    for sut_file in sorted(results.rglob("sut*.json")):
        noise = json.loads(sut_file.read_text(encoding="utf-8")).get("noise", {})
        print("STACK_PROBE", json.dumps(noise.get("stack_probe"), sort_keys=True))
        break
