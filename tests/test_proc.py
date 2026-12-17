"""Per-core background-load accounting (#59).

Synthetic /proc/stat snapshots and cgroup trees: normal and over-limit
windows, a pass too short to resolve, a multi-core cpuset, counter wrap
and a missing cgroup file, the attribution bases (task deltas, cpu.stat
scaling, usage spread over busy), and the wiring through ``run_pass`` and
``run_campaign``.
"""

from __future__ import annotations

import itertools
import json
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from campaignfiles import campaign_doc, layout, make_pcap
from fakeadapter import FakeAdapter, FakeProcess
from sutfixtures import replay

from mbench import adapters, matrix, runner, sut
from mbench.adapters.base import Counters, Ruleset
from mbench.metrics import proc
from mbench.modes import offline

HZ = 100
CLOCK = datetime(2026, 1, 5, 12, 0, 0, tzinfo=UTC)


def _probe(**kwargs: Any) -> proc.Probe:
    return proc.Probe(user_hz=HZ, **kwargs)


def _stat(at: float, cpus: dict[int, tuple[int, int]]) -> proc.StatSnap:
    """A stat snapshot; ``cpus`` maps cpu -> (busy, idle) delta-free totals."""
    return proc.StatSnap(at, {c: proc.CpuJiffies(b, b + i) for c, (b, i) in cpus.items()})


def _task(
    tid: int, ticks: int, cpu: int, *, starttime: int = 100, tgid: int = 50
) -> proc.TaskJiffies:
    return proc.TaskJiffies(tgid, tid, starttime, ticks, cpu)


def _snap(
    at: float,
    tasks: Sequence[proc.TaskJiffies],
    usage_usec: int | None = None,
    peak_rss: int | None = None,
) -> proc.TaskSnap:
    return proc.TaskSnap(at, {t.tid: t for t in tasks}, usage_usec, peak_rss)


def _task_stat(tid: int, utime: int, stime: int, starttime: int, cpu: int) -> str:
    """A ``/proc/<tgid>/task/<tid>/stat`` line; fields land at their indexes."""
    rest = ["0"] * 50
    rest[0] = "S"  # field 3: state
    rest[11] = str(utime)  # field 14
    rest[12] = str(stime)  # field 15
    rest[19] = str(starttime)  # field 22
    rest[36] = str(cpu)  # field 39: processor
    return f"{tid} (mmt probe) {' '.join(rest)}\n"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# --- the parsers -----------------------------------------------------------


def test_parse_proc_stat_counts_busy_and_total() -> None:
    text = (
        "cpu  100 0 50 700 10 5 5 0 0 0\n"
        "cpu0 10 0 5 80 5 0 0 0 3 0\n"
        "cpu1 0 20 5 60 10 2 2 1 0 0\n"
        "intr 1 2 3\n"
    )
    cpus = proc.parse_proc_stat(text)
    # the aggregate "cpu" line and non-cpu lines are skipped; guest jiffies
    # are inside user/nice, so busy = user+nice+system+irq+softirq+steal.
    assert cpus == {0: proc.CpuJiffies(15, 100), 1: proc.CpuJiffies(30, 100)}


def test_parse_cpu_line_tolerates_short_lines() -> None:
    # an old kernel may print fewer fields: missing ones are zero
    assert proc.parse_cpu_line("cpu2 1 2 3 4\n") == (2, proc.CpuJiffies(6, 10))
    assert proc.parse_cpu_line("bogo 1 2 3\n") is None


def test_parse_task_stat_reads_the_fields_after_comm() -> None:
    task = proc.parse_task_stat(_task_stat(42, 70, 30, 12345, 7), 1000, 42)
    assert task == proc.TaskJiffies(1000, 42, 12345, 100, 7)


def test_parse_keyval_reads_a_cpu_stat() -> None:
    parsed = proc.parse_keyval("usage_usec 250000\nnr_periods 0\nuser_usec 200000\n")
    assert parsed["usage_usec"] == 250000 and parsed["user_usec"] == 200000


# --- account(): shares over the window -------------------------------------


def test_a_clean_pass_reports_a_low_background_share() -> None:
    probe = _probe()
    before = _stat(100.0, {0: (100, 400)})
    after = _stat(102.0, {0: (150, 550)})  # a 200-tick window, 50 busy
    snaps = [
        _snap(100.1, [_task(1, 0, 0)]),
        _snap(102.0, [_task(1, 45, 0)], usage_usec=450_000),
    ]
    rec = probe.account(before, after, snaps, [0])
    # busy 50 - tool 45 (the task's 45 ticks == the cgroup's 0.45 s) = 5/200
    assert rec["cores"] == {"0": 0.025}
    assert rec["max"] == 0.025
    assert rec["resolved"] is True
    assert rec["over_limit"] is False
    assert rec["basis"] == "proc_stat+task_cpu+cpu.stat"
    assert rec["window_ticks"] == 200
    assert rec["tool_ticks"] == 45.0
    assert rec["busy_ticks"] == 50


def test_an_over_limit_pass_flags() -> None:
    probe = _probe()
    snaps = [
        _snap(0.1, [_task(1, 0, 0)]),
        _snap(2.0, [_task(1, 20, 0)], usage_usec=200_000),
    ]
    rec = probe.account(_stat(0, {0: (0, 0)}), _stat(2.0, {0: (60, 140)}), snaps, [0])
    # (60 - 20) / 200 = 20 % of the window was not the tool's
    assert rec["cores"]["0"] == 0.2
    assert rec["max"] == 0.2
    assert rec["over_limit"] is True


def test_a_pass_too_short_to_resolve_is_never_zero() -> None:
    probe = _probe()
    # a 6-jiffy window (60 ms at 100 Hz): one jiffy of error is 17 % of share
    snaps = [
        _snap(0.02, [_task(1, 5, 0)]),
        _snap(0.05, [_task(1, 6, 0)], usage_usec=60_000),
    ]
    rec = probe.account(_stat(0, {0: (0, 0)}), _stat(0.06, {0: (6, 0)}), snaps, [0])
    assert rec["resolved"] is False
    assert rec["resolution"] == pytest.approx(1 / 6, abs=1e-6)
    assert rec["cores"]["0"] == 0.0  # measured, kept for forensics
    assert rec["max"] is None  # but never a clean 0 %
    assert rec["over_limit"] is False
    assert "jiffies" in str(rec["reason"])


def test_an_unresolved_pass_still_flags_a_certified_spike() -> None:
    probe = _probe()
    # the tool proved 1 jiffy on a 5-jiffy busy window: 80 % measured,
    # minus the 20 % resolution it is still over the 5 % limit
    snaps = [_snap(0.04, [_task(1, 1, 0)], usage_usec=10_000)]
    rec = probe.account(_stat(0, {0: (0, 0)}), _stat(0.05, {0: (5, 0)}), snaps, [0])
    assert rec["resolved"] is False
    assert rec["cores"]["0"] == 0.8
    assert rec["over_limit"] is True
    assert rec["max"] == 0.8


def test_a_multi_core_cpuset_reports_each_core() -> None:
    probe = _probe()
    before = _stat(0, {0: (10, 90), 1: (10, 90), 2: (10, 90)})
    after = _stat(1.0, {0: (60, 240), 1: (40, 260), 2: (30, 270)})
    snaps = [
        _snap(0.5, [_task(1, 28, 0), _task(2, 18, 1)]),
        _snap(0.9, [_task(1, 50, 0), _task(2, 30, 1)], usage_usec=800_000),
    ]
    rec = probe.account(before, after, snaps, [0, 1, 2])
    # the tool's 50+30 ticks sit at the edge of cpu0/cpu1's busy deltas
    # (clamped at 0); cpu2's 20 busy jiffies were all background
    assert rec["cores"] == {"0": 0.0, "1": 0.0, "2": 0.1}
    assert rec["max"] == 0.1
    assert rec["over_limit"] is True


def test_a_wrapped_counter_marks_the_core() -> None:
    probe = _probe()
    before = _stat(0, {0: (500, 100), 1: (10, 90)})
    after = _stat(1.0, {0: (10, 50), 1: (30, 270)})  # cpu0 was reset
    snaps = [_snap(0.5, [_task(1, 5, 1)], usage_usec=50_000)]
    rec = probe.account(before, after, snaps, [0, 1])
    assert rec["cores"]["0"] is None
    assert rec["cores"]["1"] == 0.075  # (20 - 5) / 200
    assert rec["warnings"] == ["cpu 0: /proc/stat counters went backwards (wrapped or reset)"]


def test_a_missing_cpu_in_a_snapshot_marks_the_core() -> None:
    probe = _probe()
    before = _stat(0, {0: (0, 0)})
    after = _stat(1.0, {})  # cpu0 vanished (offlined)
    snaps = [_snap(0.5, [_task(1, 5, 0)], usage_usec=50_000)]
    rec = probe.account(before, after, snaps, [0])
    assert rec["cores"]["0"] is None
    assert "cpu 0: absent from a /proc/stat snapshot" in rec["warnings"]


# --- the attribution bases ---------------------------------------------------


def test_task_deltas_scale_to_the_cgroup_total() -> None:
    probe = _probe()
    # the sampler saw half the tool's cpu (short-lived tasks died between
    # samples): cpu.stat's usage is authoritative, it scales the attribution
    snaps = [
        _snap(0.5, [_task(1, 0, 0)]),
        _snap(3.9, [_task(1, 50, 0)], usage_usec=1_000_000),
    ]
    rec = probe.account(_stat(0, {0: (0, 0)}), _stat(4.0, {0: (200, 200)}), snaps, [0])
    # attributed 50 ticks scaled to usage's 100 -> bg (200-100)/400 = 25 %
    assert rec["cores"]["0"] == 0.25
    assert rec["tool_ticks"] == 100.0
    assert rec["basis"] == "proc_stat+task_cpu+cpu.stat"


def test_usage_spreads_over_busy_when_no_task_was_readable() -> None:
    probe = _probe()
    # cgroup.procs came up empty at every sample (a teardown race) but
    # cpu.stat was read: its total spreads over the cores' busy jiffies
    before = _stat(0, {0: (0, 0), 1: (0, 0)})
    after = _stat(2.0, {0: (150, 50), 1: (50, 150)})
    snaps = [_snap(0.5, [], usage_usec=1_000_000)]
    rec = probe.account(before, after, snaps, [0, 1])
    # 100 usage ticks spread 3:1 over the busy (150:50): cpu0 75, cpu1 25
    assert rec["basis"] == "proc_stat+cpu.stat"
    assert rec["cores"] == {"0": 0.375, "1": 0.125}


def test_a_migrating_task_attributes_to_the_later_core() -> None:
    probe = _probe()
    snaps = [
        _snap(0.5, [_task(1, 20, 0)]),
        _snap(1.0, [_task(1, 90, 1)], usage_usec=900_000),
    ]
    before = _stat(0, {0: (0, 0), 1: (0, 0)})
    after = _stat(2.0, {0: (50, 150), 1: (150, 50)})
    rec = probe.account(before, after, snaps, [0, 1])
    # the 20 first-seen ticks were burned on cpu0, the 70-tick delta lands
    # on cpu1 (where the later sample saw the task): the tool leaves
    # (50-20)/200 on cpu0 and (150-70)/200 on cpu1 of background
    assert rec["cores"] == {"0": 0.15, "1": 0.4}


def test_a_first_sight_counts_the_tasks_cumulative_ticks() -> None:
    probe = _probe()
    # the task was born with the pass: its cumulative ticks at first sight
    # were all burned inside the window
    snaps = [_snap(0.9, [_task(1, 40, 0)], usage_usec=400_000)]
    rec = probe.account(_stat(0, {0: (0, 0)}), _stat(1.0, {0: (100, 100)}), snaps, [0])
    assert rec["cores"]["0"] == 0.3  # (100 - 40) / 200


def test_pid_reuse_does_not_double_count() -> None:
    probe = _probe()
    snaps = [
        _snap(0.5, [_task(1, 20, 0, starttime=100)]),
        # tid 1 died and its number was reused: a new starttime — the
        # cumulative 30 ticks of the NEW task are a fresh count, not a delta
        _snap(1.0, [_task(1, 30, 0, starttime=500)], usage_usec=500_000),
    ]
    rec = probe.account(_stat(0, {0: (0, 0)}), _stat(2.0, {0: (100, 100)}), snaps, [0])
    # attributed 20 + 30 = 50 -> bg (100-50)/200
    assert rec["cores"]["0"] == 0.25
    assert rec["tool_ticks"] == 50.0


def test_tasks_without_cpu_stat_use_the_raw_deltas() -> None:
    probe = _probe()
    snaps = [_snap(0.5, [_task(1, 10, 0)]), _snap(1.0, [_task(1, 30, 0)])]
    rec = probe.account(_stat(0, {0: (0, 0)}), _stat(2.0, {0: (100, 100)}), snaps, [0])
    assert rec["basis"] == "proc_stat+task_cpu"
    # first sight 10 + delta 20 = 30 ticks of the tool's -> (100 - 30) / 200
    assert rec["cores"]["0"] == 0.35
    assert rec["tool_ticks"] == 30.0


def test_an_idle_tool_leaves_every_busy_jiffy_as_background() -> None:
    probe = _probe()
    # the task was seen, never moved, and cpu.stat read a zero total
    snaps = [_snap(0.5, [_task(1, 0, 0)]), _snap(1.0, [_task(1, 0, 0)], usage_usec=0)]
    rec = probe.account(_stat(0, {0: (0, 0)}), _stat(2.0, {0: (50, 150)}), snaps, [0])
    assert rec["cores"]["0"] == 0.25
    assert rec["tool_ticks"] == 0.0


def test_an_over_attributed_core_is_warned_not_a_clean_zero() -> None:
    # adversarial A: the scaled attribution claims 100 tool jiffies on a
    # core whose busy delta was 30 — a clamped 0 % could hide real
    # background, so the core is marked unreadable instead (#60).
    probe = _probe()
    snaps = [
        _snap(0.1, [_task(1, 0, 5)]),
        _snap(1.0, [_task(1, 100, 5)], usage_usec=1_000_000),
    ]
    rec = probe.account(_stat(0, {5: (0, 0)}), _stat(1.0, {5: (30, 170)}), snaps, [5])
    assert rec["cores"] == {"5": None}
    assert rec["max"] is None
    assert rec["over_limit"] is False
    assert any("cpu 5" in w for w in rec["warnings"])


def test_a_sub_jiffy_over_attribution_stays_quantization() -> None:
    # ~1 jiffy of excess is expected noise (observed live: 2.6 > 2):
    # the share clamps at 0 with no warning
    probe = _probe()
    snaps = [_snap(0.9, [_task(1, 10, 5)], usage_usec=306_000)]
    rec = probe.account(_stat(0, {5: (0, 0)}), _stat(1.0, {5: (30, 170)}), snaps, [5])
    # attributed 10 ticks scaled to usage's 30.6 -> excess 0.6 < 1 jiffy
    assert rec["cores"] == {"5": 0.0}
    assert rec["tool_ticks"] == 30.6
    assert "warnings" not in rec


def test_an_over_attributed_core_does_not_sink_the_others() -> None:
    probe = _probe()
    before = _stat(0, {0: (0, 0), 1: (0, 0)})
    after = _stat(1.0, {0: (30, 170), 1: (50, 150)})
    snaps = [
        _snap(0.1, [_task(1, 0, 0), _task(2, 0, 1)]),
        _snap(1.0, [_task(1, 100, 0), _task(2, 20, 1)], usage_usec=1_200_000),
    ]
    rec = probe.account(before, after, snaps, [0, 1])
    # cpu0's attribution overshot (120·(100/120) > 30); cpu1's is real
    assert rec["cores"] == {"0": None, "1": 0.15}  # (50 - 20) / 200
    assert rec["max"] == 0.15
    assert any("cpu 0" in w for w in rec["warnings"])


def test_the_spread_basis_warns_on_over_attribution() -> None:
    # adversarial D: cpu.stat's total spread over the busy cores can charge
    # a core more than its delta — the same warning, on the coarser basis
    probe = _probe()
    before = _stat(0, {0: (0, 0), 1: (0, 0)})
    after = _stat(2.0, {0: (10, 190), 1: (30, 170)})
    snaps = [_snap(0.5, [], usage_usec=2_000_000)]  # 200 ticks vs 40 busy
    rec = probe.account(before, after, snaps, [0, 1])
    assert rec["basis"] == "proc_stat+cpu.stat"
    assert rec["cores"] == {"0": None, "1": None}
    assert len(rec["warnings"]) == 2
    assert rec["max"] is None


def test_the_max_is_rounded_like_the_cores() -> None:
    probe = _probe()
    snaps = [_snap(0.5, [_task(1, 0, 0)], usage_usec=0)]
    rec = probe.account(_stat(0, {0: (0, 0)}), _stat(1.0, {0: (47, 103)}), snaps, [0])
    # 47/150 = 0.31333... -> 0.3133, the same rounding the cores get
    assert rec["cores"] == {"0": 0.3133}
    assert rec["max"] == 0.3133


# --- markers -----------------------------------------------------------------


def test_an_unpinned_cell_is_not_applicable() -> None:
    rec = _probe().account(sut.unavailable("error", "anything"), _stat(0, {}), [], ())
    assert rec["unavailable"] == "not_applicable"
    assert "unpinned" in rec["reason"]


def test_an_unreadable_proc_stat_propagates_its_marker(tmp_path: Path) -> None:
    probe = _probe(stat_path=tmp_path / "nope")
    before = probe.stat()
    assert isinstance(before, dict) and before["unavailable"] == "error"
    snaps = [_snap(0.5, [_task(1, 5, 0)])]
    rec = probe.account(before, _stat(1.0, {0: (10, 90)}), snaps, [0])
    assert rec == before


def test_a_handle_without_a_source_is_not_supported() -> None:
    probe = _probe()
    before, after = _stat(0, {0: (0, 0)}), _stat(1.0, {0: (50, 150)})
    for watch in (None, proc.Watch(source="")):
        rec = probe.account(before, after, [], [0], watch)
        assert rec["unavailable"] == "not_supported"
        assert "no cgroup or pid" in rec["reason"]


def test_a_missing_cgroup_file_is_an_error_marker() -> None:
    probe = _probe()
    # the cgroup dir was never readable: the watcher collected no sample
    watch = proc.Watch(source="cgroup")
    rec = probe.account(_stat(0, {0: (0, 0)}), _stat(1.0, {0: (50, 150)}), [], [0], watch)
    assert rec["unavailable"] == "error"
    assert "cgroup" in rec["reason"]


def test_a_pid_watch_reason_names_the_pid_source() -> None:
    # a bare-process handle samples /proc/<pid>/task: the reason names the
    # real source, not "the run container's cgroup" (#60)
    probe = _probe()
    watch = proc.Watch(source="pid")
    rec = probe.account(_stat(0, {0: (0, 0)}), _stat(1.0, {0: (50, 150)}), [], [0], watch)
    assert rec["unavailable"] == "error"
    assert "pid" in rec["reason"] and "cgroup" not in rec["reason"]


# --- the probe over real files -----------------------------------------------


def test_stat_reads_a_synthetic_proc_stat(tmp_path: Path) -> None:
    path = _write(tmp_path / "stat", "cpu0 10 0 0 90 0 0 0 0 0 0\n")
    snap = _probe(stat_path=path).stat()
    assert isinstance(snap, proc.StatSnap)
    assert snap.cpus[0] == proc.CpuJiffies(10, 100)


def test_task_snap_reads_a_cgroup_tree(tmp_path: Path) -> None:
    cg = tmp_path / "cg" / "system.slice" / "docker-x.scope"
    _write(cg / "cgroup.procs", "1234\n9999\n")
    _write(cg / "cpu.stat", "usage_usec 250000\nuser_usec 200000\n")
    root = tmp_path / "proc"
    _write(root / "1234/task/5/stat", _task_stat(5, 70, 30, 9, 2))
    _write(root / "1234/task/7/stat", _task_stat(7, 10, 0, 9, 0))
    _write(root / "9999/task/9/stat", _task_stat(9, 1, 1, 9, 1))
    probe = _probe(proc_root=root, cgroup_root=tmp_path / "cg")
    snap = probe._task_snap("system.slice/docker-x.scope", None)
    assert snap is not None
    assert snap.usage_usec == 250000
    assert snap.tasks[5] == proc.TaskJiffies(1234, 5, 9, 100, 2)
    assert snap.tasks[7].cpu == 0 and snap.tasks[9].ticks == 2


def test_task_snap_on_a_missing_cgroup_is_none(tmp_path: Path) -> None:
    probe = _probe(cgroup_root=tmp_path)
    assert probe._task_snap("system.slice/docker-gone.scope", None) is None


def test_task_snap_on_a_pid_reads_its_task_dir(tmp_path: Path) -> None:
    root = tmp_path / "proc"
    _write(root / "4242/task/4242/stat", _task_stat(4242, 3, 2, 9, 0))
    probe = _probe(proc_root=root)
    snap = probe._task_snap(None, 4242)
    assert snap is not None and snap.usage_usec is None
    assert snap.tasks[4242].ticks == 5


def test_record_collects_samples_while_the_tool_runs(tmp_path: Path) -> None:
    root = tmp_path / "proc"
    _write(root / "9/task/9/stat", _task_stat(9, 10, 0, 1, 0))
    cg = tmp_path / "cg" / "x.scope"
    _write(cg / "cgroup.procs", "9\n")
    _write(cg / "cpu.stat", "usage_usec 100000\n")
    stat = _write(tmp_path / "stat", "cpu0 0 0 0 0 0 0 0 0 0 0\n")
    probe = _probe(stat_path=stat, proc_root=root, cgroup_root=tmp_path / "cg", poll_s=0.005)
    before = probe.stat()
    watch = probe.watch(cgroup="x.scope")
    time.sleep(0.05)
    _write(stat, "cpu0 60 0 0 140 0 0 0 0 0 0\n")  # busy +60, total +200
    record = probe.record(before, watch, [0])
    assert watch.snaps  # the thread sampled through the window
    assert watch.thread is None or not watch.thread.is_alive()
    # the static task stat: first sight counts its 10 cumulative ticks;
    # usage's 10 ticks scale the attribution to itself
    assert record["cores"] == {"0": 0.25}  # (60 - 10) / 200
    assert record["basis"] == "proc_stat+task_cpu+cpu.stat"
    assert record["resolved"] is True


# --- the pass wiring -----------------------------------------------------------


class _SlowProcess(FakeProcess):
    """A handle that lingers ~80 ms so the watcher collects samples."""

    pid: int | None = None  # what a bare-process handle would expose

    def wait(self, timeout: float | None = None) -> int:
        time.sleep(0.08)
        return super().wait(timeout)


class _ScriptedProbe(proc.Probe):
    """A probe whose ``/proc/stat`` reads are scripted snapshots."""

    def __init__(self, snaps: list[dict[int, proc.CpuJiffies]], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._scripted = snaps
        self._reads = 0

    def stat(self) -> proc.StatSnap:
        snap = self._scripted[min(self._reads, len(self._scripted) - 1)]
        self._reads += 1
        return proc.StatSnap(float(self._reads), snap)


def _ruleset(tmp_path: Path) -> Ruleset:
    ruleset = tmp_path / "rs.so"
    ruleset.write_bytes(b"rules")
    return Ruleset("rs", ruleset)


def test_a_measured_pass_records_the_background(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_pcap(tmp_path, "x.pcap")
    root = tmp_path / "proc"
    _write(root / "4242/task/4242/stat", _task_stat(4242, 30, 10, 1, 0))
    handle = _SlowProcess()
    handle.pid = 4242  # the handle a bare-process adapter exposes
    adapter = FakeAdapter(run_counters=Counters(10, 640, 0))
    monkeypatch.setattr(adapter, "run_offline", lambda *a, **k: handle)
    probe = _ScriptedProbe(
        [{0: proc.CpuJiffies(0, 100)}, {0: proc.CpuJiffies(60, 300)}],
        proc_root=root,
        user_hz=HZ,
        poll_s=0.005,
    )
    outcome = offline.run_pass(
        adapter,
        _ruleset(tmp_path),
        "recommended",
        tmp_path / "wd",
        tmp_path / "x.pcap",
        1,
        (0,),
        5.0,
        bg_probe=probe,
    )
    assert outcome.status == "ok"
    bg = outcome.background
    assert bg is not None
    # busy +60 on cpu0 over a 200-tick window, the tool's 40 ticks -> 10 %
    assert bg["cores"] == {"0": 0.1}
    assert bg["basis"] == "proc_stat+task_cpu"
    assert bg["resolved"] is True and bg["over_limit"] is True


def test_an_unpinned_pass_records_not_applicable(tmp_path: Path) -> None:
    make_pcap(tmp_path, "x.pcap")
    adapter = FakeAdapter(run_counters=Counters(10, 640, 0))
    outcome = offline.run_pass(
        adapter,
        _ruleset(tmp_path),
        "recommended",
        tmp_path / "wd",
        tmp_path / "x.pcap",
        1,
        (),  # unpinned: nothing to account
        5.0,
        bg_probe=_probe(),
    )
    assert outcome.status == "ok"
    assert outcome.background == {
        "unavailable": "not_applicable",
        "reason": "the cell is unpinned: there are no dedicated cores to account",
    }


class _TearingDownProcess(FakeProcess):
    """A handle whose ``wait`` runs a slow teardown after the client exits.

    Mirrors ``_Container.wait``: the client is dead, then the ``--rm``
    teardown poll runs — the ``on_exit`` hook marks the real exit bound
    between the two.
    """

    def __init__(self, events: list[str], teardown_s: float = 0.3) -> None:
        super().__init__()
        self.on_exit: Callable[[], None] | None = None
        self.events = events
        self.teardown_s = teardown_s

    def wait(self, timeout: float | None = None) -> int:
        rc = super().wait(timeout)
        self.events.append("client-exit")
        if self.on_exit is not None:
            self.on_exit()
        time.sleep(self.teardown_s)
        self.events.append("teardown-done")
        return rc


def test_the_window_closes_at_the_client_exit_not_after_teardown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # #60: the --rm teardown poll inside a container handle's wait() must
    # not stretch the background window — _finish_bg runs on the handle's
    # on_exit hook, between the client's death and the teardown slack.
    make_pcap(tmp_path, "x.pcap")
    events: list[str] = []
    handle = _TearingDownProcess(events)
    adapter = FakeAdapter(run_counters=Counters(10, 640, 0))
    monkeypatch.setattr(adapter, "run_offline", lambda *a, **k: handle)
    probe = _ScriptedProbe(
        [{0: proc.CpuJiffies(0, 100)}, {0: proc.CpuJiffies(60, 300)}],
        user_hz=HZ,
        poll_s=0.005,
    )
    record = probe.record

    def logging_record(
        before: proc.StatSnap | proc.Marker,
        watch: proc.Watch | None,
        cpuset: Sequence[int],
    ) -> dict[str, Any]:
        events.append("bg-closed")
        return record(before, watch, cpuset)

    monkeypatch.setattr(probe, "record", logging_record)
    outcome = offline.run_pass(
        adapter,
        _ruleset(tmp_path),
        "recommended",
        tmp_path / "wd",
        tmp_path / "x.pcap",
        1,
        (0,),
        5.0,
        bg_probe=probe,
    )
    assert outcome.status == "ok"
    assert events == ["client-exit", "bg-closed", "teardown-done"]


def test_a_timeout_still_closes_the_window(tmp_path: Path) -> None:
    make_pcap(tmp_path, "x.pcap")
    adapter = FakeAdapter(duration_s=999.0)
    probe = _ScriptedProbe(
        [{0: proc.CpuJiffies(0, 100)}, {0: proc.CpuJiffies(60, 200)}], user_hz=HZ
    )
    outcome = offline.run_pass(
        adapter,
        _ruleset(tmp_path),
        "recommended",
        tmp_path / "wd",
        tmp_path / "x.pcap",
        1,
        (0,),
        0.1,
        bg_probe=probe,
    )
    assert outcome.status == "timeout"
    # the killed container's tasks were never seen: an honest marker, not 0 %
    assert outcome.background == {
        "unavailable": "not_supported",
        "reason": "the run handle exposes no cgroup or pid: the tool's cpu cannot be attributed",
    }


# --- the pass's own resources (#89) -------------------------------------------


def test_resources_read_the_cgroup_totals() -> None:
    probe = _probe()
    watch = proc.Watch(
        source="cgroup",
        snaps=[
            _snap(0.1, [_task(1, 10, 0)], usage_usec=100_000, peak_rss=10_000_000),
            _snap(1.0, [_task(1, 30, 0)], usage_usec=900_000, peak_rss=42_000_000),
        ],
    )
    rec = probe.resources(watch)
    # usage_usec is the container's whole usage — the last sample carries it
    assert rec["cpu_s"] == 0.9 and rec["cpu_basis"] == "cpu.stat"
    # memory.peak is the kernel's own high-water mark
    assert rec["peak_rss_bytes"] == 42_000_000 and rec["rss_basis"] == "memory.peak"
    assert rec["window_s"] == pytest.approx(0.9)


def test_resources_on_a_pid_watch_use_task_deltas_and_vmhwm() -> None:
    probe = _probe()
    watch = proc.Watch(
        source="pid",
        snaps=[
            _snap(0.1, [_task(1, 10, 0)], peak_rss=4_194_304),
            _snap(0.5, [_task(1, 30, 0)], peak_rss=8_388_608),
        ],
    )
    rec = probe.resources(watch)
    # no cpu.stat: 10 first-sight + 20 delta ticks = 30 ticks at 100 Hz
    assert rec["cpu_s"] == pytest.approx(0.3) and rec["cpu_basis"] == "task_cpu"
    assert rec["peak_rss_bytes"] == 8_388_608 and rec["rss_basis"] == "VmHWM"


def test_resources_without_a_source_is_not_supported() -> None:
    for watch in (None, proc.Watch(source="")):
        rec = _probe().resources(watch)
        assert rec["unavailable"] == "not_supported"
        assert "no cgroup or pid" in rec["reason"]


def test_resources_on_a_source_never_read_is_an_error_marker() -> None:
    rec = _probe().resources(proc.Watch(source="cgroup"))
    assert rec["unavailable"] == "error"
    assert "cgroup" in rec["reason"]


def test_resources_keep_null_fields_when_only_tasks_were_seen() -> None:
    # a pid watch whose tasks were seen but whose status was never
    # readable: cpu is measured, the peak RSS is honestly null
    watch = proc.Watch(source="pid", snaps=[_snap(0.1, [_task(1, 5, 0)])])
    rec = _probe().resources(watch)
    assert rec["cpu_s"] == pytest.approx(0.05)
    assert rec["peak_rss_bytes"] is None and rec["rss_basis"] is None


def test_resources_with_no_measurements_at_all_are_nulls_not_zeros() -> None:
    watch = proc.Watch(source="cgroup", snaps=[_snap(0.3, [])])
    rec = _probe().resources(watch)
    assert rec["cpu_s"] is None and rec["cpu_basis"] is None
    assert rec["peak_rss_bytes"] is None and rec["rss_basis"] is None


def test_task_snap_reads_memory_peak(tmp_path: Path) -> None:
    cg = tmp_path / "cg" / "x.scope"
    _write(cg / "cgroup.procs", "1234\n")
    _write(cg / "cpu.stat", "usage_usec 250000\n")
    _write(cg / "memory.peak", "16777216\n")
    probe = _probe(proc_root=tmp_path / "proc", cgroup_root=tmp_path / "cg")
    snap = probe._task_snap("x.scope", None)
    assert snap is not None and snap.peak_rss == 16777216


def test_task_snap_on_a_pid_reads_vmhwm(tmp_path: Path) -> None:
    root = tmp_path / "proc"
    _write(root / "4242/task/4242/stat", _task_stat(4242, 3, 2, 9, 0))
    _write(root / "4242/status", "Name:\tfake\nVmPeak:\t 9000 kB\nVmHWM:\t   2048 kB\n")
    probe = _probe(proc_root=root)
    snap = probe._task_snap(None, 4242)
    assert snap is not None and snap.peak_rss == 2048 * 1024


def test_a_measured_pass_records_the_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_pcap(tmp_path, "x.pcap")
    root = tmp_path / "proc"
    _write(root / "4242/task/4242/stat", _task_stat(4242, 30, 10, 1, 0))
    _write(root / "4242/status", "Name:\tfake\nVmHWM:\t   2048 kB\n")
    handle = _SlowProcess()
    handle.pid = 4242
    adapter = FakeAdapter(run_counters=Counters(10, 640, 0))
    monkeypatch.setattr(adapter, "run_offline", lambda *a, **k: handle)
    probe = _ScriptedProbe(
        [{0: proc.CpuJiffies(0, 100)}, {0: proc.CpuJiffies(60, 300)}],
        proc_root=root,
        user_hz=HZ,
        poll_s=0.005,
    )
    outcome = offline.run_pass(
        adapter,
        _ruleset(tmp_path),
        "recommended",
        tmp_path / "wd",
        tmp_path / "x.pcap",
        1,
        (0,),
        5.0,
        bg_probe=probe,
    )
    assert outcome.status == "ok"
    res = outcome.resources
    assert res is not None
    assert res["source"] == "pid" and res["cpu_basis"] == "task_cpu"
    assert res["cpu_s"] == pytest.approx(0.4)  # the task's 40 ticks at 100 Hz
    assert res["peak_rss_bytes"] == 2048 * 1024 and res["rss_basis"] == "VmHWM"


def test_an_unpinned_pass_records_a_resources_marker_too(tmp_path: Path) -> None:
    # the watch now runs unpinned as well: a source-less handle still gets
    # an honest marker, never a missing field (#89)
    make_pcap(tmp_path, "x.pcap")
    adapter = FakeAdapter(run_counters=Counters(10, 640, 0))
    outcome = offline.run_pass(
        adapter,
        _ruleset(tmp_path),
        "recommended",
        tmp_path / "wd",
        tmp_path / "x.pcap",
        1,
        (),
        5.0,
        bg_probe=_probe(),
    )
    assert outcome.status == "ok"
    assert outcome.resources is not None
    assert outcome.resources["unavailable"] == "not_supported"


@pytest.fixture
def fake_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)


def _campaign(tmp_path: Path, doc: dict[str, Any]) -> matrix.Campaign:
    parts = layout(tmp_path, doc)
    return matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])


def test_a_campaign_records_background_on_measured_passes_only(
    tmp_path: Path, fake_tool: None
) -> None:
    doc = campaign_doc([{"label": "x"}], repeats=2, cpusets=["0-3"])
    campaign = _campaign(tmp_path, doc)
    logs: list[str] = []
    outcome = runner.run_campaign(
        campaign,
        results_dir=tmp_path / "results",
        adapters={"fake": lambda: FakeAdapter(run_counters=Counters(200, 640_000, 0))},
        collect=lambda: replay(),
        clock=lambda: CLOCK,
        monotonic=itertools.count(0).__next__,
        bg_probe=_ScriptedProbe([{0: proc.CpuJiffies(0, 100)}], user_hz=HZ, poll_s=0.005),
        out=logs.append,
        err=logs.append,
    )
    record: dict[str, Any] = json.loads(outcome.run_files[0].read_text(encoding="utf-8"))
    assert "background" not in record["passes"][0]  # the warm-up is not accounted
    for measured in record["passes"][1:]:
        # the FakeProcess exposes no cgroup or pid: the honest marker
        assert measured["background"]["unavailable"] == "not_supported"
