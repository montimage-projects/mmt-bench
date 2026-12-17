"""Per-core background-load accounting over a measured pass (#59).

The methodology flags a cell whose pinned cores carry more than 5 % load that
is not the tool's. Every measured pass therefore brackets the pass with
``/proc/stat``'s per-cpu jiffies — read right before and right after — and
subtracts the CPU the tool itself burned on those cores. What is left is the
background share per pinned core; the pass records each share plus the max.

The tool's own CPU is attributed per core through its container's cgroup: a
helper thread samples the cgroup's tasks (``cgroup.procs`` ->
``/proc/<tgid>/task/<tid>/stat``) over the whole window, because a cgroup v2
scope is torn down with the container — nothing of it is readable once the
pass ends. cgroup v2 has no per-cpu usage, so each task's ``utime``+``stime``
delta between two samples goes to the ``processor`` it last ran on; the
attribution is then scaled to the cgroup's authoritative ``cpu.stat``
``usage_usec`` delta, which also covers tasks that spawned and exited between
samples (and the tail after the last one). When the tasks were never
readable but ``cpu.stat`` was, the cgroup total is spread over the pinned
cores proportionally to their busy jiffies — a coarser basis the record
names. A bare-process handle has no cgroup: its tasks come from
``/proc/<pid>/task`` instead, unscaled. A handle exposing neither leaves the
pass an unavailable marker — never a fabricated 0 %.

Resolution: a share is jiffies over a window of jiffies, so one jiffy of
misattribution is ``1 / window_ticks`` of share — a jiffy is 1/USER_HZ s
(``SC_CLK_TCK``, 100 Hz on the bench hosts), and a window under
``1 / BACKGROUND_LIMIT`` jiffies (20 ticks, 0.2 s at 100 Hz) cannot resolve
the 5 % limit. Such a pass is ``resolved: false`` with its measured per-core
shares kept for forensics and ``max: null`` — honestly short, never a clean
0 %. An unresolved pass can still flag: ``over_limit`` holds when its
measured max exceeds the limit by more than the resolution.

Attribution can also overshoot: jiffy quantization (a task's last jiffies
land on the sample that sees it next) or a coarse spread basis can charge a
core more than its busy delta. Up to ~1 jiffy that is noise and the share
clamps at 0; beyond it the attribution is not trusted — the core's share is
``null`` with a warning, never a clean 0 % that real background could hide
under.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mbench import sut

Json = Any
Marker = dict[str, str]

#: The methodology's background-load limit: a cell over it is flagged.
BACKGROUND_LIMIT = 0.05

#: ``/proc/stat`` jiffies and task ``utime``/``stime`` are 1/USER_HZ seconds;
#: USER_HZ is 100 on every host the bench runs on.
DEFAULT_USER_HZ = 100

#: How often the watcher samples the tool's tasks: often enough that a
#: sub-second pass still gets a few samples, sparse enough not to load the host.
DEFAULT_POLL_S = 0.02

#: How far the tool's attributed jiffies may exceed a core's busy delta
#: before the attribution is distrusted: ~1 jiffy of quantization is noise;
#: more means the clamped 0 % could hide real background, so the core is
#: warned instead.
ATTRIBUTION_SLACK_TICKS = 1.0

#: The sample list's bound: a pass longer than ~41 s at the default poll rate
#: keeps its first sample (the base every delta needs) and the latest.
MAX_SNAPS = 2048

PROC_STAT = Path("/proc/stat")
PROC_ROOT = Path("/proc")
CGROUP_ROOT = Path("/sys/fs/cgroup")

#: A cgroup name, or a getter resolving it lazily.
CgroupSource = str | Callable[[], "str | None"]


@dataclass(frozen=True)
class CpuJiffies:
    """One ``/proc/stat`` ``cpuN`` line: busy jiffies and all jiffies."""

    busy: int  # user+nice+system+irq+softirq+steal — all but idle and iowait
    total: int  # busy + idle + iowait (guest jiffies are inside user/nice)


@dataclass(frozen=True)
class TaskJiffies:
    """One task's ``/proc/<tgid>/task/<tid>/stat`` counters."""

    tgid: int
    tid: int
    starttime: int  # field 22 — the pid-reuse guard
    ticks: int  # utime + stime, in jiffies
    cpu: int  # field 39 — the cpu it last ran on


@dataclass(frozen=True)
class StatSnap:
    """A per-cpu ``/proc/stat`` snapshot at one instant."""

    at: float
    cpus: dict[int, CpuJiffies]


@dataclass(frozen=True)
class TaskSnap:
    """The tool's tasks at one instant, plus the cgroup's usage when readable.

    ``peak_rss`` is the cgroup's ``memory.peak`` — its lifetime high-water
    mark, so the last readable sample before teardown is the pass's peak —
    or the process's ``VmHWM`` for a bare-process handle; ``None`` when the
    file was not there.
    """

    at: float
    tasks: dict[int, TaskJiffies]  # tid -> counters
    usage_usec: int | None
    peak_rss: int | None = None


@dataclass
class Watch:
    """One pass's task sampling: the snapshots a poll thread collected.

    ``source`` names where tasks were looked for, for error reasons —
    ``"cgroup"`` or ``"pid"``; empty when the handle exposed neither.
    """

    source: str
    snaps: list[TaskSnap] = field(default_factory=list)
    stop_event: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread | None = None

    def stop(self) -> None:
        """Stop the poll thread; idempotent."""
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=5)
            self.thread = None


def _read(path: Path) -> str | None:
    """The file's text, or ``None`` when it could not be read."""
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _listdir(path: Path) -> list[str]:
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def _user_hz() -> int:
    """``SC_CLK_TCK``: the jiffies /proc/stat and task times are counted in."""
    try:
        hz = int(os.sysconf("SC_CLK_TCK"))
        return hz if hz > 0 else DEFAULT_USER_HZ
    except (OSError, ValueError, AttributeError):
        return DEFAULT_USER_HZ


def parse_cpu_line(line: str) -> tuple[int, CpuJiffies] | None:
    """A ``cpuN`` line of ``/proc/stat`` -> ``(N, CpuJiffies)``; ``None`` else."""
    parts = line.split()
    if not parts or not parts[0].startswith("cpu") or not parts[0][3:].isdigit():
        return None
    fields: list[int] = []
    for value in parts[1:]:
        try:
            fields.append(int(value))
        except ValueError:
            fields.append(0)
    fields += [0] * (8 - len(fields))
    user, nice, system, idle, iowait, irq, softirq, steal = fields[:8]
    busy = user + nice + system + irq + softirq + steal
    return int(parts[0][3:]), CpuJiffies(busy, busy + idle + iowait)


def parse_proc_stat(text: str) -> dict[int, CpuJiffies]:
    """``/proc/stat`` -> ``{cpu: CpuJiffies}`` for every ``cpuN`` line."""
    cpus: dict[int, CpuJiffies] = {}
    for line in text.splitlines():
        parsed = parse_cpu_line(line)
        if parsed is not None:
            cpus[parsed[0]] = parsed[1]
    return cpus


def parse_task_stat(text: str, tgid: int, tid: int) -> TaskJiffies:
    """``/proc/<tgid>/task/<tid>/stat`` -> the task's cpu counters.

    Field indexes follow :func:`mbench.sut.parse_pid_stat`: after the
    comm's closing paren, ``rest[i]`` is field ``i + 3`` — utime+stime are
    fields 14+15, starttime 22, processor 39.
    """
    rest = text[text.rindex(")") + 2 :].split()
    return TaskJiffies(tgid, tid, int(rest[19]), int(rest[11]) + int(rest[12]), int(rest[36]))


def parse_keyval(text: str) -> dict[str, int]:
    """A cgroup ``<key> <value>`` file (cpu.stat) -> ``{key: value}``."""
    out: dict[str, int] = {}
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        if key and value.strip().isdigit():
            out[key] = int(value)
    return out


def _vmhwm(status_path: Path) -> int | None:
    """A process's peak RSS in bytes, from ``/proc/<pid>/status`` ``VmHWM``."""
    text = _read(status_path)
    if text is None:
        return None
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "VmHWM":
            parts = value.split()
            if parts and parts[0].isdigit():
                # VmHWM is printed in kB (KiB)
                return int(parts[0]) * 1024
    return None


def _task_dir_stats(proc: Path, tgids: Sequence[int]) -> dict[int, TaskJiffies]:
    """``/proc/<tgid>/task/<tid>/stat`` for every task of ``tgids``.

    Tasks that vanished between the listing and the read are skipped — a
    task's last jiffies were never visible to the sampler (their share is
    recovered through the cgroup's usage total).
    """
    tasks: dict[int, TaskJiffies] = {}
    for tgid in tgids:
        task_dir = proc / str(tgid) / "task"
        for name in _listdir(task_dir):
            if not name.isdigit():
                continue
            text = _read(task_dir / name / "stat")
            if text is None:
                continue
            try:
                tasks[int(name)] = parse_task_stat(text, tgid, int(name))
            except (ValueError, IndexError):
                continue
    return tasks


def _attribute_ticks(snaps: Sequence[TaskSnap]) -> dict[int, float]:
    """The tool's ticks per cpu over the samples.

    Each task's tick delta between two consecutive samples goes to the cpu
    the later sample saw it on; a first-seen task brings its cumulative
    ticks (they were all burned inside the window — the task was born with
    the pass). A tid whose ``starttime`` changed is a new task (pid reuse):
    its cumulative ticks are a fresh count, not a delta.
    """
    attributed: dict[int, float] = {}
    seen: dict[int, int] = {}  # tid -> starttime of the sighting
    prev: dict[int, int] = {}  # tid -> ticks at the previous sample
    for snap in snaps:
        for tid, task in snap.tasks.items():
            if seen.get(tid) == task.starttime:
                delta = max(task.ticks - prev[tid], 0)
            else:
                delta = task.ticks
            seen[tid], prev[tid] = task.starttime, task.ticks
            if delta and task.cpu >= 0:
                attributed[task.cpu] = attributed.get(task.cpu, 0.0) + delta
    return attributed


class Probe:
    """Per-core background accounting, sampled through the pass's window.

    ``stat_path``, ``proc_root`` and ``cgroup_root`` parameterise the file
    reads so tests point the probe at a synthetic tree; ``user_hz`` is the
    jiffy resolution (``SC_CLK_TCK`` by default) and ``poll_s`` the watcher
    thread's sample period.
    """

    def __init__(
        self,
        *,
        stat_path: Path | str = PROC_STAT,
        proc_root: Path | str = PROC_ROOT,
        cgroup_root: Path | str = CGROUP_ROOT,
        user_hz: int | None = None,
        poll_s: float = DEFAULT_POLL_S,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._stat_path = Path(stat_path)
        self._proc = Path(proc_root)
        self._cgroup = Path(cgroup_root)
        self._hz = user_hz if user_hz else _user_hz()
        self._poll_s = poll_s
        self._clock = monotonic

    def stat(self) -> StatSnap | Marker:
        """One per-cpu ``/proc/stat`` snapshot, or the read's error marker."""
        text = _read(self._stat_path)
        if text is None:
            return sut.unavailable("error", f"{self._stat_path} could not be read")
        return StatSnap(self._clock(), parse_proc_stat(text))

    def _task_snap(self, cgroup: str | None, pid: int | None) -> TaskSnap | None:
        """One sample of the tool's tasks and of its cgroup's cpu usage.

        ``cgroup`` is the run container's cgroup (relative to
        ``/sys/fs/cgroup`` — the name ``handle.cgroup`` and ``perf stat -G``
        use); its ``cgroup.procs`` lists the tool's thread groups and
        ``cpu.stat`` the authoritative usage total. ``pid`` is the fallback
        for a bare-process handle. ``None`` when the source itself is
        unreadable — the cgroup may not exist yet; the watcher retries.
        """
        if cgroup is not None:
            cdir = self._cgroup / cgroup
            procs = _read(cdir / "cgroup.procs")
            if procs is None:
                return None
            try:
                tgids = [int(t) for t in procs.split()]
            except ValueError:
                tgids = []
            stat_text = _read(cdir / "cpu.stat")
            usage = parse_keyval(stat_text).get("usage_usec") if stat_text else None
            peak_text = _read(cdir / "memory.peak")
            try:
                peak = int(peak_text.strip()) if peak_text else None
            except ValueError:
                peak = None
        elif pid is not None:
            tgids, usage = [pid], None
            peak = _vmhwm(self._proc / str(pid) / "status")
        else:
            return None
        return TaskSnap(self._clock(), _task_dir_stats(self._proc, tgids), usage, peak)

    def _poll(self, watch: Watch, cgroup: CgroupSource | None, pid: int | None) -> None:
        """Sample until stopped; the last good sample is the pass's "after"."""
        while not watch.stop_event.is_set():
            name = cgroup() if callable(cgroup) else cgroup
            snap = self._task_snap(name, pid)
            if snap is not None:
                if len(watch.snaps) < MAX_SNAPS:
                    watch.snaps.append(snap)
                else:
                    watch.snaps[-1] = snap
            watch.stop_event.wait(self._poll_s)

    def watch(self, cgroup: CgroupSource | None = None, pid: int | None = None) -> Watch:
        """Start the sampling thread for one pass; ``record`` stops it.

        ``cgroup`` is the run container's cgroup — or a getter for it: a
        container's scope exists a beat after ``docker run``'s client
        returns, so the watcher re-asks the handle until the daemon can
        say (#59). ``pid`` samples a bare-process handle instead.
        """
        watch = Watch(source="cgroup" if cgroup is not None else "pid" if pid is not None else "")
        if not watch.source:
            return watch
        thread = threading.Thread(
            target=self._poll, args=(watch, cgroup, pid), name="mbench-bg", daemon=True
        )
        watch.thread = thread
        thread.start()
        return watch

    def record(
        self,
        before: StatSnap | Marker,
        watch: Watch | None,
        cpuset: Sequence[int],
    ) -> dict[str, Json]:
        """The pass's ``background`` field: stop ``watch`` and close the window.

        The after-snapshot is taken now — right as the pass ended or was
        killed — so the per-cpu deltas bound the whole window, then the
        sampling thread is stopped (its last sample bounds the window too).
        """
        after = self.stat()
        snaps = list(watch.snaps) if watch is not None else []
        if watch is not None:
            watch.stop()
        return self.account(before, after, snaps, cpuset, watch)

    def account(
        self,
        before: StatSnap | Marker,
        after: StatSnap | Marker,
        snaps: Sequence[TaskSnap],
        cpuset: Sequence[int],
        watch: Watch | None = None,
    ) -> dict[str, Json]:
        """The background record from two stat snapshots and the task samples.

        Per pinned core: ``share = (busy - tool) / window`` in jiffies, with
        the tool's time attributed per core by the task samples and scaled
        to the cgroup's ``cpu.stat`` total when it was read.
        """
        if not cpuset:
            return sut.unavailable(
                "not_applicable", "the cell is unpinned: there are no dedicated cores to account"
            )
        for side in (before, after):
            if isinstance(side, dict) and sut.is_unavailable(side):
                return dict(side)
        assert isinstance(before, StatSnap) and isinstance(after, StatSnap)
        if not snaps:
            if watch is None or not watch.source:
                return sut.unavailable(
                    "not_supported",
                    "the run handle exposes no cgroup or pid: the tool's cpu cannot be attributed",
                )
            return sut.unavailable(
                "error",
                f"the tool's cpu was never sampled: the run's {watch.source} "
                "was unreadable through the pass",
            )

        # Per-core deltas of the stat window. A backwards counter (wrap or
        # reset) or a frozen one (an offlined cpu) marks the core unreadable
        # for this pass.
        warnings: list[str] = []
        busy: dict[int, int] = {}
        total: dict[int, int] = {}
        for cpu in cpuset:
            first, last = before.cpus.get(cpu), after.cpus.get(cpu)
            if first is None or last is None:
                warnings.append(f"cpu {cpu}: absent from a /proc/stat snapshot")
                continue
            d_busy, d_total = last.busy - first.busy, last.total - first.total
            if d_total < 0 or d_busy < 0:
                warnings.append(f"cpu {cpu}: /proc/stat counters went backwards (wrapped or reset)")
            elif d_total == 0:
                warnings.append(f"cpu {cpu}: /proc/stat counters did not advance")
            else:
                busy[cpu], total[cpu] = d_busy, d_total

        attributed = _attribute_ticks(snaps)
        summed = sum(attributed.values())
        usage_usec = next((s.usage_usec for s in reversed(snaps) if s.usage_usec is not None), None)
        usage_ticks = usage_usec * self._hz / 1e6 if usage_usec is not None else None
        busy_ticks = sum(busy.values())

        tool: dict[int, float]
        if usage_ticks is not None and usage_ticks > 0:
            if summed > 0:
                # Scale the attribution to the authoritative cgroup total:
                # it also covers tasks that died between two samples and the
                # tail after the last one.
                scale = usage_ticks / summed
                tool = {cpu: ticks * scale for cpu, ticks in attributed.items()}
                basis = "proc_stat+task_cpu+cpu.stat"
            else:
                # The tasks were never readable: the cgroup total spread
                # over the busy cores — the coarser basis the record names.
                tool = (
                    {cpu: usage_ticks * b / busy_ticks for cpu, b in busy.items()}
                    if busy_ticks
                    else {}
                )
                basis = "proc_stat+cpu.stat"
        elif summed > 0:
            tool = attributed
            basis = "proc_stat+task_cpu"
        elif usage_ticks == 0 or any(snap.tasks for snap in snaps):
            # Tasks were seen (or a zero usage total was read) and none
            # moved: the tool burned no measurable cpu inside the window.
            tool = {}
            basis = "proc_stat+task_cpu"
        else:
            return sut.unavailable(
                "error",
                "the tool's tasks and cpu.stat were never readable through the pass",
            )

        window_ticks = min(total.values(), default=0)
        resolution = 1 / window_ticks if window_ticks else 1.0
        cores: dict[str, Json] = {}
        shares: list[float] = []
        for cpu in cpuset:
            if cpu not in total:
                cores[str(cpu)] = None
                continue
            excess = tool.get(cpu, 0.0) - busy[cpu]
            if excess > ATTRIBUTION_SLACK_TICKS:
                warnings.append(
                    f"cpu {cpu}: the tool's attributed {tool[cpu]:.1f} jiffies "
                    f"exceed the core's busy delta ({busy[cpu]}) by {excess:.1f}: "
                    "the share cannot be told, the core is marked unreadable"
                )
                cores[str(cpu)] = None
                continue
            share = max(busy[cpu] - tool.get(cpu, 0.0), 0.0) / total[cpu]
            cores[str(cpu)] = round(share, 4)
            shares.append(share)
        measured_max = max(shares, default=None)
        resolved = resolution <= BACKGROUND_LIMIT
        over = measured_max is not None and (
            measured_max > BACKGROUND_LIMIT
            if resolved
            else measured_max - resolution > BACKGROUND_LIMIT
        )
        record: dict[str, Json] = {
            "basis": basis,
            "user_hz": self._hz,
            "window_s": round(after.at - before.at, 6),
            "window_ticks": window_ticks,
            "resolution": round(resolution, 6),
            "resolved": resolved,
            "cores": cores,
            "max": (
                round(measured_max, 4) if measured_max is not None and (resolved or over) else None
            ),
            "over_limit": over,
            # The tool's ticks on the pinned cores only — the same cores
            # busy_ticks sums, so the two can be cross-checked.
            "tool_ticks": round(sum(tool.get(cpu, 0.0) for cpu in cpuset), 1),
            "busy_ticks": busy_ticks,
        }
        if not resolved and not over:
            record["reason"] = (
                f"a window of {window_ticks} jiffies cannot resolve the "
                f"{BACKGROUND_LIMIT:.0%} limit: one jiffy is {resolution:.1%} of it"
            )
        if warnings:
            record["warnings"] = warnings
        return record

    def resources(self, watch: Watch | None) -> dict[str, Json]:
        """The pass's ``resources`` field: the tool's cpu and peak RSS (#89).

        The watcher's samples bound the pass: ``cpu_s`` is the cgroup's
        ``cpu.stat`` ``usage_usec`` at the last sample — the container's
        whole usage, its lifetime being the pass — or the task tick deltas
        when ``cpu.stat`` was never read (a bare-process handle). ``peak_rss``
        is the largest ``memory.peak``/``VmHWM`` seen — the high-water mark
        itself, so one good sample suffices. Both are ``null`` when their
        source was never readable, and the whole field is a marker when the
        handle exposed no source or nothing was ever sampled — never a
        fabricated zero.
        """
        if watch is None or not watch.source:
            return sut.unavailable(
                "not_supported",
                "the run handle exposes no cgroup or pid: the tool's resources "
                "cannot be attributed",
            )
        snaps = watch.snaps
        if not snaps:
            return sut.unavailable(
                "error",
                f"the tool's resources were never sampled: the run's {watch.source} "
                "was unreadable through the pass",
            )
        usage_usec = next((s.usage_usec for s in reversed(snaps) if s.usage_usec is not None), None)
        cpu_s: float | None
        cpu_basis: str | None
        if usage_usec is not None:
            cpu_s, cpu_basis = usage_usec / 1e6, "cpu.stat"
        elif any(snap.tasks for snap in snaps):
            cpu_s, cpu_basis = sum(_attribute_ticks(snaps).values()) / self._hz, "task_cpu"
        else:
            cpu_s, cpu_basis = None, None
        peaks = [s.peak_rss for s in snaps if s.peak_rss is not None]
        return {
            "source": watch.source,
            "window_s": round(snaps[-1].at - snaps[0].at, 6),
            "cpu_s": round(cpu_s, 6) if cpu_s is not None else None,
            "cpu_basis": cpu_basis,
            "peak_rss_bytes": max(peaks) if peaks else None,
            "rss_basis": (
                ("memory.peak" if watch.source == "cgroup" else "VmHWM") if peaks else None
            ),
        }
