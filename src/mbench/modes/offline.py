"""Offline capacity mode (#8): the pcap is read from a tmpfs mount.

The methodology's offline mode: the pcap lives on a tmpfs so disk I/O never
bounds the measurement, the tool's threads are pinned to the campaign's
cores, and a pass is ``prepare`` then ``run_offline``, waited on under the
campaign's timeout, then the tool's counters and alerts are read.
:func:`tmpfs_dir` finds the mount; :func:`stage_pcap` copies the capture
onto it under its sha256, so the file's own name — which a local-only
capture must not show — never reaches a container or a result.
"""

from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from mbench.adapters.base import Adapter, Alert, Counters, ProcessHandle, Ruleset
from mbench.metrics import perf, proc


def tmpfs_mounts(mounts_text: str | None = None) -> list[Path]:
    """Every tmpfs mount point, preferred first (``/dev/shm``)."""
    if mounts_text is None:
        mounts_text = Path("/proc/mounts").read_text(encoding="utf-8")
    points = [
        Path(line.split()[1])
        for line in mounts_text.splitlines()
        if len(line.split()) >= 3 and line.split()[2] == "tmpfs"
    ]
    return sorted(points, key=lambda p: (p != Path("/dev/shm"), str(p)))


def tmpfs_dir(mounts_text: str | None = None) -> Path | None:
    """The tmpfs the harness stages captures on, or None when there is none."""
    points = tmpfs_mounts(mounts_text)
    return points[0] if points else None


def stage_pcap(pcap: Path, sha256: str, directory: Path) -> Path:
    """Copy ``pcap`` into ``directory`` as ``<sha256>.pcap``; returns the copy.

    Staging names the file by its hash, never by its own name: a local-only
    capture's filename stays out of the container mount and of results.
    """
    directory.mkdir(parents=True, exist_ok=True)
    staged = directory / f"{sha256}.pcap"
    if not staged.exists():
        shutil.copyfile(pcap, staged)
    return staged


@dataclass(frozen=True)
class StagedReplay:
    """The looped capture a replayed corpus stages once per batch (#53).

    ``shifts_s`` carries each loop's timestamp offset in seconds — what a
    scaled ground truth shifts its attacks by. ``tuple_shift`` is each
    loop's address shift step — what a scaled ground truth moves its
    endpoints by (#103). ``packets`` is the base capture's count; a pass
    over the looped capture must count ``packets * loops``.
    """

    path: Path
    sha256: str
    base_sha256: str
    loops: int
    packets: int
    shifts_s: tuple[float, ...]
    tuple_shift: int = 0


def _staged_replay(path: Path, data: dict[str, object]) -> StagedReplay | None:
    """The sidecar record as a :class:`StagedReplay`, or None when incomplete."""
    sha = data.get("sha256")
    base = data.get("base_sha256")
    loops = data.get("loops")
    packets = data.get("packets")
    shifts = data.get("shifts_s")
    shift = data.get("tuple_shift", 0)
    if (
        not isinstance(sha, str)
        or not isinstance(base, str)
        or not isinstance(loops, int)
        or isinstance(loops, bool)
        or not isinstance(packets, int)
        or isinstance(packets, bool)
        or not isinstance(shifts, list)
        or not all(isinstance(s, int | float) and not isinstance(s, bool) for s in shifts)
        or not isinstance(shift, int)
        or isinstance(shift, bool)
    ):
        return None
    return StagedReplay(path, sha, base, loops, packets, tuple(float(s) for s in shifts), shift)


def stage_replay(pcap: Path, sha256: str, loops: int, directory: Path) -> StagedReplay:
    """Stage ``pcap`` looped ``loops`` times in ``directory``; built once per batch.

    Every cell over the corpus mounts the same looped capture — the staging
    name ``<sha256>.x<loops>.pcap`` keys the cache: an existing pair (pcap +
    its ``.json`` record of sha and loop shifts) is reused untouched, a pcap
    whose record is missing is rebuilt (the writer's tmp-and-rename means a
    crashed earlier build never left a half file under the final name).
    """
    from mbench import pcap as pcap_mod

    directory.mkdir(parents=True, exist_ok=True)
    staged = directory / f"{sha256}.x{loops}.pcap"
    sidecar = directory / f"{sha256}.x{loops}.json"
    if staged.is_file() and sidecar.is_file():
        try:
            data = json.loads(sidecar.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        if isinstance(data, dict) and (cached := _staged_replay(staged, data)) is not None:
            return cached
    looped = pcap_mod.loop(pcap, staged, loops, tuple_shift=pcap_mod.LOOP_TUPLE_SHIFT)
    record: dict[str, object] = {
        "sha256": looped.sha256,
        "base_sha256": sha256,
        "loops": loops,
        "packets": looped.packets,
        "first_ts_us": looped.first_ts_us,
        "span_us": looped.span_us,
        "gap_us": looped.gap_us,
        "shifts_s": [s / 1e6 for s in looped.shifts_us],
        "tuple_shift": looped.tuple_shift,
    }
    tmp = sidecar.with_name(f".{sidecar.name}.tmp")
    tmp.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    tmp.replace(sidecar)
    return StagedReplay(
        staged,
        looped.sha256,
        sha256,
        loops,
        looped.packets,
        tuple(s / 1e6 for s in looped.shifts_us),
        looped.tuple_shift,
    )


@dataclass(frozen=True)
class Outcome:
    """One offline pass: what happened and what the tool reported.

    ``timing`` is the pass's clock evidence: ``wall_s`` (the tool process's
    start-to-exit, the throughput's fall-back basis), ``processing_s``
    (the interval the tool's own stats bound, when it reports one —
    methodology's preferred basis), ``basis`` (which one the rates used)
    and ``overhead_s`` (wall - processing: init + teardown). ``detail``
    says why an ``ok``-looking pass is ``invalid`` instead.
    """

    status: str  # "ok" | "timeout" | "error" | "invalid"
    wall_s: float  # tool process start to exit (also on timeout: until killed)
    returncode: int | None = None
    counters: Counters | None = None
    alerts: list[Alert] | None = None
    detail: str = ""  # why a non-ok pass failed
    perf: dict[str, object] | None = None  # the pass's perf stat record (#10)
    background: dict[str, object] | None = None  # per-core background load (#59)
    resources: dict[str, object] | None = None  # the tool's cpu and peak RSS (#89)
    timing: dict[str, object] | None = None
    expected_packets: int | None = None
    unreported_packets: int | None = None  # the corpus's declared B2 gap


#: ``processing_s`` may legitimately exceed ``wall_s`` by only a
#: clock-skew hair — both clocks are the host's; a larger overshoot means
#: the tool's interval is not bounded by the window that produced it
#: (methodology: the cross-check). A non-positive interval is nonsense.
MAX_TIMING_SKEW_S = 0.05


def _timing(counters: Counters, wall_s: float) -> tuple[dict[str, object], str | None]:
    """The pass's ``timing`` record, plus a problem when the bounds disagree.

    A tool reports its own processing interval in ``extra["processing_s"]``
    — the adapter's convention — and ``None`` means it gave none, so the
    rates fall back to wall time, labelled ``basis: wall``. The interval
    is checked against the wall window it must sit inside.
    """
    raw = counters.extra.get("processing_s")
    processing_s = (
        float(raw) if isinstance(raw, int | float) and not isinstance(raw, bool) else None
    )
    timing: dict[str, object] = {"wall_s": wall_s, "processing_s": processing_s}
    if processing_s is None:
        timing["basis"] = "wall"
        return timing, None
    timing["basis"] = "tool"
    timing["overhead_s"] = wall_s - processing_s
    if processing_s <= 0 or processing_s > wall_s + MAX_TIMING_SKEW_S:
        return timing, (
            f"the tool's processing interval ({processing_s:.4f}s) does not sit "
            f"inside the pass's wall window ({wall_s:.4f}s)"
        )
    return timing, None


def _integrity(
    counters: Counters,
    expected_packets: int | None,
    unreported_packets: int | None = None,
) -> list[str]:
    """Why a completed pass cannot count, from the tool's own outputs (B2).

    An abnormal exit — the tool caught a signal it masked as return code 0
    — is never a clean measurement; a packet count that does not equal
    the pinned corpus's means the tool lost or double-counted packets;
    and when the tool's reports are a counter source, their sums answer
    to the pass's total: a report truncated after the status lines are
    written keeps ``packets`` whole while the reports' own counts are
    short or empty. When the corpus declares ``unreported_packets`` — the
    gap the importer or mixer derived from the capture's own bytes —
    the reports must carry exactly ``packets - unreported_packets`` (an
    over-count no longer slips through). A corpus that declares nothing
    keeps the under-count check unchanged.
    """
    problems = []
    if counters.extra.get("abnormal_exit"):
        detail = counters.extra.get("exit_detail") or counters.extra.get("exit_state")
        problems.append(f"the tool exited abnormally ({detail})")
    if expected_packets is not None and counters.packets != expected_packets:
        problems.append(
            f"the tool counted {counters.packets} packets, "
            f"the pinned corpus holds {expected_packets}"
        )
    report_packets = counters.extra.get("report_packets")
    if isinstance(report_packets, int) and not isinstance(report_packets, bool):
        if unreported_packets is not None:
            expected_reported = counters.packets - unreported_packets
            if report_packets != expected_reported:
                problems.append(
                    f"the tool's reports counted {report_packets} packets; the corpus "
                    f"declares {unreported_packets} unreported, so {counters.packets} - "
                    f"{unreported_packets} = {expected_reported} was expected"
                )
        elif report_packets < counters.packets:
            problems.append(
                f"the tool's reports counted {report_packets} packets, "
                f"the pass's total is {counters.packets}"
            )
        if counters.bytes == 0 and counters.packets > 0:
            problems.append(f"the tool's reports counted 0 bytes for {counters.packets} packets")
    return problems


def run_pass(
    adapter: Adapter,
    ruleset: Ruleset,
    config_profile: str,
    workdir: Path,
    pcap: Path,
    threads: int,
    cpuset: Sequence[int],
    timeout_s: float,
    *,
    expected_packets: int | None = None,
    unreported_packets: int | None = None,
    clock: Callable[[], float] = time.monotonic,
    perf_probe: perf.Probe | None = None,
    bg_probe: proc.Probe | None = None,
    cgroup_parent: str | None = None,
) -> Outcome:
    """One measured pass: prepare, run under the timeout, read the outputs.

    A pass that exceeds ``timeout_s`` is killed and comes back ``timeout``;
    a non-zero exit, or unreadable counters, comes back ``error``. Only the
    tool's own process is timed: ``prepare`` is harness work. With
    ``perf_probe`` the tool's runtime is wrapped in a ``perf stat`` session
    on the pass's cores: cycles and instructions burned over exactly the
    measured window, or the probe's unavailable marker. ``bg_probe`` brackets
    the pass with ``/proc/stat`` per-cpu snapshots and samples the tool's
    tasks through the window: the background share of each pinned core, or
    the marker saying why the pass cannot say (#59).

    A pass that exits 0 is still not a measurement when the tool's own
    output says otherwise — an abnormal exit it masked, or a packet count
    that misses ``expected_packets`` (the corpus manifest's declared
    count): it comes back ``invalid`` with the reasons. ``unreported_packets``
    is the corpus's declared gap between that total and what the reports
    carry, derived from the capture bytes (B2, mbench.attribution).
    """
    adapter.prepare(ruleset, config_profile, workdir)
    start = clock()
    stat_before = bg_probe.stat() if bg_probe is not None else None
    handle: ProcessHandle | None = None
    session: perf._Session | None = None
    watch: proc.Watch | None = None
    perf_record: dict[str, object] | None = (
        perf_probe.unavailable if perf_probe is not None else None
    )
    bg_record: dict[str, object] | None = None
    res_record: dict[str, object] | None = None
    exited = False

    def _finish_bg() -> None:
        """Stop the task sampling and close the background window (once)."""
        nonlocal watch, bg_record, res_record
        if bg_probe is None or bg_record is not None:
            return
        assert stat_before is not None  # sampled when bg_probe is not None
        res_record = bg_probe.resources(watch)
        bg_record = bg_probe.record(stat_before, watch, cpuset)
        watch = None

    try:
        handle = adapter.run_offline(pcap, threads, cpuset, cgroup_parent=cgroup_parent)
        cgroup = getattr(handle, "cgroup", None) if (perf_probe or bg_probe) else None
        if perf_probe is not None:
            session = perf_probe.start(cpuset, cgroup)
        if bg_probe is not None:
            # The container's cgroup appears a beat after docker run
            # returns — resolve it lazily so the watcher finds it as it
            # comes up (#59). The watch runs on unpinned cells too: the
            # resources it samples (cpu, peak RSS) are wanted there even
            # though background accounting is not applicable (#89).
            get_cgroup = (
                (lambda: getattr(handle, "cgroup", None))
                if isinstance(getattr(type(handle), "cgroup", None), property)
                else cgroup
            )
            watch = bg_probe.watch(cgroup=get_cgroup, pid=getattr(handle, "pid", None))
        if hasattr(handle, "on_exit"):
            # A docker handle's wait() outlives the tool's death by the
            # --rm teardown poll: the hook closes the window at the
            # client's exit so teardown slack never enters it (#60).
            handle.on_exit = _finish_bg
        returncode = handle.wait(timeout_s)
        exited = True
    except subprocess.TimeoutExpired:
        detail = f"killed after {timeout_s:g} s"
        try:
            if handle is not None:
                handle.kill()
                handle = None
        except Exception as exc:
            detail += f" (kill failed: {type(exc).__name__}: {exc})"
        if perf_probe is not None and session is not None:
            perf_record = perf_probe.record(session, None)
        _finish_bg()
        return Outcome(
            "timeout",
            clock() - start,
            detail=detail,
            perf=perf_record,
            background=bg_record,
            resources=res_record,
        )
    except BaseException as exc:
        detail = f"{type(exc).__name__}: {exc}"
        try:
            if handle is not None:
                handle.kill()
                handle = None
        except Exception as kill_exc:
            detail += f" (kill failed: {type(kill_exc).__name__}: {kill_exc})"
        if perf_probe is not None and session is not None:
            perf_record = perf_probe.record(session, None)
        _finish_bg()
        if isinstance(exc, Exception):
            return Outcome(
                "error",
                clock() - start,
                detail=detail,
                perf=perf_record,
                background=bg_record,
                resources=res_record,
            )
        raise
    finally:
        # A started tool is dead on every non-normal exit — a failed kill
        # above, a Ctrl-C escaping the except block; for Docker this kills
        # the container, not only the client process.
        if handle is not None and not exited:
            with contextlib.suppress(Exception):
                handle.kill()
        # A still-running session never outlives its pass (e.g. the tool
        # died before wait): the counts are discarded with the pass.
        if session is not None and perf_probe is not None and not exited:
            with contextlib.suppress(Exception):
                perf_probe.record(session, None)
        # The sampling thread never outlives its pass either: the last
        # sample before the tool exited bounds the window's background.
        _finish_bg()
    wall_s = clock() - start
    if returncode != 0:
        if perf_probe is not None and session is not None:
            perf_record = perf_probe.record(session, None)
        return Outcome(
            "error",
            wall_s,
            returncode,
            detail=f"exit status {returncode}",
            perf=perf_record,
            background=bg_record,
            resources=res_record,
        )
    try:
        counters = adapter.counters()
        alerts = adapter.alerts()
    except Exception as exc:
        if perf_probe is not None and session is not None:
            perf_record = perf_probe.record(session, None)
        return Outcome(
            "error",
            wall_s,
            returncode,
            detail=f"outputs unreadable: {type(exc).__name__}: {exc}",
            perf=perf_record,
            background=bg_record,
            resources=res_record,
        )
    timing, problem = _timing(counters, wall_s)
    problems = _integrity(counters, expected_packets, unreported_packets)
    if problem is not None:
        problems.append(problem)
    if perf_probe is not None:
        perf_record = perf_probe.record(session, counters.packets)
    status = "invalid" if problems else "ok"
    return Outcome(
        status,
        wall_s,
        returncode,
        counters,
        alerts,
        detail="; ".join(problems),
        perf=perf_record,
        background=bg_record,
        resources=res_record,
        timing=timing,
        expected_packets=expected_packets,
        unreported_packets=unreported_packets,
    )
