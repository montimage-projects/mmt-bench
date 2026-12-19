"""Render REPORT.md over a results directory (#8), like m-bench.

The report answers the campaign's question: a verdict line, the setup table
from ``sut.json``, and one row per matrix cell — median and IQR over the
*measured* passes only (the warm-up is never counted), the CV flagged when
it exceeds 5 %, the detection rate next to the throughput. A run is listed
explicitly when it is not in the results table: ``invalid`` (its SUT record
failed validation), ``timeout``, ``error`` or ``interrupted`` (no measured
pass completed, or the run crashed or was interrupted).
Runs are compared only when their ``sut_hash`` matches; a mismatch between
the run files in one directory is called out, with a note when it comes only
from the fields that need root to read.
"""

from __future__ import annotations

import json
import statistics
from collections.abc import Mapping
from dataclasses import dataclass, field
from math import comb
from pathlib import Path
from typing import TypeGuard

from mbench import sut
from mbench.adapters.base import Json
from mbench.metrics.proc import BACKGROUND_LIMIT
from mbench.report import p2, p3

#: The rerun flag of docs/methodology.md: a cell whose coefficient of
#: variation over its measured passes exceeds this is flagged.
CV_FLAG = 0.05

#: The smallest pass count the order-statistic confidence interval for the
#: median is used from; below it the report prints the range, labelled.
CI_MIN_N = 5

#: The measured-pass duration the methodology asks for (#53): under ~2 s a
#: few milliseconds of other activity on the core can already break the 5 %
#: background limit, so a cell whose median measured pass is shorter is
#: flagged — its corpus's ``replay`` count is the fix.
MIN_PASS_S = 2.0

#: The hashed fields whose value depends on whether the collector ran as
#: root (dmidecode, bpf_jit sysctls): a mismatch confined to these means the
#: runs were probably collected with different privileges, not on a
#: different machine.
_ROOT_ONLY_PATHS = {
    "host.memory.speed",
    "host.memory.type",
    "os.sysctl_net_core.bpf_jit_harden",
    "os.sysctl_net_core.bpf_jit_kallsyms",
    "os.sysctl_net_core.bpf_jit_limit",
}


@dataclass(frozen=True)
class RunFile:
    """A ``runs/*.json`` record, with where it came from."""

    name: str
    record: dict[str, Json]


@dataclass(frozen=True)
class CellStats:
    """A run's statistics over its ok measured passes; ``None`` when it has none."""

    run: RunFile
    measured: list[dict[str, Json]] = field(default_factory=list)
    ok: list[dict[str, Json]] = field(default_factory=list)
    gbps_median: float | None = None
    gbps_iqr: float | None = None
    gbps_cv: float | None = None
    gbps_ci: tuple[float, float, str] | None = None
    mpps_median: float | None = None
    mpps_iqr: float | None = None
    cpp_median: float | None = None
    cpp_iqr: float | None = None
    detection_rate: float | None = None
    precision: float | None = None
    bg_max: float | None = None  # largest per-core background share a pass saw (#59)
    bg_over: bool = False  # a measured pass went over the methodology's 5 % limit
    bg_unknown: int = 0  # measured passes too short to resolve the limit
    bg_markers: tuple[str, ...] = ()  # why passes could not account background
    bg_warnings: tuple[str, ...] = ()  # warnings the passes' records carried
    cpu_cores_median: float | None = None  # cpu_s / wall_s — cores the tool kept busy (#89)
    rss_peak_median: float | None = None  # peak RSS in bytes
    pass_s_median: float | None = None  # median measured-pass duration on its timing basis (#53)
    short_pass: bool = False  # that median is under the methodology's ~2 s ask


def _is_num(value: Json) -> TypeGuard[int | float]:
    """A real JSON number: a bool is an int in Python, so a bare
    ``isinstance(_, int | float)`` lets a hand-written ``true`` through as
    1 or 0 (#40, review M2)."""
    return isinstance(value, int | float) and not isinstance(value, bool)


def _pass_seconds(p: dict[str, Json]) -> float | None:
    """The pass's measured duration on the basis its rates used (#53):
    the tool's own processing interval when it reported one
    (``timing.basis: tool``), else wall time."""
    timing = p.get("timing")
    if isinstance(timing, dict):
        key = "processing_s" if timing.get("basis") == "tool" else "wall_s"
        if _is_num(timing.get(key)):
            return float(timing[key])
    wall = p.get("wall_s")
    return float(wall) if _is_num(wall) else None


def _median(values: list[float]) -> float | None:
    return statistics.median(values) if values else None


def _percentile(sorted_xs: list[float], q: float) -> float:
    """The ``q``-percentile of ``sorted_xs``, linear interpolation between ranks."""
    if not sorted_xs:
        raise ValueError("percentile of no values")
    if len(sorted_xs) == 1:
        return sorted_xs[0]
    pos = (len(sorted_xs) - 1) * q / 100
    lo = int(pos)
    frac = pos - lo
    if lo + 1 >= len(sorted_xs):
        return sorted_xs[-1]
    return sorted_xs[lo] + frac * (sorted_xs[lo + 1] - sorted_xs[lo])


def _iqr(values: list[float]) -> float | None:
    """The interquartile range (p75 - p25) of ``values``."""
    if len(values) < 2:
        return 0.0 if values else None
    xs = sorted(values)
    return _percentile(xs, 75) - _percentile(xs, 25)


def _cv(values: list[float]) -> float | None:
    """The coefficient of variation (sample stdev / mean); 0 under 2 samples."""
    if len(values) < 2:
        return 0.0 if values else None
    mean = statistics.fmean(values)
    if mean == 0:
        return None
    return statistics.stdev(values) / mean


def _order_stat_level(n: int, k: int) -> float:
    """The coverage of ``[x_(k), x_(n-k+1)]`` as an interval for the median.

    Under the sign test, ``P(X_(k) <= median <= X_(n-k+1))`` equals
    ``1 - 2 * P(Bin(n, 1/2) < k)`` — the distribution-free confidence the
    order statistics carry (the review's M5: the exact level, never a
    rounded "95 %").
    """
    return float(1 - 2 * sum(comb(n, j) for j in range(k)) / 2**n)


def median_ci(values: list[float]) -> tuple[float, float, str] | None:
    """``(lo, hi, label)``: the interval of the median over the pass values.

    Below ``CI_MIN_N`` values it is the range, labelled ``range`` — no
    confidence claim on so few passes. From ``CI_MIN_N`` it is the
    order-statistic confidence interval for the median: the widest
    ``[x_(k), x_(n-k+1)]`` whose exact level reaches 95 %, and, when no k
    does (n = 5), the full ``[x_(1), x_(n)]`` at its exact level (93.75 %).
    The label carries that level, so a re-render of the same runs prints
    the same, honestly named, interval (methodology, Statistics).
    """
    if not values:
        return None
    xs = sorted(values)
    n = len(xs)
    if n < CI_MIN_N:
        return (xs[0], xs[-1], "range")
    max_k = (n + 1) // 2
    reaching = [k for k in range(1, max_k + 1) if _order_stat_level(n, k) >= 0.95]
    k = max(reaching) if reaching else 1
    return (xs[k - 1], xs[n - k], f"{_order_stat_level(n, k):.2%} CI")


def cell_stats(run: RunFile) -> CellStats:
    """The statistics of one run file: measured ok passes only."""
    passes = run.record.get("passes") or []
    measured = [p for p in passes if p.get("kind") == "measured"]
    ok = [p for p in measured if p.get("status") == "ok"]
    gbps = [p["gbps"] for p in ok if _is_num(p.get("gbps"))]
    mpps = [p["mpps"] for p in ok if _is_num(p.get("mpps"))]
    rates = [
        p["detection"]["detection_rate"]
        for p in ok
        if isinstance(p.get("detection"), dict) and _is_num(p["detection"].get("detection_rate"))
    ]
    precisions = [
        p["detection"]["precision"]
        for p in ok
        if isinstance(p.get("detection"), dict) and _is_num(p["detection"].get("precision"))
    ]
    cpps = [
        p["perf"]["cycles_per_packet"]
        for p in ok
        if isinstance(p.get("perf"), dict) and _is_num(p["perf"].get("cycles_per_packet"))
    ]
    # Per-core background over the measured passes — counted on every
    # measured pass, ok or not: a noisy pass under a broken tool still
    # says the window was polluted. ``resolved: false`` means "too short
    # to say"; a warned-only pass keeps its ``max`` null and its cause in
    # ``warnings``.
    bg_maxes: list[float] = []
    bg_over = False
    bg_unknown = 0
    bg_markers: set[str] = set()
    bg_warnings: set[str] = set()
    for p in measured:
        bg = p.get("background")
        if not isinstance(bg, dict):
            continue
        if "unavailable" in bg:
            bg_markers.add(f"{bg['unavailable']}: {bg.get('reason', '')}")
            continue
        if isinstance(bg.get("warnings"), list):
            bg_warnings.update(str(w) for w in bg["warnings"])
        if _is_num(bg.get("max")):
            bg_maxes.append(float(bg["max"]))
            bg_over = bg_over or bg.get("over_limit") is True
        elif bg.get("resolved") is False:
            bg_unknown += 1
    # The tool's own resources over the ok passes (#89): cpu_s / wall_s is
    # the share of a core the tool kept busy — cpu_s spans the container's
    # life and wall_s bounds it — and peak_rss_bytes is the kernel's
    # high-water mark.
    cores: list[float] = []
    rss: list[float] = []
    for p in ok:
        res = p.get("resources")
        wall = p.get("wall_s")
        if not isinstance(res, dict) or "unavailable" in res:
            continue
        if _is_num(res.get("cpu_s")) and _is_num(wall) and float(wall) > 0:
            cores.append(float(res["cpu_s"]) / float(wall))
        if _is_num(res.get("peak_rss_bytes")):
            rss.append(float(res["peak_rss_bytes"]))
    pass_s = [s for p in ok if (s := _pass_seconds(p)) is not None]
    pass_s_median = _median(pass_s)
    return CellStats(
        run=run,
        measured=measured,
        ok=ok,
        gbps_median=_median(gbps),
        gbps_iqr=_iqr(gbps),
        gbps_cv=_cv(gbps),
        gbps_ci=median_ci(gbps),
        mpps_median=_median(mpps),
        mpps_iqr=_iqr(mpps),
        cpp_median=_median(cpps),
        cpp_iqr=_iqr(cpps),
        detection_rate=_median(rates),
        precision=_median(precisions),
        bg_max=max(bg_maxes, default=None),
        bg_over=bg_over,
        bg_unknown=bg_unknown,
        bg_markers=tuple(sorted(bg_markers)),
        bg_warnings=tuple(sorted(bg_warnings)),
        cpu_cores_median=_median(cores),
        rss_peak_median=_median(rss),
        pass_s_median=pass_s_median,
        short_pass=pass_s_median is not None and pass_s_median < MIN_PASS_S,
    )


def _sut_batch(path: Path) -> tuple[str, int]:
    """The batch key of a ``sut*.json`` name; ``sut.json`` is the oldest.

    Later batches are ``sut-<batch>.json`` and ``sut-<batch>-N.json``; the
    batch id is a UTC timestamp (``YYYYMMDDTHHMMSSZ``) so it sorts as text,
    and the ``-N`` rerun suffix orders numerically.
    """
    stem = path.stem
    if stem == "sut":
        return ("", 0)
    base, _, n = stem.removeprefix("sut-").rpartition("-")
    return (base, int(n)) if n.isdigit() else (stem.removeprefix("sut-"), 1)


def load_dir(directory: Path) -> tuple[dict[str, Json] | None, list[RunFile]]:
    """The ``sut*.json`` host record (newest batch first) and every ``runs/*.json``."""
    host = None
    for name in sorted(directory.glob("sut*.json"), key=_sut_batch, reverse=True):
        try:
            data = json.loads(name.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            host = data
            break
    runs = []
    runs_dir = directory / "runs"
    if runs_dir.is_dir():
        for path in sorted(runs_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict):
                runs.append(RunFile(path.name, data))
    return host, runs


def _has(record: dict[str, Json] | None, path: str) -> bool:
    """Whether ``path`` resolves inside ``record`` (a marker counts as present)."""
    value: Json = record or {}
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return False
        value = value[part]
    return True


def _get(record: dict[str, Json] | None, path: str, default: str = "—") -> str:
    """A field of the SUT record for the setup table; markers shown as their kind."""
    value: Json = record or {}
    for part in path.split("."):
        if not isinstance(value, dict):
            return default
        value = value.get(part)
    if value is None:
        return default
    if isinstance(value, dict) and "unavailable" in value:
        return f"unavailable ({value['unavailable']})"
    if isinstance(value, dict | list):
        return json.dumps(value)
    return str(value)


def _setup_table(host: dict[str, Json] | None) -> list[str]:
    """The setup table of REPORT.md, from the host-scope sut.json."""
    if host is None:
        return ["*(no sut.json in this directory)*", ""]
    core_types = host.get("host", {}).get("cpu", {}).get("core_types")
    cpu = "—"
    if isinstance(core_types, list) and core_types:
        parts = []
        for ct in core_types:
            if isinstance(ct, dict):
                parts.append(
                    f"{ct.get('model_name', '?')} x{ct.get('count', '?')} "
                    f"(cpus {ct.get('cpus', '?')}, {ct.get('governor', '?')})"
                )
        cpu = ", ".join(parts) if parts else _get(host, "host.cpu.core_types")
    memory = host.get("host", {}).get("memory", {})
    total_kib = memory.get("total_kib") if isinstance(memory, dict) else None
    mem = (
        f"{total_kib / 1048576:.1f} GiB"
        if isinstance(total_kib, int) and not isinstance(total_kib, bool)
        else "—"
    )
    nics = host.get("nics")
    nic_names = (
        ", ".join(str(n.get("name")) for n in nics if isinstance(n, dict))
        if isinstance(nics, list)
        else "—"
    )
    rows = {
        "host": _get(host, "host.hostname"),
        "architecture": _get(host, "host.architecture"),
        "machine": (
            f"{_get(host, 'host.dmi_vendor', '?')} {_get(host, 'host.dmi_model', '?')}".strip()
        ),
        "cpu": cpu,
        "memory": mem,
        "nics": nic_names,
        "distro": _get(host, "os.distro"),
        "kernel": f"{_get(host, 'os.kernel.release')} ({_get(host, 'os.kernel.version', '?')})",
        "docker": _get(host, "container_runtime.docker.server_version"),
        # #78: model_stopped is the field now; records without it (schema
        # version 1) show their vllm_stopped under its own name.
        ("model stopped" if _has(host, "noise.model_stopped") else "vllm stopped"): _get(
            host,
            "noise.model_stopped" if _has(host, "noise.model_stopped") else "noise.vllm_stopped",
        ),
    }
    lines = ["| field | value |", "| --- | --- |"]
    lines += [f"| {k} | {v} |" for k, v in rows.items()]
    return [*lines, ""]


def _fmt(v: float | None, fmt: str = "{:.3g}") -> str:
    return fmt.format(v) if v is not None else "—"


def _detected(stats: CellStats) -> str:
    """The detection-rate cell: rate and precision together."""
    if stats.detection_rate is None:
        return "—"
    if stats.precision is None:
        return f"{stats.detection_rate:.0%}"
    return f"{stats.detection_rate:.0%} (p {stats.precision:.0%})"


def _verdict_cell_match(stats: CellStats, verdict_cell: dict[str, Json]) -> bool:
    """Whether a run's cell answers all of the campaign's verdict selectors."""
    cell = stats.run.record.get("cell", {})
    if "ruleset" in verdict_cell and cell.get("ruleset", {}).get("id") != verdict_cell["ruleset"]:
        return False
    if "corpus" in verdict_cell and cell.get("corpus", {}).get("label") != verdict_cell["corpus"]:
        return False
    if "threads" in verdict_cell:
        threads = cell.get("threads")
        if isinstance(threads, bool) or threads != verdict_cell["threads"]:
            return False
    return not ("cpuset" in verdict_cell and cell.get("cpuset") != verdict_cell["cpuset"])


def _verdict_line(stats: CellStats, tail: str) -> str:
    """The verdict sentence of one measured cell, with its interval and detection."""
    cell = stats.run.record.get("cell", {})
    det = ""
    if stats.detection_rate is not None:
        det = f", detecting {_fmt(stats.detection_rate, '{:.0%}')} of the expected attacks"
    ci = ""
    if stats.gbps_ci is not None:
        lo, hi, label = stats.gbps_ci
        ci = f", {label} {_fmt(lo, '{:.4g}')}-{_fmt(hi, '{:.4g}')}"
    return (
        f"On this SUT, **{cell.get('tool', '?')}** ({cell.get('config_profile', '?')}, "
        f"{cell.get('threads', '?')} thread(s), {cell.get('core_type', '?')}) reached a median "
        f"**{_fmt(stats.gbps_median, '{:.4g}')} Gbit/s**{ci} ({_fmt(stats.mpps_median)} Mpps) on "
        f"`{cell.get('corpus', {}).get('label', '?')}`{det} — {tail}."
    )


def _verdict(
    cells: list[CellStats], question: str, verdict_cell: dict[str, Json] | None = None
) -> str:
    """One sentence answering the campaign's question from the measured cells.

    A campaign's ``verdict_cell`` names the cell the question asks about
    (the P1 headline: all rules, benign mix, 1 thread, one X925 core); the
    verdict reports that cell, or the fastest measured cell when the
    campaign names none. A named cell with no measured pass is said so,
    never silently swapped for another.
    """
    measured_cells = [c for c in cells if c.gbps_median is not None]
    named = None
    if verdict_cell:
        named = [c for c in measured_cells if _verdict_cell_match(c, verdict_cell)]
        if named:
            best = max(named, key=lambda c: c.gbps_median or 0)
            return _verdict_line(best, "the cell the campaign's verdict names")
    if not measured_cells:
        return (
            "**No valid measurement**: no run has an ok measured pass — "
            "see *Invalid and failed runs* below."
        )
    best = max(measured_cells, key=lambda c: c.gbps_median or 0)
    tail = f"the fastest of {len(measured_cells)} measured cell(s)"
    if verdict_cell is not None and not named:
        tail = "no run measured the cell the campaign's verdict names; " + tail
    return _verdict_line(best, tail)


def _differing_paths(a: Json, b: Json, prefix: str = "") -> set[str]:
    """The leaf paths where two hash-input trees differ."""
    if isinstance(a, dict) and isinstance(b, dict):
        out: set[str] = set()
        for key in sorted(set(a) | set(b)):
            out |= _differing_paths(a.get(key), b.get(key), f"{prefix}.{key}" if prefix else key)
        return out
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        out = set()
        for i, (x, y) in enumerate(zip(a, b, strict=True)):
            out |= _differing_paths(x, y, f"{prefix}[{i}]")
        return out
    return set() if a == b else {prefix or "(record)"}


def _hash_notes(runs: list[RunFile]) -> list[str]:
    """Warnings about ``sut_hash`` mismatches between the runs."""
    by_hash: dict[str, list[str]] = {}
    for run in runs:
        record = run.record.get("sut")
        if isinstance(record, dict) and isinstance(record.get("sut_hash"), str):
            by_hash.setdefault(record["sut_hash"], []).append(run.name)
    if len(by_hash) <= 1:
        return []
    notes = [
        f"- ⚠ **sut_hash mismatch**: {len(by_hash)} different SUT hashes — "
        "runs are comparable only within one hash:"
    ]
    for h, names in sorted(by_hash.items()):
        notes.append(f"  - `{h}`: {', '.join(names)}")
    # Is the mismatch confined to the fields that need root? Compare the
    # hash inputs of one record per hash.
    records = []
    for h in by_hash:
        run = next(r for r in runs if r.record["sut"]["sut_hash"] == h)
        records.append(sut.hash_input(run.record["sut"]))
    diff: set[str] = set()
    for other in records[1:]:
        diff |= _differing_paths(records[0], other)
    if diff and diff <= _ROOT_ONLY_PATHS:
        notes.append(
            "  - the difference is confined to fields only root can read "
            f"({', '.join(sorted(diff))}): the runs were probably collected "
            "with different privileges, not on a different host."
        )
    else:
        notes.append(f"  - differing fields: {', '.join(sorted(diff)) or '(record)'}")
    return notes


def _cell_fenced(cpuset: str, fencing: Json) -> bool:
    """Whether the fencing record shows the cell's cluster fenced (#75).

    A multi-core cell is marked ``fenced`` when the run's cgroup_parent
    slice effectively covered its cpuset and every other recorded unit's
    effective cpuset excluded it — Luong's fenced window keeps the
    measured cluster for the bench. An unreadable unit's state cannot
    prove that, so it does not mark.
    """

    def cpus_of(text: Json) -> set[int] | None:
        if not isinstance(text, str):
            return None
        try:
            return set(sut.parse_cpulist(text))
        except ValueError:
            return None

    cpus = cpus_of(cpuset)
    if cpus is None or len(cpus) <= 1 or not isinstance(fencing, dict):
        return False
    parent = fencing.get("cgroup_parent")
    if not isinstance(parent, str) or not parent:
        return False

    def effective(unit: Json) -> set[int] | None:
        if isinstance(unit, dict):
            return cpus_of(unit.get("cpuset_cpus_effective"))
        return None

    parent_cpus = effective(fencing.get(parent))
    if parent_cpus is None or not cpus <= parent_cpus:
        return False
    others = (
        effective(fencing.get(unit))
        for unit in fencing
        if unit not in {"cgroup_parent", "slice_check", parent}
    )
    return all(other is not None and not (other & cpus) for other in others)


def _fenced_cpuset(cpuset: Json, fencing: Json) -> str:
    """The cpuset column: ``fenced`` when the record proves the cluster was."""
    if not isinstance(cpuset, str) or not cpuset:
        return "all"
    return f"{cpuset} (fenced)" if _cell_fenced(cpuset, fencing) else cpuset


def _declares_replay(stats: CellStats) -> bool:
    """Whether the run's corpus record carries a loop count (#53).

    Records written before the field existed lack it: their reports re-render
    byte-identical — published results keep validating (append-only). A new
    record carries ``replay`` on every cell, 1 included.
    """
    corpus = stats.run.record.get("cell", {}).get("corpus")
    return isinstance(corpus, dict) and "replay" in corpus


def _replay_of(stats: CellStats) -> int:
    corpus = stats.run.record.get("cell", {}).get("corpus")
    replay = corpus.get("replay") if isinstance(corpus, dict) else None
    return replay if isinstance(replay, int) and not isinstance(replay, bool) else 1


def _pass_s(stats: CellStats) -> str:
    """The ``pass s`` column: median measured-pass duration, flagged <2 s."""
    if stats.pass_s_median is None:
        return "—"
    return f"{_fmt(stats.pass_s_median)}{' ⚠ <2s' if stats.short_pass else ''}"


def _results_table(
    cells: list[CellStats], fencing: Json = None, replay_cols: bool = False
) -> list[str]:
    """The results table of one core-type series (or of the whole report).

    ``replay_cols`` adds the #53 columns — ``replay`` (the corpus's declared
    loop count) and ``pass s`` (median measured-pass duration, flagged under
    ~2 s); old records, which carry no ``replay`` field, keep the old table.
    """
    cols = ["corpus"]
    if replay_cols:
        cols += ["replay"]
    cols += [
        "tool",
        "ruleset",
        "profile",
        "threads",
        "cpuset",
        "core type",
        "passes ok",
        *(["pass s"] if replay_cols else []),
        "Gbit/s median (IQR)",
        "Mpps median (IQR)",
        "cycles/pkt",
        "CV %",
        "background",
        "detection",
        "run",
    ]
    lines = ["| " + " | ".join(cols) + " |", "| " + " | ".join("---" for _ in cols) + " |"]
    for stats in cells:
        cell = stats.run.record.get("cell", {})
        corpus = cell.get("corpus", {})
        cv = stats.gbps_cv
        cv_flag = f"{cv:.1%} ⚠ rerun" if cv is not None and cv > CV_FLAG else _fmt(cv, "{:.1%}")
        bg_flag = (
            f"{stats.bg_max:.1%}" + (" ⚠ >5%" if stats.bg_over else "")
            if stats.bg_max is not None
            else "—"
        )
        cpp = (
            f"{_fmt(stats.cpp_median, '{:.4g}')} ({_fmt(stats.cpp_iqr, '{:.4g}')})"
            if stats.cpp_median is not None
            else "—"
        )
        row = [str(corpus.get("label", "?"))]
        if replay_cols:
            row.append(str(_replay_of(stats)))
        row += [
            str(cell.get("tool", "?")),
            str(cell.get("ruleset", {}).get("id", "?")),
            str(cell.get("config_profile", "?")),
            str(cell.get("threads", "?")),
            _fenced_cpuset(cell.get("cpuset"), fencing),
            cell.get("core_type", "?") if isinstance(cell.get("core_type"), str) else "?",
            f"{len(stats.ok)}/{len(stats.measured)}",
            *([_pass_s(stats)] if replay_cols else []),
            f"{_fmt(stats.gbps_median, '{:.4g}')} ({_fmt(stats.gbps_iqr, '{:.4g}')})",
            f"{_fmt(stats.mpps_median)} ({_fmt(stats.mpps_iqr)})",
            cpp,
            cv_flag,
            bg_flag,
            _detected(stats),
            f"`{stats.run.name}`",
        ]
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")
    return lines


def _cell_key(run: RunFile) -> tuple[str, ...]:
    cell = run.record.get("cell", {})
    corpus = cell.get("corpus", {})
    # A bool is an int, so ``threads: true`` would sort as one thread.
    threads = 0 if isinstance(cell.get("threads"), bool) else cell.get("threads", 0)
    return (
        str(corpus.get("label", "")),
        str(cell.get("tool", "")),
        str(cell.get("ruleset", {}).get("id", "")),
        str(cell.get("config_profile", "")),
        f"{int(threads or 0):04d}",
        str(cell.get("cpuset", "")),
        str(run.name),
    )


# --- the P5 layer section (#89) -----------------------------------------------


def _ruleset_desc(stats: CellStats) -> dict[str, Json]:
    """The run's ``cell.ruleset`` record — the layer axis fields ride there."""
    rs = stats.run.record.get("cell", {}).get("ruleset")
    return rs if isinstance(rs, dict) else {}


def _is_layer_cell(stats: CellStats) -> bool:
    """A real (runnable) cell of the layer campaign: 'none' or a layer set."""
    rs = _ruleset_desc(stats)
    return rs.get("layer") is not None or rs.get("none") is not None


def _is_ne_cell(stats: CellStats) -> bool:
    return _ruleset_desc(stats).get("not_expressible") is True


def _expected_matched(p: dict[str, Json], prefix: str | None) -> tuple[set[str], set[str], int]:
    """One pass's (expected attack ids, matched attack ids, raw false positives).

    ``expected`` is the pass's truth attacks the cell's layer owns: the
    c-layers corpus names every attack ``<layer>-<n>`` (corpus/README.md),
    so the prefix scopes the truth — empty for a 'none' cell, which expects
    no alert at all. ``matched`` is the attacks the pass's alerts detected.
    """
    det = p.get("detection")
    apa = det.get("alerts_per_attack") if isinstance(det, dict) else None
    apa = apa if isinstance(apa, dict) else {}
    expected = {k for k in apa if prefix is not None and k.startswith(prefix)}
    matched = {k for k, n in apa.items() if _is_num(n) and n > 0}
    raw_fp = det.get("fp") if isinstance(det, dict) else None
    return expected, matched, int(raw_fp) if _is_num(raw_fp) else 0


def _layer_gate(stats: CellStats) -> bool | None:
    """The truth gate of a 'none'/layer cell (#89).

    ``True`` — every ok measured pass's alerts are exactly the cell's own
    set (a layer cell: all of its layer's attacks and nothing else; a 'none'
    cell: no alerts). ``False`` — one pass deviated: the cell's throughput
    does not count and the row is flagged. ``None`` — no ok pass carried a
    detection to check (a corpus without truth on a layer cell): nothing is
    claimed either way.
    """
    ruleset = _ruleset_desc(stats)
    layer = ruleset.get("layer")
    prefix = f"{layer}-" if isinstance(layer, str) else None
    verdicts: list[bool] = []
    for p in stats.ok:
        if isinstance(p.get("detection"), dict):
            expected, matched, fp = _expected_matched(p, prefix)
            verdicts.append(matched == expected and fp == 0)
        elif prefix is None and ruleset.get("none") is not None:
            # A 'none' cell on a truth-less corpus: its zero-alerts
            # expectation is still checkable from the pass's counter.
            verdicts.append(p.get("alerts") == 0)
    return all(verdicts) if verdicts else None


def _layer_counts(stats: CellStats) -> tuple[str, str, str]:
    """The layer-scoped TP/FN/FP medians over ok passes; '—' without truth.

    FP counts the alerts matching no attack plus the detections of attacks
    outside the cell's layer — a stray match is a false positive of the
    layer's declared scope.
    """
    layer = _ruleset_desc(stats).get("layer")
    prefix = f"{layer}-" if isinstance(layer, str) else None
    tps: list[float] = []
    fns: list[float] = []
    fps: list[float] = []
    for p in stats.ok:
        if not isinstance(p.get("detection"), dict):
            continue
        expected, matched, fp = _expected_matched(p, prefix)
        tps.append(len(matched & expected))
        fns.append(len(expected - matched))
        fps.append(fp + len(matched - expected))
    if not tps:
        return ("—", "—", "—")
    return (f"{_median(tps):.0f}", f"{_median(fns):.0f}", f"{_median(fps):.0f}")


def _layer_row_key(stats: CellStats) -> tuple[str, str, int, str, str]:
    """Tool, profile, 'none' cells before layer cells, then the layer name."""
    cell = stats.run.record.get("cell", {})
    rs = _ruleset_desc(stats)
    return (
        str(cell.get("tool", "")),
        str(cell.get("config_profile", "")),
        0 if rs.get("none") is not None else 1,
        str(rs.get("layer") or rs.get("none") or ""),
        stats.run.name,
    )


def _layers_section(cells: list[CellStats], replay_cols: bool = False) -> list[str]:
    """The `Layer rules` section of the P5 report (#89).

    Per tool x layer x profile x corpus: the throughput, the tool's cpu and
    peak RSS, the layer-scoped TP/FN/FP, and the rule's cost as the delta
    to the same tool's 'none' cell — the cell's ``baseline`` names it. A
    cell's rates show only while every ok measured pass's alerts hit the
    truth exactly (the truth gate); a deviation flags the row instead.
    ``not-expressible`` cells are listed, never faked. ``replay_cols`` adds
    the #53 ``replay``/``pass s`` columns, as in the results table.
    """
    layer_cells = [c for c in cells if _is_layer_cell(c) and not _is_ne_cell(c)]
    ne_cells = [c for c in cells if _is_ne_cell(c)]
    if not layer_cells and not ne_cells:
        return []

    def corpus_label(stats: CellStats) -> str:
        corpus = stats.run.record.get("cell", {}).get("corpus")
        return str(corpus.get("label", "?")) if isinstance(corpus, dict) else "?"

    # The 'none' cells the deltas are taken against, keyed by everything a
    # baseline shares with the layer cell — corpus, tool, profile, threads,
    # cpuset — plus the ruleset id the cell's `baseline` names. Two runs of
    # one baseline keep the one with more ok passes.
    baselines: dict[tuple[Json, ...], CellStats] = {}
    for stats in layer_cells:
        cell, rs = stats.run.record.get("cell", {}), _ruleset_desc(stats)
        if rs.get("none") is None:
            continue
        key = (
            corpus_label(stats),
            cell.get("tool"),
            cell.get("config_profile"),
            cell.get("threads"),
            cell.get("cpuset"),
            rs.get("id"),
        )
        cur = baselines.get(key)
        if cur is None or len(stats.ok) > len(cur.ok):
            baselines[key] = stats

    ne_seen: set[tuple[str, str, str]] = set()
    lines = ["## Layer rules", ""]
    for corpus in sorted({corpus_label(c) for c in [*layer_cells, *ne_cells]}):
        layer_cols = ["tool", "profile", "layer", "ruleset", "passes"]
        if replay_cols:
            layer_cols += ["replay", "pass s"]
        layer_cols += [
            "Mpps",
            "Gbit/s",
            "CPU",
            "peak RSS",
            "TP",
            "FN",
            "FP",
            "Δ Mpps",
            "Δ %",
            "run",
        ]
        lines += [
            f"### {corpus}",
            "",
            "| " + " | ".join(layer_cols) + " |",
            "| " + " | ".join("---" for _ in layer_cols) + " |",
        ]
        for stats in sorted(
            (c for c in layer_cells if corpus_label(c) == corpus), key=_layer_row_key
        ):
            cell = stats.run.record.get("cell", {})
            rs = _ruleset_desc(stats)
            gate = _layer_gate(stats)
            flagged = gate is False
            if flagged:
                rates = ("⚠", "⚠")
            else:
                rates = (_fmt(stats.mpps_median), _fmt(stats.gbps_median, "{:.4g}"))
            tp, fn, fp = _layer_counts(stats)
            cpu = _fmt(stats.cpu_cores_median, "{:.2f}")
            rss = (
                f"{stats.rss_peak_median / 1048576:.0f} MiB"
                if stats.rss_peak_median is not None
                else "—"
            )
            if rs.get("none") is not None:
                delta, delta_pct = "—", "—"
            else:
                base = baselines.get(
                    (
                        corpus_label(stats),
                        cell.get("tool"),
                        cell.get("config_profile"),
                        cell.get("threads"),
                        cell.get("cpuset"),
                        rs.get("baseline"),
                    )
                )
                if (
                    flagged
                    or base is None
                    or base.mpps_median in (None, 0)
                    or stats.mpps_median is None
                    or _layer_gate(base) is False
                ):
                    delta, delta_pct = "⚠" if flagged else "—", "⚠" if flagged else "—"
                else:
                    cost = base.mpps_median - stats.mpps_median
                    delta = f"{cost:+.4g}"
                    delta_pct = f"{100 * cost / base.mpps_median:+.1f}%"
            run = stats.run.name
            status = stats.run.record.get("status")
            if status not in (None, "ok"):
                run = f"{run} ({status})"
            layer = rs.get("layer") if rs.get("layer") is not None else f"none ({rs.get('none')})"
            replay_cols_cell = f" {_replay_of(stats)} | {_pass_s(stats)} |" if replay_cols else ""
            lines.append(
                f"| {cell.get('tool', '?')} | {cell.get('config_profile', '?')} "
                f"| {layer} | `{rs.get('id', '?')}` "
                f"| {len(stats.ok)}/{len(stats.measured)} |{replay_cols_cell} "
                f"{rates[0]} | {rates[1]} "
                f"| {cpu} | {rss} | {tp} | {fn} | {fp} | {delta} | {delta_pct} "
                f"| `{run}` |"
            )
        for stats in sorted((c for c in ne_cells if corpus_label(c) == corpus), key=_layer_row_key):
            cell = stats.run.record.get("cell", {})
            rs = _ruleset_desc(stats)
            ne_key = (corpus, str(cell.get("tool", "")), str(rs.get("layer", "")))
            if ne_key in ne_seen:
                continue
            ne_seen.add(ne_key)
            ne_row = (
                f"| {cell.get('tool', '?')} | — | {rs.get('layer') or '?'} "
                f"| `{rs.get('id', '?')}` | — |"
                + (" — | — |" if replay_cols else "")
                + " *not-expressible* | — | — | — "
                "| — | — | — | — | — | — |"
            )
            lines.append(ne_row)
        lines.append("")
    lines += [
        "A `⚠` row's alerts miss the truth: at least one measured pass did "
        "not produce exactly the cell's own attacks — a layer cell owes all "
        "of its layer's attacks (`<layer>-<n>` in the truth) and nothing "
        "else; a 'none' cell owes no alert at all. Its throughput is not a "
        "measurement (the campaign's truth-before-throughput rule) and no "
        "delta is taken against it. TP/FN/FP are layer-scoped medians over "
        "the ok passes; FP also counts detections of attacks outside the "
        "cell's layer. `Δ Mpps` and `Δ %` are the rule's cost — the same "
        "tool's `none` cell (the ruleset's `baseline`) minus the layer "
        "cell's median — positive when the rule is slower. `CPU` is the "
        "tool's busy share of a core over the pass (cpu_s/wall_s), `peak "
        "RSS` its kernel high-water mark — medians over the ok passes. "
        "Cells on a corpus without ground truth show — for TP/FN/FP and "
        "are not truth-gated.",
        "",
    ]
    return lines


def render(
    campaign: dict[str, Json] | None,
    host: dict[str, Json] | None,
    runs: list[RunFile],
    classification: Mapping[int, p2.RuleInfo] | None = None,
) -> str:
    """REPORT.md over ``runs``, with ``campaign`` and ``host`` from the directory.

    ``classification`` feeds the P2 section's layer/class and count
    columns (and P3's r-all count); ``None`` reads the committed
    ``rulesets/mmt-security.classification.yaml`` when a cell carries a
    P2 ruleset id (the report's other input like the manifest).
    """
    meta = campaign or {}
    name = meta.get("name") or "campaign"
    question = meta.get("question") or "(no question recorded)"
    tools = sorted(
        {
            str(r.record.get("cell", {}).get("tool", "?"))
            for r in runs
            if isinstance(r.record.get("cell"), dict)
        }
    )
    cells = sorted((cell_stats(r) for r in runs), key=lambda s: _cell_key(s.run))
    invalid = [c for c in cells if c.run.record.get("status") == "invalid"]
    failed = [c for c in cells if c.run.record.get("status") in ("timeout", "error", "interrupted")]
    compared = len(tools) > 1

    named = meta.get("verdict_cell")
    verdict_cell = named if isinstance(named, dict) else None
    out: list[str] = [
        f"# {name}: {question}",
        "",
        f"> **Question:** {question}",
        f"> **Verdict:** {_verdict(cells, question, verdict_cell)}",
        "",
    ]
    if compared:
        out += [
            "> ⚠ **Tool-comparison report** ("
            + ", ".join(tools)
            + "): keep it under `local/` until the licence and fairness review.",
            "",
        ]
    if meta:
        out += [
            f"mode `{meta.get('mode', 'offline')}` · repeats {meta.get('repeats', '?')} "
            f"· timeout {meta.get('timeout_s', '?')} s"
            + (" · quiet host requested" if meta.get("quiet_host") else ""),
            "",
        ]
    if host is not None and isinstance(host.get("sut_hash"), str):
        out += [f"SUT `{host['sut_hash']}`", ""]

    out += ["## Setup", ""]
    out += _setup_table(host)
    # One table per core-type series when the campaign pinned to several
    # (P1: the X925 and A725 series); a single-type campaign keeps one table.
    series: dict[str, list[CellStats]] = {}
    for stats in cells:
        # not-expressible cells never ran: they are listed in the layer
        # section, not as empty rows of the results table.
        if stats.run.record.get("status") in ("invalid", "not-expressible"):
            continue
        core = stats.run.record.get("cell", {}).get("core_type")
        key = core if isinstance(core, str) else "—"
        series.setdefault(key, []).append(stats)
    multi = len([k for k in series if k not in {"—", "unpinned"}]) > 1
    noise = host.get("noise") if isinstance(host, dict) else None
    fencing = noise.get("fencing") if isinstance(noise, dict) else None
    # The #53 columns show once the records carry the loop count; records
    # written before it existed re-render in the old format, byte-identical,
    # so the published results keep validating without touching results/.
    replay_cols = any(_declares_replay(s) for s in cells)
    for name in sorted(series):
        out += [f"## Results — {name}" if multi else "## Results", ""]
        out += _results_table(series[name], fencing, replay_cols)
    replay_note = (
        "`replay` is the corpus's declared loop count — the pass's "
        "capture was the corpus replayed that many times, each loop k "
        "with its L3 endpoints shifted by k·LOOP_TUPLE_SHIFT (checksums "
        "recomputed — no two loops share a 5-tuple), ports and payloads "
        "untouched (methodology: replay passes) — and `pass s` "
        "the median measured-pass duration on the pass's timing basis; a "
        f"cell under ~{MIN_PASS_S:g} s is flagged `⚠ <2s`: a few "
        "milliseconds of other activity on the core can then already break "
        "the 5 % background limit, so raise the corpus's replay. "
        if replay_cols
        else ""
    )
    out += [
        "Median over the measured passes of each run; the warm-up pass is never "
        f"counted. {replay_note}A cell "
        f"flagged ⚠ rerun has a coefficient of variation over "
        f"{CV_FLAG:.0%} (methodology: rerun before comparing). The verdict's "
        "Gbit/s interval is the order-statistic confidence interval for the "
        "median with its exact level at n ≥ 5 measured passes, else the "
        "range, labelled (methodology). Bytes are captured bytes — the "
        "pcap's incl_len, Ethernet header included, no wire overhead — and "
        "Gbit/s and Mpps divide them by the tool's own processing interval "
        "where it reports one (each pass's timing.basis says which)"
        + ("; the replayed packets count like the base capture's" if replay_cols else "")
        + ". The "
        "background column is the largest background share a measured pass "
        "saw on its pinned cores — the /proc/stat jiffies burned there by "
        "anything but the tool — and `⚠ >5%` flags a cell over the "
        "methodology's 5 % background limit: rerun it before comparing. A "
        "pass too short to resolve the limit shows —, never a clean 0 % "
        "(each pass's background record says why).",
        "",
    ]
    out += _layers_section(cells, replay_cols)
    out += p2.section(cells, classification, meta.get("name"))
    out += p3.section(cells, classification, meta.get("name"))
    short = [s for s in cells if s.short_pass]
    if replay_cols and short:
        out += [
            f"- {len(short)} cell(s) had a median measured pass under ~{MIN_PASS_S:g} s — "
            "below the methodology's ask for a measured pass: a few "
            "milliseconds of other activity on the core can already break "
            "the 5 % background limit; raise the corpus's `replay` count",
            "",
        ]
    wall_based = [
        p
        for stats in cells
        for p in stats.ok
        if isinstance(p.get("timing"), dict) and p["timing"].get("basis") == "wall"
    ]
    if wall_based:
        out += [
            f"- {len(wall_based)} ok measured pass(es) measured on wall-clock time: "
            "the tool reported no processing interval (`timing.basis: wall`)",
            "",
        ]
    reasons = sorted(
        {
            f"{p['perf']['unavailable']}: {p['perf'].get('reason', '')}"
            for stats in cells
            for p in stats.measured
            if isinstance(p.get("perf"), dict) and "unavailable" in p["perf"]
        }
    )
    if reasons:
        out += ["- cycles/pkt unavailable — " + "; ".join(reasons), ""]
    scopes = sorted(
        {
            str(p["perf"]["scope"])
            for stats in cells
            for p in stats.ok
            if isinstance(p.get("perf"), dict) and "scope" in p["perf"]
        }
    )
    if scopes == ["cpuset"]:
        out += [
            "- cycles/pkt counts the whole pinned cpuset (`perf stat -a -C`): "
            "cycles burned on the cell's cores by the tool and anything else "
            "scheduled there",
            "",
        ]
    elif scopes:
        out += [
            "- cycles/pkt counts the run's own container cgroup "
            "(`perf stat -G`) where the record's perf.scope says so, else the "
            "whole pinned cpuset",
            "",
        ]
    bg_unknown = sum(stats.bg_unknown for stats in cells)
    if bg_unknown:
        out += [
            f"- {bg_unknown} measured pass(es) were too short to resolve the "
            f"{BACKGROUND_LIMIT:.0%} background limit: a window under "
            "1/(limit·USER_HZ) s — ~0.2 s at USER_HZ 100 — counts less than "
            "a jiffy of error margin; their records keep the per-core "
            "shares with `max: null`",
            "",
        ]
    bg_markers = sorted({marker for stats in cells for marker in stats.bg_markers})
    if bg_markers:
        out += ["- background accounting unavailable — " + "; ".join(bg_markers), ""]
    bg_warnings = sorted({w for stats in cells for w in stats.bg_warnings})
    if bg_warnings:
        out += ["- background accounting warnings — " + "; ".join(bg_warnings), ""]
    if invalid or failed:
        out += ["## Invalid and failed runs", ""]
        out += ["| run | status | detail |", "| --- | --- | --- |"]
        for stats in [*invalid, *failed]:
            record = stats.run.record
            problems = record.get("problems") or []
            detail = (
                f"{len(problems)} problem(s): {problems[0]}"
                if problems
                else f"{len(stats.ok)}/{len(stats.measured)} measured passes ok"
            )
            out.append(f"| `{stats.run.name}` | {record.get('status')} | {detail} |")
        out.append("")
        out += [
            "An `invalid` run's SUT record failed validation: it is written but "
            "excluded from every table above.",
            "",
        ]
    notes = _hash_notes(runs)
    if notes:
        out += ["## Notes", "", *notes, ""]
    if len(cells) == 0:
        out += ["*(no run files found)*", ""]
    return "\n".join(out)


def render_dir(directory: Path | str) -> str:
    """REPORT.md over a results directory (``runs/*.json`` + ``sut*.json``)."""
    directory = Path(directory)
    host, runs = load_dir(directory)
    campaign = None
    for run in runs:
        meta = run.record.get("campaign")
        if isinstance(meta, dict):
            campaign = meta
            break
    return render(campaign, host, runs)
