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
from dataclasses import dataclass, field
from math import comb
from pathlib import Path

from mbench import sut
from mbench.adapters.base import Json
from mbench.metrics.proc import BACKGROUND_LIMIT

#: The rerun flag of docs/methodology.md: a cell whose coefficient of
#: variation over its measured passes exceeds this is flagged.
CV_FLAG = 0.05

#: The smallest pass count the order-statistic confidence interval for the
#: median is used from; below it the report prints the range, labelled.
CI_MIN_N = 5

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


def _is_num(value: Json) -> bool:
    """A real JSON number: a bool is an int in Python, so a bare
    ``isinstance(_, int | float)`` lets a hand-written ``true`` through as
    1 or 0 (#40, review M2)."""
    return isinstance(value, int | float) and not isinstance(value, bool)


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


def _results_table(cells: list[CellStats], fencing: Json = None) -> list[str]:
    """The results table of one core-type series (or of the whole report)."""
    lines = [
        "| corpus | tool | ruleset | profile | threads | cpuset | core type | passes ok "
        "| Gbit/s median (IQR) | Mpps median (IQR) | cycles/pkt | CV % | background | detection "
        "| run |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | "
        "--- | --- |",
    ]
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
        lines.append(
            "| {corpus} | {tool} | {ruleset} | {profile} | {threads} | {cpuset} | {core} | "
            "{ok}/{n} | {gbps} ({iqr}) | {mpps} ({mpps_iqr}) | {cpp} | {cv} | {bg} | {det} | "
            "`{run}` |".format(
                corpus=corpus.get("label", "?"),
                tool=cell.get("tool", "?"),
                ruleset=cell.get("ruleset", {}).get("id", "?"),
                profile=cell.get("config_profile", "?"),
                threads=cell.get("threads", "?"),
                cpuset=_fenced_cpuset(cell.get("cpuset"), fencing),
                core=cell.get("core_type", "?") if isinstance(cell.get("core_type"), str) else "?",
                ok=len(stats.ok),
                n=len(stats.measured),
                gbps=_fmt(stats.gbps_median, "{:.4g}"),
                iqr=_fmt(stats.gbps_iqr, "{:.4g}"),
                mpps=_fmt(stats.mpps_median),
                mpps_iqr=_fmt(stats.mpps_iqr),
                cpp=cpp,
                cv=cv_flag,
                bg=bg_flag,
                det=_detected(stats),
                run=stats.run.name,
            )
        )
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


def render(
    campaign: dict[str, Json] | None,
    host: dict[str, Json] | None,
    runs: list[RunFile],
) -> str:
    """REPORT.md over ``runs``, with ``campaign`` and ``host`` from the directory."""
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
        if stats.run.record.get("status") == "invalid":
            continue
        core = stats.run.record.get("cell", {}).get("core_type")
        key = core if isinstance(core, str) else "—"
        series.setdefault(key, []).append(stats)
    multi = len([k for k in series if k not in {"—", "unpinned"}]) > 1
    noise = host.get("noise") if isinstance(host, dict) else None
    fencing = noise.get("fencing") if isinstance(noise, dict) else None
    for name in sorted(series):
        out += [f"## Results — {name}" if multi else "## Results", ""]
        out += _results_table(series[name], fencing)
    out += [
        "Median over the measured passes of each run; the warm-up pass is never "
        "counted. A cell flagged ⚠ rerun has a coefficient of variation over "
        f"{CV_FLAG:.0%} (methodology: rerun before comparing). The verdict's "
        "Gbit/s interval is the order-statistic confidence interval for the "
        "median with its exact level at n ≥ 5 measured passes, else the "
        "range, labelled (methodology). Bytes are captured bytes — the "
        "pcap's incl_len, Ethernet header included, no wire overhead — and "
        "Gbit/s and Mpps divide them by the tool's own processing interval "
        "where it reports one (each pass's timing.basis says which). The "
        "background column is the largest background share a measured pass "
        "saw on its pinned cores — the /proc/stat jiffies burned there by "
        "anything but the tool — and `⚠ >5%` flags a cell over the "
        "methodology's 5 % background limit: rerun it before comparing. A "
        "pass too short to resolve the limit shows —, never a clean 0 % "
        "(each pass's background record says why).",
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
