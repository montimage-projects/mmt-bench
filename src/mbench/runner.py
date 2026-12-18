"""The campaign runner (#8): isolation, warm-up, repeats, pinning, timeouts.

``mbench run campaigns/<x>.yaml`` expands the campaign's matrix
(:mod:`mbench.matrix`), runs each cell as one warm-up pass plus ``repeats``
measured passes in offline mode (:mod:`mbench.modes.offline`), and writes:

.. code-block:: text

    results/<date>-<campaign>/
        sut.json                    the campaign's host-scope SUT record
        runs/<batch>-<NN>-<slug>.json   one run per matrix cell
        REPORT.md                   rendered over every run file in the dir

Everything under a results directory is **append-only**: :func:`write` opens
files ``O_EXCL``, so an existing file is never overwritten and a re-run of
the same campaign on the same date only adds a new ``<batch>-*.json`` per
cell (and ``sut-<batch>.json`` / ``REPORT-<batch>.md`` when the plain names
are taken).

Each run embeds its full SUT record — the campaign's host-scope record with
``scope`` flipped to ``run``, the adapter's ``tools`` item, the run's times,
the pcap sha256 and the run container's cgroup limits. A record that fails
``mbench validate``'s check marks the run ``invalid``; it is written but
excluded from every report table. A pass that exceeds ``timeout_s`` is
killed and recorded ``timeout``; it never counts as a measurement.

A cell that raises is a run record too — ``error``, or ``interrupted`` on
``KeyboardInterrupt``/``SystemExit`` — with the exception in ``problems``;
the campaign continues after an error and stops after an interrupt.
``REPORT.md`` is always rendered over whatever run files exist, and the
tmpfs staging dir is removed on every exit path. ``mbench run`` also
catches SIGTERM and SIGHUP, raising :class:`SignalExit` so the default
kill signal takes the same interrupted path; SIGKILL cannot be caught.
A signal landing inside the final cleanup or the interrupted-record
write is deferred — recorded, not raised — until the section finishes,
then re-raised, so the cleanup always completes (review N3).

For a ``quiet_host`` campaign the runner only **prints** the commands that
stop and restart ``vllm-qwen.service`` and ``vllm-health-watchdog.timer``
(``systemctl --user``, user units — the decision of 2026-11-21); it never
runs them and never uses sudo. What the harness may do itself it does:
the central stack's ``mmt-probe`` container is ``docker pause``-d for the
measured window — inside the campaign's ``try``, under signal deferral,
so no signal or exception can leave the production container frozen
(review B1) — and unpaused in the ``finally`` on every exit path (#57).
The run's SUT record says how the probe stood under
``noise.stack_probe`` (review L2).
"""

from __future__ import annotations

import contextlib
import copy
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from types import FrameType

from mbench import hostsrc, provenance, sut, truth, validate
from mbench.adapters import ADAPTERS
from mbench.adapters.base import Adapter, Json, Ruleset
from mbench.matrix import Campaign, Cell
from mbench.metrics import perf, proc
from mbench.modes import offline

#: Where results go, relative to the working directory.
DEFAULT_RESULTS = Path("results")

#: The central mmt-stack's probe container on the bench host (#57). A
#: quiet-host campaign pauses it for the measured window — ``docker
#: pause`` only, never stop — so its processing adds no noise, and
#: unpauses it in the campaign's ``finally``, interrupt paths included.
#: A pause that was already there belongs to someone else and stays.
PROBE_CONTAINER = "mmt-probe"

#: The ``noise.stack_probe`` states a quiet-host campaign records (review
#: L2): the probe was running and unpaused, so this campaign paused it
#: (``paused``, unpaused in the ``finally``); it was already paused — a
#: pause that belongs to someone else, left alone (``already_paused``);
#: or it could not be paused — absent, not running or a failed ``docker
#: pause`` (``not_paused``, with ``detail`` saying why).
STACK_PROBE_STATES = ("paused", "already_paused", "not_paused")

#: The cgroup v2 root the ``cgroup_parent`` slice check reads (#75).
CGROUP_ROOT = Path("/sys/fs/cgroup")


class SliceError(ValueError):
    """A run refused: the ``cgroup_parent`` slice does not cover a cell's cpuset.

    ``problems`` lists every cell cpuset the slice's
    ``cpuset.cpus.effective`` does not cover — the same refusal semantics
    as :class:`mbench.provenance.ProvenanceError`: raised before anything
    is paused, staged or started.
    """

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


class QuietHostError(ValueError):
    """A ``quiet_host`` campaign refused: a model unit is active or a
    model-server process runs (#78).

    ``problems`` lists each finding — the same refusal semantics as
    :class:`mbench.provenance.ProvenanceError`: raised before anything is
    paused, staged or started. A name on the campaign's
    ``quiet_host_allow`` excuses its finding instead — warned about and
    recorded, never silent.
    """

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


def _check_slice_coverage(campaign: Campaign, cgroup_root: Path = CGROUP_ROOT) -> str | None:
    """Check the campaign's ``cgroup_parent`` slice covers every cell cpuset.

    Returns ``None`` when the campaign sets no ``cgroup_parent`` (today's
    behaviour), ``"absent"`` when the slice's ``cpuset.cpus.effective``
    does not exist yet — Docker or systemd creates the slice on first
    use — and ``"covered"`` when it exists and covers every cell's cpuset.
    Anything else raises :class:`SliceError` naming each uncovered cpuset:
    the refusal lands before the quiet-host pause, the tmpfs staging and
    every container (#75).
    """
    parent = campaign.cgroup_parent
    if parent is None:
        return None
    path = cgroup_root / parent.strip("/") / "cpuset.cpus.effective"
    try:
        text = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return "absent"
    except OSError as exc:
        raise SliceError(
            [f"cgroup_parent {parent}: {path} cannot be read ({exc.strerror or exc})"]
        ) from None
    try:
        effective = set(sut.parse_cpulist(text))
    except ValueError:
        raise SliceError([f"cgroup_parent {parent}: {path} is not a cpulist ({text!r})"]) from None
    cpusets: dict[tuple[int, ...], list[int]] = {}
    for cell in campaign.cells:
        if cell.cpuset:
            cpusets.setdefault(cell.cpuset, []).append(cell.index)
    problems = [
        f"cgroup_parent {parent}: the slice's cpuset.cpus.effective ({text!r}) "
        f"does not cover cpuset {sut.format_cpulist(cpuset)} (cells "
        f"{', '.join(str(i) for i in indexes)}) — fence the slice for the "
        "measured cluster or drop cgroup_parent"
        for cpuset, indexes in cpusets.items()
        if not set(cpuset) <= effective
    ]
    if problems:
        raise SliceError(problems)
    return "covered"


def _check_model_gate(
    campaign: Campaign,
    source: hostsrc.Source | None,
    *,
    err: Callable[[str], None],
) -> sut.ModelGate:
    """The quiet-host model gate (#78), before any pause, staging or container.

    Refuses — raises :class:`QuietHostError` — while a listed model unit is
    active, a unit or the process list cannot be read, or a model-server
    process runs (name patterns plus the GPU-context rule). A
    ``quiet_host_allow`` name — a unit or a matched pattern — excuses its
    finding instead: warned about, recorded by the caller under
    ``noise.quiet_host``, never silent. A non-quiet campaign never reaches
    here — it records the same fields, without refusing.
    """
    collector = sut.Collector(
        source if source is not None else hostsrc.LiveSource(),
        sut.Options(model_units=campaign.model_units),
    )
    gate = sut.model_gate(
        collector.services(),
        collector.model_processes(),
        campaign.model_units,
        campaign.quiet_host_allow,
    )
    for warning in gate.warnings:
        err(warning)
    if gate.problems:
        raise QuietHostError(gate.problems)
    return gate


@dataclass
class _StackProbePause:
    """What the quiet-host window did to the stack's ``mmt-probe``.

    ``paused`` flips inside :func:`_pause_stack_probe` the moment
    ``docker pause`` reports success — before the log line — so no path
    that took the pause can miss the flag the ``finally``'s unpause
    checks (review B1). ``state`` and ``detail`` are what the campaign's
    SUT record reports under ``noise.stack_probe``.
    """

    state: str = "not_paused"
    paused: bool = False
    detail: str = ""

    def record(self) -> dict[str, Json]:
        """The ``noise.stack_probe`` value of the campaign's SUT record."""
        value: dict[str, Json] = {"container": PROBE_CONTAINER, "state": self.state}
        if self.detail:
            value["detail"] = self.detail
        return value


def _docker_cli(argv: Sequence[str]) -> subprocess.CompletedProcess[bytes]:
    """``docker <argv>`` with output captured; a missing binary is rc 127."""
    try:
        return subprocess.run(["docker", *argv], capture_output=True, check=False)
    except OSError as exc:
        return subprocess.CompletedProcess(list(argv), 127, b"", str(exc).encode())


def _pause_stack_probe(
    docker: Callable[[Sequence[str]], subprocess.CompletedProcess[bytes]],
    out: Callable[[str], None],
    err: Callable[[str], None],
    pause: _StackProbePause,
) -> None:
    """``docker pause mmt-probe`` when the stack's probe is running unpaused.

    Fills ``pause``: ``state``/``detail`` for the record, and ``paused``
    only when *this* campaign took the pause — only then does the
    ``finally`` unpause. ``paused`` is set before the success message,
    so nothing between ``docker pause`` and the flag can lose it (review
    B1). No docker, no such container, an already-paused probe or a
    failed pause all leave it ``False``: nothing was changed, so nothing
    is reverted.
    """
    state = docker(["inspect", "-f", "{{.State.Running}} {{.State.Paused}}", PROBE_CONTAINER])
    if state.returncode != 0:
        pause.detail = (
            "docker inspect failed: "
            f"{state.stderr.decode(errors='replace').strip() or state.returncode}"
        )
        return
    parts = state.stdout.decode().split()
    if len(parts) < 2 or parts[0] != "true":
        pause.detail = f"{PROBE_CONTAINER} is not running"
        return
    if parts[1] == "true":
        pause.state = "already_paused"
        return
    result = docker(["pause", PROBE_CONTAINER])
    if result.returncode != 0:
        pause.detail = (
            "docker pause failed: "
            f"{result.stderr.decode(errors='replace').strip() or result.returncode}"
        )
        err(f"mbench run: docker pause {PROBE_CONTAINER} failed ({pause.detail})")
        return
    pause.state = "paused"
    pause.paused = True
    out(f"mbench run: paused {PROBE_CONTAINER} for the measured window")


def _unpause_stack_probe(
    docker: Callable[[Sequence[str]], subprocess.CompletedProcess[bytes]],
    out: Callable[[str], None],
    err: Callable[[str], None],
) -> None:
    """Undo :func:`_pause_stack_probe` — always in the campaign's ``finally``."""
    result = docker(["unpause", PROBE_CONTAINER])
    if result.returncode == 0:
        out(f"mbench run: unpaused {PROBE_CONTAINER}")
    else:
        err(
            f"mbench run: docker unpause {PROBE_CONTAINER} failed: "
            f"{result.stderr.decode(errors='replace').strip() or result.returncode}"
            " — unpause it manually"
        )


def utcnow() -> datetime:
    return datetime.now(UTC)


def _iso(ts: datetime) -> str:
    return ts.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _batch_id(ts: datetime) -> str:
    return ts.strftime("%Y%m%dT%H%M%SZ")


def write(path: Path, text: str) -> None:
    """Write ``text`` to ``path``, failing when the file already exists.

    Results are append-only (AGENTS.md): every result file goes through this
    ``O_EXCL`` open, so nothing under ``results/<date>-<campaign>/`` is ever
    overwritten or replaced.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _unique(path: Path, batch: str, ext: str) -> Path:
    """``name.ext``, else ``name-<batch>.ext``, then ``name-<batch>-N.ext``.

    A taken name gets the batch suffix — the same scheme ``_free_batch``
    gives a repeated batch — and a name taken inside the same second keeps
    counting up (``-2``, ``-3`` …), like the ``batch-N`` run files, so
    ``mbench report`` re-renders never fail with "exists".
    """
    if not path.exists():
        return path
    candidate = path.with_name(f"{path.stem}-{batch}{ext}")
    n = 1
    while candidate.exists():
        n += 1
        candidate = path.with_name(f"{path.stem}-{batch}-{n}{ext}")
    return candidate


def _free_batch(directory: Path, batch: str) -> str:
    """A batch id ``directory`` has not seen: ``batch``, else ``batch-2``, ...

    Every file of one batch carries the id (``runs/<batch>-*.json``,
    ``sut-<batch>.json``, ``REPORT-<batch>.md``), so checking for any of
    them — plus the first batch's plain ``sut.json`` and ``REPORT.md`` —
    keeps a repeat run under the same clock from reusing names.
    """
    runs = directory / "runs"
    candidate = batch
    n = 1
    while True:
        taken = (
            any(runs.glob(f"{candidate}-*.json"))
            or (directory / f"sut-{candidate}.json").exists()
            or (directory / f"REPORT-{candidate}.md").exists()
        )
        if n == 1:
            taken = taken or (directory / "sut.json").exists() or (directory / "REPORT.md").exists()
        if not taken:
            return candidate
        n += 1
        candidate = f"{batch}-{n}"


def _check_rules_provenance(
    cells: Sequence[Cell], factories: Mapping[str, Callable[[], Adapter]]
) -> None:
    """Refuse the run when a ruleset's staged files do not come from the image (#66).

    It runs before the quiet-host pause, the tmpfs staging and every
    container: each ``(tool, ruleset)`` pair is checked once through the
    adapter's
    :meth:`~mbench.adapters.base.Adapter.check_ruleset_provenance` — an
    adapter whose rules are not built inside its image only reads the
    declared flag. Every mismatch is collected, so a campaign with several
    stale rule sets lists them all in the refusal.
    """
    adapters_for: dict[str, Adapter] = {}
    seen: set[tuple[str, Ruleset]] = set()
    problems: list[str] = []
    for cell in cells:
        if not isinstance(cell.ruleset, Ruleset):
            # A not-expressible cell (#89) stages and runs nothing — no
            # provenance to check.
            continue
        if (cell.tool, cell.ruleset) in seen:
            continue
        seen.add((cell.tool, cell.ruleset))
        if cell.tool not in adapters_for:
            try:
                adapters_for[cell.tool] = factories[cell.tool]()
            except Exception:
                # Not a provenance problem, and not a hole either: the
                # cell's own build retries the factory and records a
                # persistent failure as an error run (#8), while a build
                # that recovers reaches ``prepare``, which re-runs the
                # same check before anything is staged (the base hook's
                # contract, #70) — a transient failure here cannot let
                # unverified rules into a pass.
                continue
        try:
            adapters_for[cell.tool].check_ruleset_provenance(cell.ruleset)
        except provenance.ProvenanceError as exc:
            problems.extend(exc.problems)
        except OSError as exc:
            # The staging could not be read at all — removed or made
            # unreadable between matrix.load and the gate. The run is
            # refused the same way as a mismatch (#68); nothing ran
            # either way, and a traceback would only say less.
            problems.append(f"ruleset {cell.ruleset.id}: the staged rules cannot be read ({exc})")
    if problems:
        raise provenance.ProvenanceError(problems)


def core_type(record: dict[str, Json], cpuset: Sequence[int]) -> Json:
    """The core type covering ``cpuset``, labelled from the SUT record.

    ``"unpinned"`` when the run was not pinned, the model name — prefixed
    by the sysfs kind on a hybrid host, where one name covers both classes
    (#57) — when every cpu is of one type, ``"mixed: A+B"`` across types,
    and an unavailable marker when the record cannot say.
    """
    if not cpuset:
        return "unpinned"
    cpu = record.get("host", {}).get("cpu", {})
    core_types = cpu.get("core_types") if isinstance(cpu, dict) else None
    if not isinstance(core_types, list) or not core_types:
        return sut.unavailable("error", "the SUT record has no cpu.core_types")

    def label(ct: Json, cpu_id: int) -> str | None:
        # A hybrid host's two classes share one model name: the sysfs kind
        # is what tells the recorded cpus apart ("p (i7-1360P)", #57).
        if not isinstance(ct, dict):
            return None
        cpus, model = ct.get("cpus"), ct.get("model_name")
        if (
            not isinstance(cpus, str)
            or not isinstance(model, str)
            or cpu_id not in sut.parse_cpulist(cpus)
        ):
            return None
        kind = ct.get("kind")
        return f"{kind} ({model})" if isinstance(kind, str) else model

    types: dict[str, list[int]] = {}
    unknown: list[int] = []
    for cpu_id in cpuset:
        name = next((n for ct in core_types if (n := label(ct, cpu_id)) is not None), None)
        if name is None:
            unknown.append(cpu_id)
        else:
            types.setdefault(name, []).append(cpu_id)
    if len(types) == 1 and not unknown:
        return next(iter(types))
    covered = "+".join(sorted(types))
    if types:
        return f"mixed: {covered}" + (
            f" (+unknown: {sut.format_cpulist(unknown)})" if unknown else ""
        )
    return sut.unavailable("error", f"no core type covers cpus {sut.format_cpulist(cpuset)}")


def run_scope_sut(
    host_record: dict[str, Json],
    tools: list[dict[str, Json]],
    per_run: dict[str, Json],
    run_times: tuple[datetime, datetime],
    pcaps: Sequence[dict[str, Json]],
) -> dict[str, Json]:
    """The run-scope SUT record: the host record plus the run's own fields.

    ``sut_hash`` is recomputed — it covers only the hardware and OS sections,
    so it equals the host record's — and the record must validate under the
    schema's run scope (``tools`` a real array, ``harness.run`` and
    ``harness.pcaps`` objects, ``container_runtime.limits.per_run`` a
    cgroup-limits object).
    """
    record = copy.deepcopy(host_record)
    start, end = run_times
    record["scope"] = "run"
    record["tools"] = tools
    runtime = record.get("container_runtime")
    if isinstance(runtime, dict) and isinstance(runtime.get("limits"), dict):
        runtime["limits"]["per_run"] = per_run
    # A missing or marker container_runtime/harness stays untouched: the
    # schema check below then marks the run invalid rather than crashing.
    harness = record.get("harness")
    if isinstance(harness, dict):
        harness["run"] = {"start": _iso(start), "end": _iso(end)}
        harness["pcaps"] = list(pcaps)
    # An unhashable record is an invalid one; validate reports why.
    with contextlib.suppress(KeyError, TypeError):
        record["sut_hash"] = sut.sut_hash(record)
    return record


def _slug(cell: Cell) -> str:
    """A short filename-safe summary of the cell."""
    extra = "".join(
        f"-{k}{v:g}" if isinstance(v, float) else f"-{k}{v}" for k, v in sorted(cell.extra.items())
    )
    replay = f"x{cell.corpus.replay}" if cell.corpus.replay > 1 else ""
    raw = (
        f"{cell.tool}-{cell.corpus.label}{replay}-{cell.ruleset.id}-"
        f"{cell.config_profile}-t{cell.threads}-c{cell.cpuset_str or 'all'}{extra}"
    )
    return re.sub(r"[^a-z0-9._-]+", "_", raw.lower())[:80]


def _failed_cell_record(
    campaign: Campaign,
    cell: Cell,
    exc: BaseException,
    *,
    batch: str,
    tmpfs: bool,
    at: datetime,
    what: str,
) -> dict[str, Json]:
    """The run record of a cell that never measured: what failed and why.

    ``error`` for an exception — a failed adapter build, a stage or prepare
    error, a crashed pass — and ``interrupted`` for
    ``KeyboardInterrupt``/``SystemExit``. What raised, in ``what``, and the
    exception itself go to ``problems``.
    """
    status = "interrupted" if isinstance(exc, (KeyboardInterrupt, SystemExit)) else "error"
    return {
        "schema_version": 1,
        "batch": batch,
        "campaign": campaign.meta(),
        "cell": {"index": cell.index, "tool": cell.tool},
        "status": status,
        "problems": [f"{what}: {type(exc).__name__}: {exc}"],
        "started_at": _iso(at),
        "ended_at": _iso(at),
        "mode": {"name": campaign.mode, "tmpfs": tmpfs},
        "passes": [],
    }


def _pass_record(
    kind: str, n: int, outcome: offline.Outcome, gt: truth.GroundTruth | None, tool: str
) -> dict[str, Json]:
    """One pass of a run as the run's JSON records it.

    Throughput uses the tool's own processing interval when the pass
    carries one (``timing.basis == "tool"``), else wall time — the
    methodology's basis, with the fallback labelled. ``expected_packets``
    records the corpus count the tool's counters were checked against.
    """
    record: dict[str, Json] = {
        "kind": kind,
        "n": n,
        "status": outcome.status,
        "wall_s": round(outcome.wall_s, 6),
        "returncode": outcome.returncode,
    }
    if outcome.timing is not None:
        record["timing"] = outcome.timing
    if outcome.expected_packets is not None:
        record["expected_packets"] = outcome.expected_packets
    if outcome.unreported_packets is not None:
        # The corpus's declared B2 gap — how many of its packets the
        # reports were allowed to miss — kept visible next to the total.
        record["unreported_packets"] = outcome.unreported_packets
    if outcome.perf is not None:
        record["perf"] = outcome.perf
    if outcome.background is not None:
        record["background"] = outcome.background
    if outcome.resources is not None:
        record["resources"] = outcome.resources
    if outcome.status != "ok":
        record["detail"] = outcome.detail
        return record
    assert outcome.counters is not None and outcome.alerts is not None
    counters = outcome.counters
    basis = outcome.timing["processing_s"] if outcome.timing else None
    seconds = basis if isinstance(basis, int | float) and basis > 0 else outcome.wall_s
    record.update(
        {
            "packets": counters.packets,
            "bytes": counters.bytes,
            "drops": counters.drops,
            "gbps": round(counters.bytes * 8 / seconds / 1e9, 4) if seconds > 0 else None,
            "mpps": round(counters.packets / seconds / 1e6, 4) if seconds > 0 else None,
            "alerts": len(outcome.alerts),
            "extra": dict(counters.extra),
        }
    )
    if gt is not None:
        record["detection"] = truth.score(outcome.alerts, gt, tool=tool).to_dict()
    return record


def _corpus_desc(cell: Cell, looped: offline.StagedReplay | None = None) -> dict[str, Json]:
    """The corpus of a run record (#53): the declared loop count rides
    along — 1 when the corpus is not replayed — with the looped capture's
    sha256 once it was staged."""
    desc = dict(cell.corpus.ref)
    desc["replay"] = cell.corpus.replay
    if looped is not None:
        desc["looped_sha256"] = looped.sha256
    return desc


def _not_expressible_record(
    campaign: Campaign,
    cell: Cell,
    *,
    batch: str,
    tmpfs: bool,
    at: datetime,
) -> dict[str, Json]:
    """The run record of a cell that never runs (#89): the tool cannot
    express the layer's trigger, so no pass exists — the record makes the
    cell's ``not-expressible`` status inspectable and listed, never faked.
    """
    ruleset_desc: dict[str, Json] = {"id": cell.ruleset.id, "not_expressible": True}
    layer = getattr(cell.ruleset, "layer", None)
    if layer is not None:
        ruleset_desc["layer"] = layer
    return {
        "schema_version": 1,
        "batch": batch,
        "campaign": campaign.meta(),
        "cell": {
            "index": cell.index,
            "tool": cell.tool,
            "ruleset": ruleset_desc,
            "config_profile": cell.config_profile,
            "corpus": _corpus_desc(cell),
            "threads": cell.threads,
            "cpuset": cell.cpuset_str,
        },
        "status": "not-expressible",
        "problems": [],
        "started_at": _iso(at),
        "ended_at": _iso(at),
        "mode": {"name": campaign.mode, "tmpfs": tmpfs},
        "passes": [],
    }


def run_cell(
    adapter: Adapter,
    campaign: Campaign,
    cell: Cell,
    *,
    workdir: Path,
    stage_dir: Path,
    tmpfs: bool,
    host_record: dict[str, Json],
    batch: str,
    clock: Callable[[], datetime] = utcnow,
    monotonic: Callable[[], float] = time.monotonic,
    perf_probe: perf.Probe | None = None,
    bg_probe: proc.Probe | None = None,
    harness_cpuset: Sequence[int] = (),
) -> dict[str, Json]:
    """Run one matrix cell: one warm-up pass, then ``repeats`` measured ones.

    Returns the run record, which the caller writes under ``runs/``. The
    record embeds the run-scope SUT; when that record does not validate, the
    run is ``invalid``. ``harness_cpuset`` is the cpuset the harness pinned
    itself to for this cell (the cores the tool does not use), recorded so a
    run proves the measurement was not self-disturbed.
    """
    # run_campaign routes a not-expressible cell to its own record; a
    # direct call always carries a real ruleset.
    assert isinstance(cell.ruleset, Ruleset), type(cell.ruleset)
    started = clock()
    # A replayed corpus (#53) stages its capture looped once per batch —
    # cells over it mount the same file — and its declared counts and truth
    # are scaled by the loop count: the pass's capture holds the corpus
    # replay times, each loop scored from fresh flow state.
    replay = cell.corpus.replay
    looped: offline.StagedReplay | None = None
    if replay > 1:
        looped = offline.stage_replay(cell.corpus.path, cell.corpus.sha256, replay, stage_dir)
        staged = looped.path
    else:
        staged = offline.stage_pcap(cell.corpus.path, cell.corpus.sha256, stage_dir)
    gt = (
        truth.repeat(cell.corpus.truth, looped.shifts_s, looped.sha256, looped.tuple_shift)
        if looped is not None and cell.corpus.truth is not None
        else cell.corpus.truth
    )
    expected = cell.corpus.packets * replay if cell.corpus.packets is not None else None
    unreported = (
        cell.corpus.unreported_packets * replay
        if cell.corpus.unreported_packets is not None
        else None
    )

    passes: list[dict[str, Json]] = []
    plan = [("warmup", 0), *[("measured", n) for n in range(1, campaign.repeats + 1)]]
    problems: list[str] = []
    for kind, n in plan:
        outcome = offline.run_pass(
            adapter,
            cell.ruleset,
            cell.config_profile,
            workdir / ("warmup" if kind == "warmup" else f"pass-{n}"),
            staged,
            cell.threads,
            cell.cpuset,
            campaign.timeout_s,
            clock=monotonic,
            # The corpus's declared packet count is what the tool's
            # counters must equal — a mismatch invalidates the pass (B2);
            # its declared unreported count is what the reports may miss.
            # Both are scaled by the corpus's replay count when it loops.
            expected_packets=expected,
            unreported_packets=unreported,
            # The warm-up warms caches; cycles/pkt belongs to the measured
            # passes only, and so does their background accounting.
            perf_probe=perf_probe if kind == "measured" else None,
            bg_probe=bg_probe if kind == "measured" else None,
            cgroup_parent=campaign.cgroup_parent,
        )
        passes.append(_pass_record(kind, n, outcome, gt, adapter.name))
        if outcome.status == "invalid":
            problems.append(f"{kind} pass {n}: {outcome.detail}")
    ended = clock()

    try:
        tools = [adapter.tools_record()]
    except Exception as exc:
        tools = []
        problems.append(f"tools record: {type(exc).__name__}: {exc}")
    try:
        per_run = adapter.container_limits(cell.cpuset, cgroup_parent=campaign.cgroup_parent)
    except Exception as exc:
        marker = sut.unavailable("error", f"the run's container limits: {exc}")
        per_run = {"cpu_max": marker, "memory_max": marker, "cpuset_cpus": marker}

    # The pcap the passes read, identified by its sha256: the looped
    # capture for a replayed corpus, with the base corpus's sha256 and
    # the loop count alongside (#53).
    pcap_desc: dict[str, Json] = {"name": cell.corpus.label, "sha256": cell.corpus.sha256}
    if looped is not None:
        pcap_desc = {
            "name": cell.corpus.label,
            "sha256": looped.sha256,
            "replay": looped.loops,
            "base_sha256": cell.corpus.sha256,
        }
    run_sut = run_scope_sut(
        host_record,
        tools,
        per_run,
        (started, ended),
        [pcap_desc],
    )
    problems.extend(validate.sut_errors(run_sut))

    measured = [p for p in passes if p["kind"] == "measured"]
    ok = sum(1 for p in measured if p["status"] == "ok")
    if problems:
        status = "invalid"
    elif ok == 0:
        status = "timeout" if any(p["status"] == "timeout" for p in measured) else "error"
    elif ok < len(measured):
        status = "partial"
    else:
        status = "ok"

    ruleset_desc: dict[str, Json] = {"id": cell.ruleset.id, "sha256": cell.ruleset.sha256()}
    # The P5 layer axis fields (#89) ride along when the ruleset carries
    # them: the layer label and, for a 'none' baseline or a layer ruleset,
    # the variant it is or the baseline it deltas against.
    for name in ("layer", "none", "baseline"):
        value = getattr(cell.ruleset, name, None)
        if value is not None:
            ruleset_desc[name] = value
    cell_desc: dict[str, Json] = {
        "index": cell.index,
        "tool": cell.tool,
        "ruleset": ruleset_desc,
        "config_profile": cell.config_profile,
        "corpus": _corpus_desc(cell, looped),
        "threads": cell.threads,
        "cpuset": cell.cpuset_str,
        "core_type": core_type(host_record, cell.cpuset),
        # the cores the harness pinned itself to while the cell ran ("" =
        # not pinned): the "harness on other cores" half of the pinning rule
        "harness_cpuset": sut.format_cpulist(harness_cpuset) if harness_cpuset else "",
    }
    # Mode-specific dimensions a sweep pinned on the cell (``rate`` for the
    # online mode, #13) are recorded beside the campaign dimensions.
    for key in cell.extra:
        if key in cell_desc:
            raise ValueError(f"cell extra key {key!r} shadows a cell field")
    cell_desc.update(dict(cell.extra))
    return {
        "schema_version": 1,
        "batch": batch,
        "campaign": campaign.meta(),
        "cell": cell_desc,
        "status": status,
        "problems": problems,
        "started_at": _iso(started),
        "ended_at": _iso(ended),
        "mode": {"name": "offline", "pcap_staged": staged.name, "tmpfs": tmpfs},
        "passes": passes,
        "sut": run_sut,
    }


@dataclass
class CampaignOutcome:
    """What ``run_campaign`` left on disk."""

    directory: Path
    sut_file: Path | None
    run_files: list[Path] = field(default_factory=list)
    report_file: Path | None = None
    runs: list[dict[str, Json]] = field(default_factory=list)

    @property
    def valid(self) -> int:
        return sum(1 for r in self.runs if r["status"] in ("ok", "partial"))

    @property
    def invalid(self) -> int:
        return sum(1 for r in self.runs if r["status"] == "invalid")

    @property
    def failed(self) -> int:
        return sum(1 for r in self.runs if r["status"] in ("timeout", "error", "interrupted"))


def _collect_sut(model_units: Sequence[str]) -> dict[str, Json]:
    """The campaign's host-scope record, collected as the invoking user.

    The hostname is anonymised to ``sut`` (results are committed to a public
    repository); the collector never uses sudo. ``model_units`` is the
    campaign's model-unit list — the units ``noise.services`` records and
    ``noise.model_stopped`` counts (#78).
    """
    return sut.collect(hostsrc.LiveSource(), sut.Options(alias="sut", model_units=model_units))


#: The signals ``mbench run`` turns into :class:`SignalExit`. The
#: interpreter's default for both kills it outright — no ``finally``, no
#: run record, a live container left behind — so SIGTERM (the default
#: ``kill``, ``timeout``, CI cancellation, ``systemctl stop``) and SIGHUP
#: (a hung-up terminal) are routed through the interrupted path. SIGINT
#: needs no handler — it is already ``KeyboardInterrupt`` — and SIGKILL
#: cannot be caught.
SIGNALS_CAUGHT = (signal.SIGTERM, signal.SIGHUP)


class SignalExit(SystemExit):
    """``SystemExit`` raised by the ``mbench run`` signal handlers.

    The exit code is ``128 + signum``, the shell convention for a death by
    that signal, so an interrupted ``mbench run`` exits with the same
    status as an uncaught one; ``str`` names the signal, so the
    ``interrupted`` run record can say ``received SIGTERM`` instead of
    only ``143``.
    """

    def __init__(self, signum: int) -> None:
        self.signum = signum
        super().__init__(128 + signum)

    def __str__(self) -> str:
        return f"received {signal.Signals(self.signum).name}"


class _SignalState:
    """The shared state of a campaign's signal handlers.

    ``pending`` is ``None`` while a caught signal raises the interrupt
    right away, and a list while a section defers them
    (:func:`_defer_signals`): the handler then appends the interrupt to
    the list instead of raising it. One slot keeps the defer windows
    atomic — entering or leaving one is a single store, with no moment
    where a signal could still raise inside the protected section.
    """

    __slots__ = ("pending",)

    def __init__(self) -> None:
        self.pending: list[BaseException] | None = None


@contextlib.contextmanager
def _signal_handlers() -> Iterator[_SignalState]:
    """Catch :data:`SIGNALS_CAUGHT` and raise :class:`SignalExit` instead.

    Raising routes the default kill signals through the same
    ``BaseException`` paths as a Ctrl-C: the pass kills its container, the
    cell records ``interrupted`` with the signal named, ``REPORT.md`` is
    rendered and the stage dir removed. SIGINT is dispatched too, so a
    deferred section (:func:`_defer_signals`) can also hold a Ctrl-C —
    outside one it raises ``KeyboardInterrupt``, exactly like the
    default handler. Signal handlers are process-global, so they are
    installed only in the main thread (``signal`` requires it) and only
    for the campaign's duration; the previous handlers are restored on
    the way out.
    """
    state = _SignalState()
    if threading.current_thread() is not threading.main_thread():
        yield state
        return
    previous = {sig: signal.getsignal(sig) for sig in (*SIGNALS_CAUGHT, signal.SIGINT)}

    def dispatch(signum: int, _frame: FrameType | None) -> None:
        exc: BaseException = KeyboardInterrupt() if signum == signal.SIGINT else SignalExit(signum)
        if state.pending is not None:
            state.pending.append(exc)
        else:
            raise exc

    for sig in previous:
        signal.signal(sig, dispatch)
    try:
        yield state
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


#: The process-affinity syscalls, module-level so a test can substitute them.
_getaffinity: Callable[[int], set[int]] | None = getattr(os, "sched_getaffinity", None)
_setaffinity: Callable[[int, set[int]], None] | None = getattr(os, "sched_setaffinity", None)


def _harness_cpus(cell: Cell, online: set[int]) -> tuple[int, ...] | None:
    """The cpus the harness pins itself to while ``cell`` runs.

    The tool owns ``cell.cpuset``; the harness (replayer, docker clients,
    the mbench process itself) stays on the other online cores — the
    "harness on other cores" half of the pinning rule (plan §B5). ``None``
    when pinning is impossible (the tool takes every online cpu) or
    unavailable (no ``sched_setaffinity``, empty cpuset).
    """
    if not cell.cpuset or _setaffinity is None:
        return None
    rest = sorted(online - set(cell.cpuset))
    return tuple(rest) if rest else None


@contextlib.contextmanager
def _defer_signals(state: _SignalState, pending: list[BaseException]) -> Iterator[None]:
    """Record a caught signal in ``pending`` instead of raising it.

    The end-of-campaign cleanup and the interrupted-record write must
    finish even when a second signal lands inside them (review N3):
    under this context the handler records a :class:`SignalExit` or a
    ``KeyboardInterrupt`` in ``pending`` and the interrupted work
    continues; the caller re-raises the first pending interrupt once
    the protected section is done. A worker thread installs no
    handlers, so its signals can never land there — the slot is simply
    set and unset.
    """
    previous = state.pending
    state.pending = pending
    try:
        yield
    finally:
        state.pending = previous


def _retry_on_interrupt[T](step: Callable[[], T], pending: list[BaseException]) -> T | None:
    """Run ``step`` to completion; an interrupt raised inside is retried once.

    A real signal cannot raise inside ``step`` under
    :func:`_defer_signals` — it is recorded, never raised — but an
    interrupt raised another way (a monkeypatched fault, an outside
    handler) is appended to ``pending`` and the step retried. Cleanup
    steps are idempotent, so finishing them is always safe. A step that
    interrupts a second time is not facing a transient condition (review
    L1): it is given up on — the interrupts stay in ``pending`` for the
    caller to re-raise — and the remaining steps still run. ``None``
    marks the give-up; a step whose result is used must be skipped then.
    """
    for _ in range(2):
        try:
            return step()
        except (KeyboardInterrupt, SystemExit) as exc:
            pending.append(exc)
    return None


def run_campaign(
    campaign: Campaign,
    *,
    results_dir: Path = DEFAULT_RESULTS,
    directory: Path | None = None,
    adapters: Mapping[str, Callable[[], Adapter]] | None = None,
    collect: Callable[[], dict[str, Json]] | None = None,
    batch: str | None = None,
    clock: Callable[[], datetime] = utcnow,
    monotonic: Callable[[], float] = time.monotonic,
    tmpfs: Path | bool | None = None,
    work_root: Path | None = None,
    perf_probe: perf.Probe | None = None,
    bg_probe: proc.Probe | None = None,
    pin_harness: bool = False,
    docker_run: Callable[[Sequence[str]], subprocess.CompletedProcess[bytes]] | None = None,
    cgroup_root: Path = CGROUP_ROOT,
    model_source: hostsrc.Source | None = None,
    out: Callable[[str], None] = print,
    err: Callable[[str], None] = lambda line: print(line, file=sys.stderr),
) -> CampaignOutcome:
    """Run ``campaign`` and write its results directory.

    ``collect`` returns the campaign's host-scope SUT record (default: a live
    collection as the invoking user, anonymised). ``directory`` overrides
    where results go (default: ``results_dir/<date>-<campaign.name>`` —
    ``mbench sweep`` pins it so every step of one sweep lands in the same
    directory even across a date change). ``adapters`` maps tool
    names to adapter factories (default: ``mbench.adapters.ADAPTERS``).
    ``model_source`` is the host the quiet-host gate inspects (default:
    the live host; tests inject a fake).
    ``tmpfs`` selects the staging directory: ``None`` or ``True``
    auto-detects, a :class:`Path` forces one, ``False`` disables tmpfs
    staging (recorded as ``tmpfs: false``). ``perf_probe`` wraps each pass
    in ``perf stat`` (the default probes this host once when the campaign
    asks ``perf: true``; nothing is recorded otherwise). ``bg_probe``
    accounts each measured pass's per-core background load (the default
    reads this host's ``/proc`` and cgroup tree; #59). ``pin_harness``
    pins the harness process to the cpus the cell's tool does not use,
    restored when the campaign ends. ``docker_run`` runs docker commands —
    the real CLI by default — for the quiet-host ``mmt-probe`` pause
    (tests inject a fake).

    For the campaign's duration the harness owns SIGINT, SIGTERM and
    SIGHUP: a caller's own handler — ``SIG_IGN`` included — is overridden
    so each signal takes the interrupted path (``KeyboardInterrupt`` or
    :class:`SignalExit`), and the previous handlers are restored on the
    way out (decision 2). Handlers are process-global, so they are only
    installed in the main thread; a worker-thread call installs none.
    """
    factories = dict(ADAPTERS) if adapters is None else dict(adapters)
    collect_sut = partial(_collect_sut, campaign.model_units) if collect is None else collect
    # Before the quiet-host pause, the tmpfs staging and every container
    # (#66): a ruleset whose staged rules did not come from the image under
    # test refuses the run here, before anything is touched.
    _check_rules_provenance(campaign.cells, factories)
    # Same gate for the fenced window (#75): a ``cgroup_parent`` slice
    # whose effective cpuset does not cover a cell's refuses the run
    # before any pause or container start. The result is recorded under
    # ``noise.fencing`` of the campaign's SUT record below.
    slice_check = _check_slice_coverage(campaign, cgroup_root)
    # And the model gate (#78): a quiet-host run is refused while a listed
    # model unit is active or a model-server process runs — before any
    # pause, staging or container. What it excused is recorded under
    # ``noise.quiet_host`` below; a non-quiet campaign only records.
    model_gate = _check_model_gate(campaign, model_source, err=err) if campaign.quiet_host else None
    now = clock()
    if directory is None:
        directory = results_dir / f"{now.strftime('%Y-%m-%d')}-{campaign.name}"
    batch_id = _free_batch(directory, batch or _batch_id(now))
    runs_dir = directory / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)

    outcome = CampaignOutcome(directory, None)
    docker = _docker_cli if docker_run is None else docker_run
    probe_pause = _StackProbePause()
    stage_dir_root: Path | None = None
    online: set[int] = set()
    saved_affinity: set[int] | None = None

    # From here on SIGTERM and SIGHUP raise SignalExit, so the default
    # kill signal takes the same interrupted path as a Ctrl-C (review N1):
    # the pass's own handling kills its container, the cell records
    # ``interrupted``, and the finally still runs on every exit.
    with _signal_handlers() as sigstate:
        propagating: BaseException | None = None
        try:
            if campaign.quiet_host:
                assert model_gate is not None
                out("mbench run: this campaign asks for a quiet host — run this first:")
                stops = model_gate.stop_commands or (
                    "# no loaded unexcused model unit — nothing to stop",
                )
                for command in stops:
                    out(f"    {command}")
                out("mbench run: and when it finishes:")
                starts = model_gate.start_commands or (
                    "# no loaded unexcused model unit — nothing to start",
                )
                for command in starts:
                    out(f"    {command}")
                err("mbench run: the harness does not run these itself (no sudo).")
                # The stack's probe the harness may manage itself: paused
                # for the measured window, unpaused in the finally below
                # on every path (#57). It runs inside the try, under
                # signal deferral — a signal between ``docker pause`` and
                # the flag is recorded, not raised, and still resolves to
                # the unpause (review B1).
                pause_pending: list[BaseException] = []
                with _defer_signals(sigstate, pause_pending):
                    _pause_stack_probe(docker, out, err, probe_pause)
                if pause_pending:
                    raise pause_pending[0]

            probe = perf_probe or (perf.Probe() if campaign.perf else None)
            bg = bg_probe if bg_probe is not None else proc.Probe()
            if campaign.perf and probe is not None and probe.unavailable is not None:
                for line in perf.enable_note(probe.unavailable, probe.paranoid):
                    out(line)

            if tmpfs is None or tmpfs is True:
                stage_dir_root = offline.tmpfs_dir()
            elif tmpfs is False:
                stage_dir_root = None
            else:
                stage_dir_root = tmpfs
            if stage_dir_root is None:
                err(
                    "mbench run: no tmpfs mount found: captures are staged on "
                    "the regular filesystem"
                )

            if pin_harness and _getaffinity is not None and _setaffinity is not None:
                saved_affinity = set(_getaffinity(0))
                online = set(_getaffinity(0))

            host_record = collect_sut()
            noise = host_record.get("noise")
            if campaign.quiet_host and isinstance(noise, dict):
                # The measured window says how the stack's probe stood
                # (review L2): paused by this campaign, already paused, or
                # not paused — so a run's record proves the window's state.
                noise["stack_probe"] = probe_pause.record()
                # And what the model gate excused for it (#78): the allow
                # list and the active units/processes it let run — a
                # deliberate exception is never silent in the record.
                assert model_gate is not None
                noise["quiet_host"] = {
                    "allow": list(campaign.quiet_host_allow),
                    "excused_units": list(model_gate.excused_units),
                    "excused_processes": list(model_gate.excused_processes),
                }
            if campaign.cgroup_parent is not None and isinstance(noise, dict):
                # The slice the run's containers went into and whether its
                # pre-pass cpuset check found it (#75): a record proves
                # the window ran under the fence Luong applied.
                fencing = noise.get("fencing")
                if isinstance(fencing, dict):
                    fencing["cgroup_parent"] = campaign.cgroup_parent
                    fencing["slice_check"] = slice_check
            sut_file = _unique(directory / "sut.json", batch_id, ".json")
            write(sut_file, json.dumps(host_record, indent=2, ensure_ascii=False) + "\n")
            outcome.sut_file = sut_file
            with tempfile.TemporaryDirectory(prefix="mbench-run-", dir=work_root) as work_root_dir:
                work = Path(work_root_dir)
                on_tmpfs = stage_dir_root is not None
                stage_dir = work / "staged"
                if stage_dir_root is not None:
                    stage_dir = stage_dir_root / f"mbench-{batch_id}"
                for cell in campaign.cells:
                    interrupt: BaseException | None = None
                    if not isinstance(cell.ruleset, Ruleset):
                        # A not-expressible cell (#89): it exists so the
                        # dry run and the report show it, but it never
                        # runs — no adapter call, no container, no faked
                        # measurement. Its record still goes through the
                        # deferred-write path below like every cell's.
                        record = _not_expressible_record(
                            campaign, cell, batch=batch_id, tmpfs=on_tmpfs, at=now
                        )
                    else:
                        try:
                            adapter = factories[cell.tool]()
                        except Exception as exc:
                            err(f"cell {cell.index} ({cell.tool}): adapter failed: {exc}")
                            record = _failed_cell_record(
                                campaign,
                                cell,
                                exc,
                                batch=batch_id,
                                tmpfs=on_tmpfs,
                                at=now,
                                what=f"adapter {cell.tool}",
                            )
                        else:
                            harness_cpus: tuple[int, ...] = ()
                            if saved_affinity is not None:
                                candidate = _harness_cpus(cell, online)
                                if candidate is None:
                                    if cell.cpuset:
                                        err(
                                            f"cell {cell.index}: the tool pins every online "
                                            "cpu; the harness stays unpinned"
                                        )
                                else:
                                    try:
                                        assert _setaffinity is not None
                                        _setaffinity(0, set(candidate))
                                        harness_cpus = candidate
                                    except OSError as exc:
                                        err(
                                            f"cell {cell.index}: cannot pin the harness "
                                            f"({exc}); running unpinned"
                                        )
                            try:
                                record = run_cell(
                                    adapter,
                                    campaign,
                                    cell,
                                    workdir=work / f"cell-{cell.index:03d}",
                                    stage_dir=stage_dir,
                                    tmpfs=on_tmpfs,
                                    host_record=host_record,
                                    batch=batch_id,
                                    clock=clock,
                                    monotonic=monotonic,
                                    perf_probe=probe,
                                    bg_probe=bg,
                                    harness_cpuset=harness_cpus,
                                )
                            except BaseException as exc:
                                # A crashed cell is a run record, not a lost campaign:
                                # ``error`` — the campaign continues; ``interrupted``
                                # (Ctrl-C, SystemExit) — it is recorded, then re-raised.
                                record = _failed_cell_record(
                                    campaign,
                                    cell,
                                    exc,
                                    batch=batch_id,
                                    tmpfs=on_tmpfs,
                                    at=clock(),
                                    what="the run",
                                )
                                if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                                    interrupt = exc
                                else:
                                    err(f"cell {cell.index} ({cell.tool}): run failed: {exc}")
                    outcome.runs.append(record)
                    path = runs_dir / f"{batch_id}-{cell.index:03d}-{_slug(cell)}.json"
                    # The record write runs under the same deferral as the
                    # cleanup below (review N3): a second signal mid-write is
                    # recorded in ``pending``, not raised, so an interrupted
                    # record is never lost to a partial write; a deferred
                    # interrupt is raised once the record is on disk.
                    pending: list[BaseException] = []

                    def _write_record(run_file: Path, text: str) -> None:
                        write(run_file, text)
                        outcome.run_files.append(run_file)

                    with _defer_signals(sigstate, pending):
                        _retry_on_interrupt(
                            partial(
                                _write_record,
                                path,
                                json.dumps(record, indent=2, ensure_ascii=False) + "\n",
                            ),
                            pending,
                        )
                    err(
                        f"cell {cell.index + 1}/{len(campaign.cells)} "
                        f"({_slug(cell)}): {record['status']}"
                    )
                    if interrupt is None and pending:
                        interrupt = pending[0]
                    if interrupt is not None:
                        raise interrupt
        except BaseException as exc:
            # What is already propagating outlives a signal deferred by the
            # cleanup below: the first interrupt keeps the exit status.
            propagating = exc
            raise
        finally:
            # The cleanup finishes even when a signal lands inside it
            # (review N3): while it runs a caught signal or Ctrl-C is
            # recorded in ``pending`` instead of raising, and a step that
            # still gets an interrupt through is retried once — each step
            # is idempotent — then given up on so the rest of the cleanup
            # still runs (review L1). The first deferred interrupt is
            # re-raised once the cleanup is done, unless one is already
            # propagating.
            pending = []
            with _defer_signals(sigstate, pending):
                # The stack's probe is unpaused first: a production
                # container must not stay frozen a moment longer than the
                # measured window (#57).
                if probe_pause.paused:
                    _retry_on_interrupt(partial(_unpause_stack_probe, docker, out, err), pending)
                # The harness's own affinity is restored on every exit path.
                if saved_affinity is not None:

                    def _restore_affinity() -> None:
                        with contextlib.suppress(OSError):
                            assert _setaffinity is not None
                            _setaffinity(0, saved_affinity)

                    _retry_on_interrupt(_restore_affinity, pending)
                # The tmpfs staging dir never outlives the campaign — clean
                # exit, failed cell or Ctrl-C alike (B1).
                if stage_dir_root is not None:
                    _retry_on_interrupt(
                        partial(
                            shutil.rmtree,
                            stage_dir_root / f"mbench-{batch_id}",
                            ignore_errors=True,
                        ),
                        pending,
                    )
                # And a partial campaign still leaves its report: it renders
                # over whatever run files exist, failed cells listed. A
                # render given up on leaves no report to write.
                from mbench.report import render

                report = _retry_on_interrupt(partial(render.render_dir, directory), pending)

                def _write_report(text: str) -> None:
                    report_file = _unique(directory / "REPORT.md", batch_id, ".md")
                    write(report_file, text)
                    outcome.report_file = report_file

                if report is not None:
                    _retry_on_interrupt(partial(_write_report, report), pending)
            if pending and propagating is None:
                raise pending[0]
    return outcome
