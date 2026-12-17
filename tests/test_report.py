"""REPORT.md (#8): question, verdict, setup table, median/IQR/CV per cell,
detection next to throughput, invalid and failed runs listed, sut_hash
mismatches flagged.
"""

from __future__ import annotations

import json
import math
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sutfixtures import replay

from mbench import runner
from mbench.cli import EXIT_OK, EXIT_USAGE, main
from mbench.report import render

HASH_A = "sha256:" + "a" * 64
HASH_B = "sha256:" + "b" * 64
HASH_C = "sha256:" + "c" * 64


def _pass(gbps: float, *, kind: str = "measured", n: int = 1, status: str = "ok") -> dict[str, Any]:
    p: dict[str, Any] = {
        "kind": kind,
        "n": n,
        "status": status,
        "wall_s": 1.0,
        "returncode": 0 if status == "ok" else None,
    }
    if status == "ok":
        p.update(
            {
                "packets": 1_000_000,
                "bytes": int(gbps * 1e9 / 8),
                "drops": 0,
                "gbps": gbps,
                "mpps": 1.0,
                "alerts": 1,
                "detection": {
                    "detection_rate": 1.0,
                    "precision": 1.0,
                    "tp": 1,
                    "fp": 0,
                    "fn": 0,
                },
            }
        )
    else:
        p["detail"] = status
    return p


def _run(
    name: str,
    gbps_values: list[float],
    *,
    status: str = "ok",
    sut_hash: str = HASH_A,
    warmup_gbps: float | None = 99.0,
    cell_overrides: dict[str, Any] | None = None,
    extra_passes: list[dict[str, Any]] | None = None,
    problems: list[str] | None = None,
) -> render.RunFile:
    passes = []
    if warmup_gbps is not None:
        passes.append(_pass(warmup_gbps, kind="warmup", n=0))
    passes += [_pass(g, n=i) for i, g in enumerate(gbps_values, 1)]
    passes += extra_passes or []
    host = replay()
    host["sut_hash"] = sut_hash
    cell: dict[str, Any] = {
        "index": 0,
        "tool": "mmt-probe",
        "ruleset": {"id": "rs", "sha256": "sha256:" + "0" * 64},
        "config_profile": "recommended",
        "corpus": {"label": "c-small", "sha256": "ab"},
        "threads": 1,
        "cpuset": "0-3",
        "core_type": "Cortex-A725",
    }
    cell.update(cell_overrides or {})
    record: dict[str, Any] = {
        "schema_version": 1,
        "batch": "b",
        "campaign": {"name": "test", "question": "does it keep up?"},
        "cell": cell,
        "status": status,
        "problems": problems or [],
        "passes": passes,
        "sut": host,
    }
    return render.RunFile(name, record)


def test_the_report_has_question_verdict_setup_and_stats() -> None:
    host = replay()
    host["sut_hash"] = HASH_A
    run = _run("r1.json", [1.0, 2.0, 3.0])
    md = render.render({"question": "does it keep up?"}, host, [run])

    assert "does it keep up?" in md
    assert "**Verdict:**" in md and "mmt-probe" in md
    assert "## Setup" in md and "Cortex-A725" in md
    assert "c-small" in md and "100%" in md


def test_median_iqr_and_cv_math() -> None:
    run = _run("r.json", [1.0, 2.0, 3.0, 4.0, 5.0])
    stats = render.cell_stats(run)
    assert stats.gbps_median == 3.0
    assert stats.gbps_iqr == pytest.approx(2.0)
    # cv is sample stdev / mean over the measured ok passes
    assert stats.gbps_cv == pytest.approx(1.5811388 / 3.0, rel=1e-4)


def test_mpps_median_and_iqr_render_next_to_gbps() -> None:
    # #64: the report's Mpps column carries the IQR like Gbit/s and
    # cycles/pkt — #10 asked for all three as median + IQR.
    run = _run("r.json", [1.0, 2.0, 3.0, 4.0, 5.0])
    for p, v in zip(run.record["passes"][1:], [0.4, 0.5, 0.6, 0.7, 0.8], strict=True):
        p["mpps"] = v
    stats = render.cell_stats(run)
    assert stats.mpps_median == pytest.approx(0.6)
    assert stats.mpps_iqr == pytest.approx(0.2)
    md = render.render({}, replay(), [run])
    assert "| Mpps median (IQR) |" in md
    row = next(r for r in md.splitlines() if "`r.json`" in r)
    assert "0.6 (0.2)" in row


def test_warmup_is_excluded_from_the_statistics() -> None:
    run = _run("r.json", [1.0, 1.0, 1.0], warmup_gbps=99.0)
    stats = render.cell_stats(run)
    assert stats.gbps_median == 1.0  # not 25.75


def test_a_cv_over_5_percent_is_flagged() -> None:
    quiet = _run("quiet.json", [1.00, 1.01, 0.99])
    loud = _run("loud.json", [0.5, 1.0, 1.5])
    md = render.render({}, replay(), [quiet, loud])
    loud_row = next(r for r in md.splitlines() if "`loud.json`" in r)
    quiet_row = next(r for r in md.splitlines() if "`quiet.json`" in r)
    assert "⚠ rerun" in loud_row
    assert "⚠" not in quiet_row


def test_detection_sits_next_to_throughput() -> None:
    run = _run("r.json", [2.0])
    md = render.render({}, replay(), [run])
    line = next(r for r in md.splitlines() if "c-small" in r and "|" in r)
    assert "2" in line and "100%" in line


def test_a_boolean_detection_rate_is_not_a_rate() -> None:
    # A bool is an int in Python, so ``isinstance(_, int | float)`` lets a
    # hand-written ``detection_rate: true`` through as 1.0 (#40).
    run = _run("r.json", [1.0])
    run.record["passes"][1]["detection"]["detection_rate"] = True
    stats = render.cell_stats(run)
    assert stats.detection_rate is None


@pytest.mark.parametrize(
    "field,stat",
    [
        ("gbps", "gbps_median"),
        ("mpps", "mpps_median"),
        ("mpps", "mpps_iqr"),
        ("precision", "precision"),
        ("cycles_per_packet", "cpp_median"),
    ],
)
def test_a_boolean_is_not_a_number(field: str, stat: str) -> None:
    # The same quirk on the sibling numeric feeds: ``gbps: true`` etc.
    # would feed the median as 1.0 (#40, review M2).
    run = _run("r.json", [1.0])
    measured = run.record["passes"][1]
    if field == "precision":
        measured["detection"]["precision"] = True
    elif field == "cycles_per_packet":
        measured["perf"] = {"cycles_per_packet": True}
    else:
        measured[field] = True
    stats = render.cell_stats(run)
    assert getattr(stats, stat) is None


def test_a_boolean_total_kib_is_not_a_memory_size() -> None:
    host = replay()
    host["host"]["memory"]["total_kib"] = True
    md = render.render({}, host, [_run("r.json", [1.0])])
    line = next(r for r in md.splitlines() if r.startswith("| memory"))
    assert "GiB" not in line


def test_a_boolean_threads_matches_no_verdict_cell() -> None:
    # ``threads: true`` equals 1, so it used to match a verdict_cell asking
    # for one thread — a bool is never a thread count (review M2).
    run = _run("r.json", [1.0], cell_overrides={"threads": True})
    md = render.render({"verdict_cell": {"threads": 1}}, replay(), [run])
    assert "no run measured the cell" in md


def test_a_boolean_threads_sorts_as_no_thread_count() -> None:
    run = _run("r.json", [1.0], cell_overrides={"threads": True})
    assert "0000" in render._cell_key(run)


def test_invalid_timeout_and_error_runs_are_listed() -> None:
    ok = _run("ok.json", [1.0])
    invalid = _run("bad.json", [1.0], status="invalid", problems=["sut: missing field: os"])
    timeout = _run(
        "slow.json",
        [],
        status="timeout",
        warmup_gbps=None,
        extra_passes=[_pass(0, status="timeout", n=1)],
    )
    md = render.render({}, replay(), [ok, invalid, timeout])
    assert "bad.json" in md and "invalid" in md
    assert "slow.json" in md and "timeout" in md
    # the invalid run never reaches the results table; the timeout row shows
    # that nothing measured (no median, no detection)
    rows = [r for r in md.splitlines() if r.startswith("| c-small")]
    assert len(rows) == 2
    assert "bad.json" not in "\n".join(rows)
    slow_row = next(r for r in rows if "`slow.json`" in r)
    assert "—" in slow_row and "0/1" in slow_row


def test_a_sut_hash_mismatch_is_flagged() -> None:
    a = _run("a.json", [1.0], sut_hash=HASH_A)
    b = _run("b.json", [1.0], sut_hash=HASH_B)
    md = render.render({}, replay(), [a, b])
    assert "sut_hash mismatch" in md


def test_matching_hashes_raise_no_flag() -> None:
    a = _run("a.json", [1.0])
    b = _run("b.json", [1.0])
    md = render.render({}, replay(), [a, b])
    assert "mismatch" not in md and "differing" not in md


def test_the_verdict_names_the_fastest_cell() -> None:
    slow = _run("slow.json", [1.0], cell_overrides={"config_profile": "tuned"})
    fast = _run("fast.json", [4.0])
    md = render.render({}, replay(), [slow, fast])
    verdict = md.split("**Verdict:**")[1].split("\n")[0]
    assert "recommended" in verdict and "4" in verdict


def test_a_run_file_with_no_valid_runs_says_so() -> None:
    invalid = _run("bad.json", [], status="invalid", warmup_gbps=None)
    md = render.render({}, replay(), [invalid])
    assert "No valid measurement" in md


def test_render_dir_loads_runs_and_host(tmp_path: Path) -> None:
    directory = tmp_path / "res"
    (directory / "runs").mkdir(parents=True)
    host = replay()
    (directory / "sut.json").write_text(json.dumps(host), encoding="utf-8")
    run = _run("r.json", [1.0])
    (directory / "runs" / "r.json").write_text(json.dumps(run.record), encoding="utf-8")
    md = render.render_dir(directory)
    assert "does it keep up?" in md


def test_load_dir_picks_the_newest_sut_record(tmp_path: Path) -> None:
    # Three batches in one directory: the setup table must show the last
    # batch's host, not the first one's (review L1).
    directory = tmp_path / "res"
    (directory / "runs").mkdir(parents=True)
    for name, tag in (
        ("sut.json", "a" * 64),
        ("sut-20260105T120000Z.json", "b" * 64),
        ("sut-20260105T120000Z-2.json", "c" * 64),
    ):
        record = replay()
        record["sut_hash"] = f"sha256:{tag}"
        (directory / name).write_text(json.dumps(record), encoding="utf-8")
    host, _ = render.load_dir(directory)
    assert host is not None and host["sut_hash"] == "sha256:" + "c" * 64


def test_differing_fields_cover_every_distinct_hash() -> None:
    # Three runs, three hashes; A and B differ on memory, A and C only on
    # the kernel release — a field the A-vs-B diff alone misses (review L2).
    a = _run("a.json", [1.0], sut_hash=HASH_A)
    b = _run("b.json", [1.0], sut_hash=HASH_B)
    c = _run("c.json", [1.0], sut_hash=HASH_C)
    b.record["sut"]["host"]["memory"]["total_kib"] = 1
    c.record["sut"]["os"]["kernel"]["release"] = "other-kernel"
    notes = "\n".join(render._hash_notes([a, b, c]))
    assert "differing fields:" in notes
    assert "host.memory.total_kib" in notes
    assert "os.kernel.release" in notes


# --- mbench report ------------------------------------------------------------


def _results_dir(tmp_path: Path, tools: tuple[str, ...]) -> Path:
    """A results directory with one run file per tool."""
    directory = tmp_path / "res"
    (directory / "runs").mkdir(parents=True)
    for i, tool in enumerate(tools):
        run = _run(f"r{i}.json", [1.0], cell_overrides={"tool": tool})
        (directory / "runs" / f"r{i}.json").write_text(json.dumps(run.record), encoding="utf-8")
    return directory


def test_report_dash_o_outside_local_is_refused_for_a_comparison(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A tool-comparison report stays out of git: -o cannot sneak it into the
    # committed tree (review M1).
    directory = _results_dir(tmp_path, ("mmt-probe", "suricata"))
    out = tmp_path / "COMPARISON.md"
    assert main(["report", str(directory), "-o", str(out)]) == EXIT_USAGE
    assert not out.exists()
    assert "local/" in capsys.readouterr().err


def test_report_dash_o_under_local_writes_a_comparison(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = _results_dir(tmp_path, ("mmt-probe", "suricata"))
    out = tmp_path / "local" / "reports" / "COMPARISON.md"
    out.parent.mkdir(parents=True)
    assert main(["report", str(directory), "-o", str(out)]) == EXIT_OK
    assert "Verdict" in out.read_text(encoding="utf-8")


def test_report_dash_o_dash_prints_a_comparison(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = _results_dir(tmp_path, ("mmt-probe", "suricata"))
    assert main(["report", str(directory), "-o", "-"]) == EXIT_OK
    assert "Verdict" in capsys.readouterr().out


def test_report_without_dash_o_still_prints_a_comparison_outside_local(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = _results_dir(tmp_path, ("mmt-probe", "suricata"))
    assert main(["report", str(directory)]) == EXIT_OK
    captured = capsys.readouterr()
    assert "Verdict" in captured.out
    assert "local/" in captured.err
    assert not (directory / "REPORT.md").exists()


def test_report_dir_writes_report_batch_md_instead_of_overwriting(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A re-render never overwrites: REPORT.md taken -> REPORT-<batch>.md,
    # the runner's own fallback (review L6).
    directory = _results_dir(tmp_path, ("mmt-probe",))
    (directory / "REPORT.md").write_text("the first report\n", encoding="utf-8")
    assert main(["report", str(directory)]) == EXIT_OK
    assert (directory / "REPORT.md").read_text(encoding="utf-8") == "the first report\n"
    reports = [p.name for p in directory.glob("REPORT-*.md")]
    assert len(reports) == 1
    assert "Verdict" in (directory / reports[0]).read_text(encoding="utf-8")


def test_report_dir_twice_in_the_same_second_counts_up(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Two re-renders inside the same second: REPORT-<batch>.md is taken, so
    # the fallback counts up like the run files — -2, -3 — instead of
    # failing "exists" (review N2).
    directory = _results_dir(tmp_path, ("mmt-probe",))
    (directory / "REPORT.md").write_text("the first report\n", encoding="utf-8")
    monkeypatch.setattr(runner, "utcnow", lambda: datetime(2026, 1, 5, 12, 0, 0, tzinfo=UTC))
    for _ in range(3):
        assert main(["report", str(directory)]) == EXIT_OK
    assert (directory / "REPORT.md").read_text(encoding="utf-8") == "the first report\n"
    reports = sorted(p.name for p in directory.glob("REPORT-*.md"))
    assert reports == [
        "REPORT-20260105T120000Z-2.md",
        "REPORT-20260105T120000Z-3.md",
        "REPORT-20260105T120000Z.md",
    ]


# --- the verdict cell (review M2) and the interval (review M5) -------------------


def test_the_verdict_names_the_campaigns_cell() -> None:
    # M2: a campaign's verdict_cell names the cell its question asks about —
    # not the fastest.
    slow = _run("named.json", [1.0], cell_overrides={"threads": 1})
    fast = _run("other.json", [4.0], cell_overrides={"threads": 8})
    md = render.render({"verdict_cell": {"threads": 1}}, replay(), [slow, fast])
    verdict = md.split("**Verdict:**")[1].split("\n")[0]
    assert "1 thread" in verdict and "4 thread" not in verdict.split("median")[0]
    assert "1.0" in verdict or "1 Gbit" in verdict


def test_the_verdict_cell_falls_back_to_the_fastest_unnamed() -> None:
    slow = _run("slow.json", [1.0], cell_overrides={"threads": 1})
    fast = _run("fast.json", [4.0], cell_overrides={"threads": 8})
    md = render.render({}, replay(), [slow, fast])
    verdict = md.split("**Verdict:**")[1].split("\n")[0]
    assert "8 thread" in verdict


def test_a_verdict_cell_with_no_measured_run_says_so() -> None:
    run = _run("r.json", [1.0], cell_overrides={"threads": 8})
    md = render.render({"verdict_cell": {"threads": 1}}, replay(), [run])
    assert "no run measured the cell" in md


def test_the_verdict_cell_matches_the_ruleset_and_corpus_too() -> None:
    cell = {"ruleset": {"id": "r-all"}, "corpus": {"label": "c-benign"}}
    named = _run("named.json", [2.0], cell_overrides=cell)
    other = _run("other.json", [4.0], cell_overrides={"ruleset": {"id": "r0"}})
    md = render.render(
        {"verdict_cell": {"ruleset": "r-all", "corpus": "c-benign"}},
        replay(),
        [named, other],
    )
    verdict = md.split("**Verdict:**")[1].split("\n")[0]
    assert "2 Gbit" in verdict or "2.0" in verdict


# --- the confidence interval: range below 5, order-statistic at >= 5 (M5) -------


def _independent_interval(values: list[float]) -> tuple[float, float, str]:
    """The order-statistic interval for the median, computed independently."""
    xs = sorted(values)
    n = len(xs)
    if n < 5:
        return xs[0], xs[-1], "range"
    for k in range((n + 1) // 2, 0, -1):
        level = 1 - 2 * sum(math.comb(n, j) for j in range(k)) / 2**n
        if level >= 0.95:
            return xs[k - 1], xs[n - k], f"{level:.2%} CI"
    level = 1 - 2 / 2**n
    return xs[0], xs[-1], f"{level:.2%} CI"


@pytest.mark.parametrize("n", [1, 2, 4, 5, 9, 20])
def test_the_interval_matches_the_independent_computation(n: int) -> None:
    values = [float(i * 2 % 7 + i) for i in range(n)]
    assert render.median_ci(values) == pytest.approx(_independent_interval(values))


def test_the_interval_is_the_range_below_five() -> None:
    assert render.median_ci([1.0, 3.0, 2.0]) == (1.0, 3.0, "range")


def test_at_five_passes_the_level_is_exactly_93_75() -> None:
    interval = render.median_ci([5.0, 1.0, 3.0, 2.0, 4.0])
    assert interval is not None
    assert interval[:2] == (1.0, 5.0)
    assert "93.75%" in interval[2]


# --- background-load column (#59) -------------------------------------------


def _bg(
    max_share: float | None,
    *,
    over: bool = False,
    resolved: bool = True,
    cores: dict[str, float | None] | None = None,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    """A pass's background record as the runner writes it."""
    rec: dict[str, Any] = {
        "basis": "proc_stat+task_cpu+cpu.stat",
        "user_hz": 100,
        "window_s": 1.0,
        "window_ticks": 200,
        "resolution": 0.005,
        "resolved": resolved,
        "cores": cores if cores is not None else {"0": max_share},
        "max": max_share,
        "over_limit": over,
        "tool_ticks": 40.0,
        "busy_ticks": 60,
    }
    if not resolved:
        rec["reason"] = "a window of 6 jiffies cannot resolve the 5% limit"
    if warnings is not None:
        rec["warnings"] = warnings
    return rec


def test_the_background_column_shows_the_max_share() -> None:
    run = _run("r.json", [1.0, 2.0])
    run.record["passes"][1]["background"] = _bg(0.02)
    run.record["passes"][2]["background"] = _bg(0.013)
    md = render.render({}, replay(), [run])
    row = next(r for r in md.splitlines() if r.startswith("| c-small"))
    assert "| 2.0% |" in row
    assert "⚠ >5%" not in row


def test_an_over_limit_cell_is_flagged() -> None:
    run = _run("r.json", [1.0])
    run.record["passes"][1]["background"] = _bg(0.2, over=True)
    md = render.render({}, replay(), [run])
    row = next(r for r in md.splitlines() if r.startswith("| c-small"))
    assert "| 20.0% ⚠ >5% |" in row
    assert "methodology's 5 % background limit" in md


def test_a_marker_and_an_unresolvable_pass_show_dash_with_footnotes() -> None:
    run = _run("r.json", [1.0, 2.0])
    run.record["passes"][1]["background"] = {
        "unavailable": "not_supported",
        "reason": "the run handle exposes no cgroup or pid",
    }
    run.record["passes"][2]["background"] = _bg(None, resolved=False)
    md = render.render({}, replay(), [run])
    row = next(r for r in md.splitlines() if r.startswith("| c-small"))
    fields = row.split("|")
    assert fields[13].strip() == "—"
    assert "1 measured pass(es) were too short to resolve" in md
    assert "background accounting unavailable — not_supported" in md


def test_a_boolean_max_is_not_a_share() -> None:
    # the bool-quirk guard applies to background.max too; a resolved pass
    # is still not "too short" — it is malformed, not unresolvable
    run = _run("r.json", [1.0])
    run.record["passes"][1]["background"] = _bg(True)
    stats = render.cell_stats(run)
    assert stats.bg_max is None
    assert stats.bg_unknown == 0


def test_a_warned_only_pass_surfaces_its_warnings_not_too_short() -> None:
    # #60: a resolved pass whose cores all warned keeps max: null — it is
    # not "too short"; its warnings carry the real cause.
    run = _run("r.json", [1.0])
    run.record["passes"][1]["background"] = _bg(
        None,
        cores={"5": None},
        warnings=["cpu 5: the tool's attributed 100.0 jiffies exceed the busy delta"],
    )
    stats = render.cell_stats(run)
    assert stats.bg_unknown == 0
    md = render.render({}, replay(), [run])
    assert "were too short to resolve" not in md
    assert "background accounting warnings — cpu 5" in md


def test_an_unresolved_warned_pass_still_counts_as_too_short() -> None:
    run = _run("r.json", [1.0])
    run.record["passes"][1]["background"] = _bg(
        None, resolved=False, warnings=["cpu 0: /proc/stat counters did not advance"]
    )
    stats = render.cell_stats(run)
    assert stats.bg_unknown == 1
    assert stats.bg_warnings == ("cpu 0: /proc/stat counters did not advance",)
    md = render.render({}, replay(), [run])
    assert "1 measured pass(es) were too short to resolve" in md
    assert "background accounting warnings — cpu 0" in md


# --- Fenced cells (#75) ---------------------------------------------------------


def _fenced_host() -> dict[str, Any]:
    """A SUT record of a host fenced for the X925 cluster (5-9,15-19)."""
    host = replay()
    other = {"cpuset_cpus": "0-4,10-14", "cpuset_cpus_effective": "0-4,10-14"}
    host["noise"]["fencing"] = {
        "cgroup_parent": "mbench.slice",
        "slice_check": "covered",
        "system.slice": dict(other),
        "user.slice": dict(other),
        "init.scope": dict(other),
        "mbench.slice": {
            "cpuset_cpus": "5-9,15-19",
            "cpuset_cpus_effective": "5-9,15-19",
        },
    }
    return host


def test_a_multi_core_cell_on_a_fenced_cluster_is_marked() -> None:
    host = _fenced_host()
    fenced = _run("f.json", [1.0], cell_overrides={"cpuset": "5-9", "core_type": "Cortex-X925"})
    other_cluster = _run("u.json", [1.0], cell_overrides={"cpuset": "0-1"})
    single_core = _run("s.json", [1.0], cell_overrides={"cpuset": "5", "core_type": "Cortex-X925"})
    md = render.render({}, host, [fenced, other_cluster, single_core])
    assert "5-9 (fenced)" in next(r for r in md.splitlines() if "`f.json`" in r)
    # 0-1 sits in the cluster the other slices took — never marked —
    # and a one-cpu cell is not a multi-core cell.
    assert "(fenced)" not in next(r for r in md.splitlines() if "`u.json`" in r)
    assert "(fenced)" not in next(r for r in md.splitlines() if "`s.json`" in r)


def test_no_cgroup_parent_nothing_is_marked() -> None:
    host = _fenced_host()
    host["noise"]["fencing"]["cgroup_parent"] = None
    run = _run("f.json", [1.0], cell_overrides={"cpuset": "5-9"})
    assert "(fenced)" not in render.render({}, host, [run])


def test_an_unreadable_unit_never_marks() -> None:
    # A unit whose effective cpuset could not be read cannot prove the
    # cluster was kept for the bench: nothing is marked on a guess.
    host = _fenced_host()
    host["noise"]["fencing"]["user.slice"] = {
        "unavailable": "needs_root",
        "reason": "cpuset.cpus.effective is readable by root only",
    }
    run = _run("f.json", [1.0], cell_overrides={"cpuset": "5-9"})
    assert "(fenced)" not in render.render({}, host, [run])


def test_an_old_record_without_fencing_renders_unmarked() -> None:
    host = replay()
    host["noise"].pop("fencing", None)
    run = _run("f.json", [1.0], cell_overrides={"cpuset": "5-9"})
    assert "(fenced)" not in render.render({}, host, [run])


# --- the P5 layer section (#89) -----------------------------------------------


def _layer_pass(
    mpps: float,
    *,
    apa: dict[str, int] | None = None,
    fp: int = 0,
    alerts: int = 0,
    cpu_s: float | None = 1.5,
    rss: int | None = 32 * 1024 * 1024,
    n: int = 1,
) -> dict[str, Any]:
    """An ok measured pass of a layer cell: detection over the c-layers truth
    (``apa`` = alerts_per_attack), plus the pass's resources."""
    wall = 2.0
    p: dict[str, Any] = {
        "kind": "measured",
        "n": n,
        "status": "ok",
        "wall_s": wall,
        "returncode": 0,
        "packets": int(mpps * wall * 1e6),
        "bytes": int(mpps * wall * 1e6 * 64),
        "drops": 0,
        "gbps": mpps * 64 * 8 / 1000,
        "mpps": mpps,
        "alerts": alerts,
    }
    if apa is not None:
        matched = sum(1 for v in apa.values() if v)
        p["detection"] = {
            "tp": matched,
            "fn": len(apa) - matched,
            "fp": fp,
            "alerts": sum(apa.values()) + fp,
            "matched_alerts": sum(apa.values()),
            "detection_rate": matched / len(apa) if apa else None,
            "precision": 1.0 if not fp else 0.5,
            "alerts_per_attack": dict(apa),
        }
    if cpu_s is not None or rss is not None:
        p["resources"] = {
            "source": "cgroup",
            "window_s": wall - 0.1,
            "cpu_s": cpu_s,
            "cpu_basis": "cpu.stat" if cpu_s is not None else None,
            "peak_rss_bytes": rss,
            "rss_basis": "memory.peak" if rss is not None else None,
        }
    return p


def _layer_run(
    name: str,
    tool: str,
    ruleset: dict[str, Any],
    corpus: str,
    passes: list[dict[str, Any]],
    *,
    profile: str = "recommended",
    status: str = "ok",
) -> render.RunFile:
    host = replay()
    host["sut_hash"] = HASH_A
    cell = {
        "index": 0,
        "tool": tool,
        "ruleset": ruleset,
        "config_profile": profile,
        "corpus": {"label": corpus, "sha256": "ab"},
        "threads": 1,
        "cpuset": "4",
        "core_type": "x925",
    }
    record: dict[str, Any] = {
        "schema_version": 1,
        "batch": "b",
        "campaign": {"name": "p5-layers", "question": "what does a layer cost?"},
        "cell": cell,
        "status": status,
        "problems": [],
        "passes": passes,
        "sut": host,
    }
    return render.RunFile(name, record)


MATCH = "c-layers-match"
L3 = {"l2-eth-1": 0, "l3-ip-1": 0, "l3-ip-2": 0, "l4-tcp-1": 0, "l7-http-1": 0}


def _match(**seen: int) -> dict[str, int]:
    return {**L3, **seen}


def _layer_row(md: str, run_name: str) -> str:
    """The `Layer rules` section's row for ``run_name`` (the results table's
    row carries the name too — the section's half is what is checked)."""
    section = md.split("## Layer rules", 1)[-1]
    return next(line for line in section.splitlines() if f"`{run_name}`" in line)


def test_the_layer_section_shows_rates_resources_counts_and_the_delta() -> None:
    none = _layer_run(
        "none.json",
        "mmt-probe",
        {"id": "p5-mmt-none", "none": "none"},
        MATCH,
        [_layer_pass(2.0, apa=_match(), alerts=0), _layer_pass(2.0, apa=_match(), n=2)],
    )
    layer = _layer_run(
        "layer.json",
        "mmt-probe",
        {"id": "p5-mmt-l3-ip", "layer": "l3-ip", "baseline": "p5-mmt-none"},
        MATCH,
        [_layer_pass(1.6, apa=_match(**{"l3-ip-1": 1, "l3-ip-2": 1}), alerts=2)],
    )
    md = render.render({}, replay(), [none, layer])
    assert "## Layer rules" in md and f"### {MATCH}" in md
    row = _layer_row(md, "layer.json")
    # mpps 1.6 and gbps 0.8192 shown, cpu 1.5/2.0 = 0.75 cores, 32 MiB,
    # the layer's 2 attacks detected, delta 2.0 - 1.6 = +0.4 (+20 %)
    assert "| 1.6 | 0.8192 | 0.75 | 32 MiB | 2 | 0 | 0 | +0.4 | +20.0% |" in row
    none_row = _layer_row(md, "none.json")
    assert "| none (none) |" in none_row and "| — | — | `none.json` |" in none_row


def test_a_layer_cell_missing_its_truth_is_flagged() -> None:
    none = _layer_run(
        "none.json",
        "mmt-probe",
        {"id": "p5-mmt-none", "none": "none"},
        MATCH,
        [_layer_pass(2.0, apa=_match())],
    )
    layer = _layer_run(
        "layer.json",
        "mmt-probe",
        {"id": "p5-mmt-l3-ip", "layer": "l3-ip", "baseline": "p5-mmt-none"},
        MATCH,
        [_layer_pass(1.6, apa=_match(**{"l3-ip-1": 1}), alerts=1)],
    )
    md = render.render({}, replay(), [none, layer])
    row = _layer_row(md, "layer.json")
    # one of the layer's two attacks undetected: the rates do not count
    assert "| ⚠ | ⚠ |" in row and "| 1 | 1 | 0 | ⚠ | ⚠ |" in row


def test_a_layer_cell_with_a_false_positive_is_flagged() -> None:
    layer = _layer_run(
        "layer.json",
        "mmt-probe",
        {"id": "p5-mmt-l3-ip", "layer": "l3-ip", "baseline": "p5-mmt-none"},
        MATCH,
        [_layer_pass(1.6, apa=_match(**{"l3-ip-1": 1, "l3-ip-2": 1}), fp=2, alerts=4)],
    )
    md = render.render({}, replay(), [layer])
    row = _layer_row(md, "layer.json")
    assert "| 2 | 0 | 2 | ⚠ | ⚠ |" in row


def test_a_stray_match_outside_the_layer_counts_as_a_false_positive() -> None:
    # the rule fired on another layer's attack too: TP covers the layer's
    # own, the stray match joins FP, and the cell is flagged
    layer = _layer_run(
        "layer.json",
        "mmt-probe",
        {"id": "p5-mmt-l3-ip", "layer": "l3-ip", "baseline": "p5-mmt-none"},
        MATCH,
        [
            _layer_pass(
                1.6,
                apa=_match(**{"l3-ip-1": 1, "l3-ip-2": 1, "l4-tcp-1": 1}),
                alerts=3,
            )
        ],
    )
    md = render.render({}, replay(), [layer])
    row = _layer_row(md, "layer.json")
    assert "| 2 | 0 | 1 | ⚠ | ⚠ |" in row


def test_a_none_cell_that_alerted_is_flagged() -> None:
    none = _layer_run(
        "none.json",
        "suricata",
        {"id": "p5-suricata-none", "none": "none"},
        MATCH,
        [_layer_pass(2.0, apa=_match(**{"l4-tcp-1": 1}), alerts=1)],
    )
    md = render.render({}, replay(), [none])
    row = _layer_row(md, "none.json")
    assert "| ⚠ | ⚠ |" in row


def test_a_layer_cell_on_a_truth_less_corpus_is_not_gated() -> None:
    layer = _layer_run(
        "layer.json",
        "zeek",
        {"id": "p5-zeek-l7-http", "layer": "l7-http", "baseline": "p5-zeek-none"},
        "c-l7",
        [_layer_pass(3.0, apa=None, alerts=0)],
    )
    md = render.render({}, replay(), [layer])
    row = _layer_row(md, "layer.json")
    assert "| 3 | 1.536 |" in row and "| — | — | — |" in row  # no truth: counts all —


def test_a_missing_baseline_shows_no_delta() -> None:
    layer = _layer_run(
        "layer.json",
        "zeek",
        {"id": "p5-zeek-l3-ip", "layer": "l3-ip", "baseline": "p5-zeek-none"},
        MATCH,
        [_layer_pass(1.6, apa=_match(**{"l3-ip-1": 1, "l3-ip-2": 1}), alerts=2)],
    )
    md = render.render({}, replay(), [layer])
    row = _layer_row(md, "layer.json")
    assert "| 2 | 0 | 0 | — | — |" in row


def test_not_expressible_cells_are_listed_once_and_not_in_the_results() -> None:
    ne = _layer_run(
        "ne.json",
        "suricata",
        {"id": "p5-suricata-l2-eth", "not_expressible": True, "layer": "l2-eth"},
        MATCH,
        [],
        status="not-expressible",
    )
    layer = _layer_run(
        "layer.json",
        "suricata",
        {"id": "p5-suricata-l3-ip", "layer": "l3-ip", "baseline": "p5-suricata-none"},
        MATCH,
        [_layer_pass(1.6, apa=_match(**{"l3-ip-1": 1, "l3-ip-2": 1}), alerts=2)],
    )
    md = render.render({}, replay(), [ne, layer])
    assert md.count("*not-expressible*") == 1
    # the NE record is a row of the layer section, not a 0/0 results row
    results, _, layers = md.partition("## Layer rules")
    assert "ne.json" not in results and "ne.json" not in layers  # only its id
    assert "`p5-suricata-l2-eth`" in layers


def test_a_campaign_without_layer_runs_has_no_section() -> None:
    md = render.render({}, replay(), [_run("r1.json", [1.0])])
    assert "## Layer rules" not in md
