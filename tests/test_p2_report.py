"""REPORT.md's P2 section (#103): rule-set cost vs R0b, the N-sweep
curve, the per-rule ranking against the R0b noise floor, and the
attack-density table — all over synthetic run records.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from sutfixtures import replay

from mbench import corpus
from mbench.report import p2, render

ROOT = Path(__file__).resolve().parent.parent

HASH_A = "sha256:" + "a" * 64


def _pass(
    mpps: float,
    *,
    kind: str = "measured",
    n: int = 1,
    gbps: float = 1.0,
    alerts: int = 0,
    detection: dict[str, Any] | None = None,
) -> dict[str, Any]:
    p: dict[str, Any] = {
        "kind": kind,
        "n": n,
        "status": "ok",
        "wall_s": 3.0,
        "returncode": 0,
        "packets": 1_000_000,
        "bytes": 64_000_000,
        "drops": 0,
        "gbps": gbps,
        "mpps": mpps,
        "alerts": alerts,
    }
    if detection is not None:
        p["detection"] = detection
    return p


def _run(
    name: str,
    ruleset: str,
    mpps_values: list[float],
    *,
    corpus_label: str = "c-small",
    gbps: float = 1.0,
    alerts: int = 0,
    detection: dict[str, Any] | None = None,
    status: str = "ok",
) -> render.RunFile:
    passes = [_pass(99.0, kind="warmup", n=0)]
    passes += [
        _pass(v, n=i, gbps=gbps, alerts=alerts, detection=detection)
        for i, v in enumerate(mpps_values, 1)
    ]
    host = replay()
    host["sut_hash"] = HASH_A
    record: dict[str, Any] = {
        "schema_version": 1,
        "batch": "b",
        "campaign": {"name": "p2-test", "question": "what do the rules cost?"},
        "cell": {
            "index": 0,
            "tool": "mmt-probe",
            "ruleset": {"id": ruleset, "sha256": "sha256:" + "0" * 64},
            "config_profile": "recommended",
            "corpus": {"label": corpus_label, "sha256": "ab", "replay": 12},
            "threads": 1,
            "cpuset": "5",
            "core_type": "Cortex-X925",
        },
        "status": status,
        "problems": [],
        "passes": passes,
        "sut": host,
    }
    return render.RunFile(name, record)


CLS = {
    13: p2.RuleInfo("L4", "single", True),
    20: p2.RuleInfo("L4", "temporal", True),
    56: p2.RuleInfo("L4", "embedded-state", True),
    84: p2.RuleInfo("L4", "single", False),
    200: p2.RuleInfo("L7-5g", "single", True),
}


def _section_md(runs: list[render.RunFile], cls: dict[int, p2.RuleInfo] = CLS) -> str:
    cells = [render.cell_stats(r) for r in runs]
    return "\n".join(p2.section(cells, cls))


# --- the section gate ----------------------------------------------------------


def test_foreign_rulesets_render_no_section() -> None:
    run = _run("r1.json", "rs-other", [1.0, 1.0])
    assert p2.section([render.cell_stats(run)], CLS) == []
    md = render.render({}, replay(), [run])
    assert "## P2" not in md


def test_bare_controls_and_r_all_never_open_the_section() -> None:
    # r0/r0b/r-all on P1 corpora are P1's standard sets too: alone they
    # must not add the P2 section (review B1 — every published P1
    # REPORT.md re-rendered without it).
    runs = [
        _run("r0.json", "r0", [6.0] * 5),
        _run("r0b.json", "r0b", [5.0] * 5),
        _run("all.json", "r-all", [2.0] * 5),
    ]
    cells = [render.cell_stats(r) for r in runs]
    assert p2.section(cells, CLS, "p1-headline") == []
    md = render.render({"name": "p1-headline", "question": "rate?"}, replay(), runs, CLS)
    assert "## P2" not in md


def test_p2_campaign_name_opens_the_section() -> None:
    # A p2-* campaign opens even on the controls alone — a sweep file
    # run without --values measures only r-all, still a P2 run.
    runs = [_run("all.json", "r-all", [2.0] * 5)]
    md = render.render({"name": "p2-nsweep", "question": "cost?"}, replay(), runs, CLS)
    assert "## P2 — rule cost" in md


def test_density_corpora_open_the_section_for_r_all() -> None:
    # The density campaign is r-all only: its c-mix-*/c-attack cells are
    # the P2 evidence (its c-small control is not).
    det = {"detection_rate": 1.0, "precision": 1.0, "tp": 10, "fn": 0, "fp": 0}
    runs = [
        _run("all-small.json", "r-all", [0.6] * 5, corpus_label="c-small"),
        _run("all-mix.json", "r-all", [0.4] * 5, corpus_label="c-mix-1", detection=det),
        _run("all-attack.json", "r-all", [0.5] * 5, corpus_label="c-attack", detection=det),
    ]
    cells = [render.cell_stats(r) for r in runs]
    assert p2.has_p2_cells(cells)
    md = _section_md(runs)
    assert "## P2 — rule cost" in md
    assert "### Attack density" in md


def test_p1_headline_results_render_no_p2_section() -> None:
    # The committed P1 records carry r0/r0b/r-all cells: a fresh render
    # of the published directory must stay without the P2 section.
    host, runs = render.load_dir(ROOT / "results" / "2026-12-17-p1-headline")
    assert runs
    campaign = next(meta for run in runs if isinstance((meta := run.record.get("campaign")), dict))
    md = render.render(campaign, host, runs)
    assert "## P2" not in md


def test_kind_classification() -> None:
    assert p2._kind("r0") == "control"
    assert p2._kind("r0b") == "control"
    assert p2._kind("r-l4") == "set"
    assert p2._kind("r-all") == "set"
    assert p2._kind("r-5") == "sweep"
    assert p2._kind("r-rule-13") == "rule"
    assert p2._kind("rs") is None
    assert p2._kind("r-rule-x") is None
    assert p2._kind("r-x") is None


# --- the rule-set cost table ----------------------------------------------------


def test_sets_table_deltas_each_set_against_r0b() -> None:
    runs = [
        _run("r0.json", "r0", [6.0] * 5),
        _run("r0b.json", "r0b", [5.0] * 5),
        _run("l4.json", "r-l4", [4.0] * 5),
        _run("all.json", "r-all", [2.0] * 5),
    ]
    md = _section_md(runs)
    assert "### Rule sets vs r0b" in md
    rows = {line.split("`")[1]: line for line in md.splitlines() if line.startswith("| c-small")}
    # r0b is the baseline: no delta of itself; r0 reads negative (faster).
    assert "| `r0b` | 0 |" in rows["r0b"] and "| — | — |" in rows["r0b"]
    assert "+1 | +20.0%" in rows["r-l4"]
    assert "+3 | +60.0%" in rows["r-all"]
    assert "-1 | -20.0%" in rows["r0"]
    # The staged counts come from the injected classification: r-l4 has
    # three staged L4 rules plus unstaged rule 84; r-all counts all four
    # staged.
    assert "| `r-l4` | 3 |" in rows["r-l4"]
    assert "| `r-all` | 4 |" in rows["r-all"]


def test_sets_table_needs_a_real_ladder() -> None:
    # r0b + r-all alone is the sweep's pair, not a ladder: no sets table.
    md = _section_md(
        [
            _run("r0b.json", "r0b", [5.0] * 5),
            _run("all.json", "r-all", [2.0] * 5),
            _run("n5.json", "r-5", [4.0] * 5),
        ]
    )
    assert "### Rule sets" not in md
    assert "### N-sweep" in md


# --- the N-sweep table -----------------------------------------------------------


def test_nsweep_orders_by_rule_count() -> None:
    runs = [
        _run("all.json", "r-all", [1.0] * 5),
        _run("n50.json", "r-50", [2.0] * 5),
        _run("n1.json", "r-1", [4.0] * 5),
        _run("r0b.json", "r0b", [5.0] * 5),
        _run("n10.json", "r-10", [3.0] * 5),
    ]
    md = _section_md(runs)
    assert "### N-sweep" in md
    order = [line.split("`")[1] for line in md.splitlines() if line.startswith("| c-small")]
    # CLS stages 4 rules -> r-all sorts as N=4, between r-1 and r-10.
    assert order == ["r0b", "r-1", "r-all", "r-10", "r-50"]
    rows = {line.split("`")[1]: line for line in md.splitlines() if line.startswith("| c-small")}
    assert "| 0 | `r0b`" in rows["r0b"]
    assert "| 4 | `r-all`" in rows["r-all"]  # the staged count, not "95"
    assert "+4 | +80.0%" in rows["r-all"]


# --- the per-rule ranking ---------------------------------------------------------


def test_per_rule_ranking_against_the_noise_floor() -> None:
    # r0b spread 4.9-5.2 -> floor 0.3 Mpps; rule 13 costs 1.0 (ranked
    # first), rule 56 costs 0.5 (second), rule 20's 0.05 stays noise.
    runs = [
        _run("r0b.json", "r0b", [5.0, 5.1, 4.9, 5.0, 5.2]),
        _run("r13.json", "r-rule-13", [4.0] * 5),
        _run("r56.json", "r-rule-56", [4.5] * 5),
        _run("r20.json", "r-rule-20", [4.95] * 5),
    ]
    md = _section_md(runs)
    assert "### Per-rule cost" in md
    assert "**Noise floor:** 0.3 Mpps" in md
    lines = [line for line in md.splitlines() if line.startswith("| c-small")]
    assert lines[0].startswith("| c-small | 13 |")
    assert lines[1].startswith("| c-small | 56 |")
    r13, r56, r20 = lines[0], lines[1], lines[2]
    assert "| 13 | L4 | single | 4 | +1 |" in r13
    assert "| 1 | `r13.json` |" in r13
    assert "| 56 | L4 | embedded-state |" in r56 and "| 2 | `r56.json` |" in r56
    assert "| 20 | L4 | temporal |" in r20
    assert "| +0.05 |" in r20 and "| ≤ noise |" in r20
    # The cost interval propagates the two intervals: r0b [4.9, 5.2] and
    # rule 13's degenerate [4.0, 4.0] -> [0.9, 1.2].
    assert "+0.9 … +1.2" in r13


def test_per_rule_without_baseline_shows_no_cost() -> None:
    md = _section_md([_run("r13.json", "r-rule-13", [4.0] * 5)])
    assert "no r0b baseline" in md
    row = next(line for line in md.splitlines() if line.startswith("| c-small"))
    assert "| — | — | — |" in row  # cost, interval, rank


def test_one_pass_baseline_measures_no_floor() -> None:
    runs = [
        _run("r0b.json", "r0b", [5.0]),  # one ok pass: no repeat spread
        _run("r13.json", "r-rule-13", [4.0] * 5),
    ]
    md = _section_md(runs)
    assert "unmeasured" in md
    row = next(line for line in md.splitlines() if line.startswith("| c-small"))
    assert "| +1 |" in row and row.rstrip().endswith("| — | `r13.json` |")


def test_unclassified_rule_marks_question_marks() -> None:
    runs = [
        _run("r0b.json", "r0b", [5.0] * 5),
        _run("r999.json", "r-rule-999", [4.0] * 5),
    ]
    md = _section_md(runs)
    row = next(line for line in md.splitlines() if line.startswith("| c-small"))
    assert "| 999 | ? | ? |" in row


# --- the attack-density table ------------------------------------------------------


def test_density_table_scores_each_tier(monkeypatch: pytest.MonkeyPatch) -> None:
    manifest = {
        "entries": [
            {"label": "c-small", "packets": 1_000_000},
            {
                "label": "c-mix-1",
                "packets": 1_012_574,
                "generator": {"kind": "mix", "attack_packets": 12574},
            },
        ]
    }
    monkeypatch.setattr(corpus, "load", lambda _path: manifest)
    det = {"detection_rate": 1.0, "precision": 0.9998, "tp": 12574, "fn": 0, "fp": 3}
    det_full = {"detection_rate": 0.99, "precision": 1.0, "tp": 3400, "fn": 33, "fp": 0}
    runs = [
        _run("all-attack.json", "r-all", [0.5] * 5, corpus_label="c-attack", detection=det_full),
        _run("all-small.json", "r-all", [0.6] * 5, corpus_label="c-small", alerts=0),
        _run("all-mix.json", "r-all", [0.4] * 5, corpus_label="c-mix-1", detection=det),
    ]
    md = _section_md(runs)
    assert "### Attack density" in md
    lines = [line for line in md.splitlines() if line.startswith("| c-")]
    assert [line.split("|")[1].strip() for line in lines] == ["c-small", "c-mix-1", "c-attack"]
    small, mix, attack = lines
    assert "| 0.00% |" in small and "| 0* |" in small  # alerts = FP by construction
    assert "1.24%" in mix
    assert "| 12574 | 0 | 3 | 100% (p 100%) | 0.4 |" in mix
    assert "| — | 3400 | 33 | 0 | 99%" in attack


def test_density_not_rendered_without_density_corpora() -> None:
    md = _section_md([_run("all.json", "r-all", [0.6] * 5, corpus_label="c-small")])
    assert "### Attack density" not in md


# --- the section's verdict line ---------------------------------------------------


def test_summary_line_names_the_costs_and_detection() -> None:
    det = {"detection_rate": 1.0, "precision": 1.0, "tp": 10, "fn": 0, "fp": 0}
    runs = [
        _run("r0b.json", "r0b", [5.0] * 5),
        _run("all.json", "r-all", [1.0] * 5),
        _run("r13.json", "r-rule-13", [4.0] * 5),
        _run("mix.json", "r-all", [0.9] * 5, corpus_label="c-mix-1", detection=det),
    ]
    md = _section_md(runs)
    assert "**P2:** r-all costs +80.0% on c-small Mpps vs r0b" in md
    assert "1 of 1 rules cost above the noise floor" in md
    assert "detection 100%" in md


# --- end to end through render() ---------------------------------------------------


def test_render_includes_the_p2_section() -> None:
    runs = [
        _run("r0b.json", "r0b", [5.0] * 5),
        _run("l4.json", "r-l4", [4.0] * 5),
    ]
    md = render.render({"question": "cost?"}, replay(), runs, CLS)
    assert "## P2 — rule cost" in md
    assert "| `r-l4` | 3 |" in md
