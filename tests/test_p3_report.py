"""REPORT.md's P3 section (#106): the flow-count table, the rule-set-size
ladder, the verdict line and the section gate — all over synthetic run
records.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sutfixtures import replay

from mbench.report import p2, p3, render

ROOT = Path(__file__).resolve().parent.parent

HASH_A = "sha256:" + "a" * 64
MIB = 1048576


def _pass(
    mpps: float,
    *,
    kind: str = "measured",
    n: int = 1,
    gbps: float = 1.0,
    alerts: int = 0,
    rss_mib: int | None = None,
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
    if rss_mib is not None:
        p["resources"] = {"cpu_s": 1.5, "peak_rss_bytes": rss_mib * MIB}
    return p


def _run(
    name: str,
    ruleset: str,
    mpps_values: list[float],
    *,
    corpus_label: str = "c-small",
    campaign: str = "p3-test",
    gbps: float = 1.0,
    rss_mib: int | None = None,
    status: str = "ok",
) -> render.RunFile:
    passes = [_pass(99.0, kind="warmup", n=0, rss_mib=rss_mib)]
    passes += [_pass(v, n=i, gbps=gbps, rss_mib=rss_mib) for i, v in enumerate(mpps_values, 1)]
    host = replay()
    host["sut_hash"] = HASH_A
    record: dict[str, Any] = {
        "schema_version": 1,
        "batch": "b",
        "campaign": {"name": campaign, "question": "does it scale?"},
        "cell": {
            "index": 0,
            "tool": "mmt-probe",
            "ruleset": {"id": ruleset, "sha256": "sha256:" + "0" * 64},
            "config_profile": "recommended",
            "corpus": {"label": corpus_label, "sha256": "ab", "replay": 4},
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


def _section_md(runs: list[render.RunFile], campaign: str | None = None) -> str:
    cells = [render.cell_stats(r) for r in runs]
    return "\n".join(p3.section(cells, p2.load_classification(), campaign))


# --- the section gate ----------------------------------------------------------


def test_foreign_cells_render_no_section() -> None:
    run = _run("r1.json", "rs-other", [1.0] * 5)
    assert p3.section([render.cell_stats(run)], None, "p1-x") == []
    md = render.render({}, replay(), [run])
    assert "## P3" not in md


def test_bare_controls_on_plain_corpora_never_open_the_section() -> None:
    # r0b/r-all on the P1 and P2 corpora are those campaigns' standard
    # sets too — alone they must never add the P3 section (the #104 rule).
    runs = [
        _run("r0b.json", "r0b", [5.0] * 5, corpus_label="c-small"),
        _run("all.json", "r-all", [2.0] * 5, corpus_label="c-small"),
        _run("all-att.json", "r-all", [2.0] * 5, corpus_label="c-attack"),
    ]
    cells = [render.cell_stats(r) for r in runs]
    assert p3.section(cells, None, "p1-headline") == []
    md = render.render({"name": "p1-headline"}, replay(), runs)
    assert "## P3" not in md


def test_p3_campaign_name_opens_the_section() -> None:
    runs = [_run("r0b.json", "r0b", [5.0] * 5, corpus_label="c-small")]
    cells = [render.cell_stats(r) for r in runs]
    assert p3.has_p3_cells(cells, "p3-flows")
    md = render.render({"name": "p3-x", "question": "scale?"}, replay(), runs)
    assert "## P3 — scale" in md


def test_flow_corpora_open_the_section() -> None:
    runs = [_run("f1.json", "r0b", [5.0] * 5, corpus_label="c-flows-1k")]
    cells = [render.cell_stats(r) for r in runs]
    assert p3.has_p3_cells(cells)
    assert "### Flow count" in _section_md(runs)


def test_syn_rulesets_open_the_section() -> None:
    runs = [_run("s1.json", "r-syn-1k", [2.0] * 5, corpus_label="c-attack")]
    cells = [render.cell_stats(r) for r in runs]
    assert p3.has_p3_cells(cells)
    assert "### Rule-set size" in _section_md(runs)


def test_kind_classification() -> None:
    def kind(ruleset: str, label: str) -> str | None:
        run = _run("x.json", ruleset, [1.0], corpus_label=label)
        return p3._kind(render.cell_stats(run))

    assert kind("r0b", "c-flows-1k") == "flow"
    assert kind("r-all", "c-flows-100k") == "flow"
    assert kind("r-syn-1k", "c-attack") == "rules"
    assert kind("r-syn-10k", "c-small") == "rules"
    assert kind("r0b", "c-small") is None
    assert kind("r-all", "c-attack") is None
    assert kind("rs-other", "c-flows-1k") == "flow"  # the corpus is the axis


def test_p1_headline_results_render_no_p3_section() -> None:
    # The committed P1 records carry r0/r0b/r-all cells: a fresh render
    # of the published directory must stay without the P3 section.
    host, runs = render.load_dir(ROOT / "results" / "2026-12-17-p1-headline")
    assert runs
    campaign = next(meta for run in runs if isinstance((meta := run.record.get("campaign")), dict))
    md = render.render(campaign, host, runs)
    assert "## P3" not in md


# --- the flow-count table -------------------------------------------------------


def test_flow_table_orders_by_manifest_flow_count() -> None:
    # c-flows-* flow counts come from the committed manifest
    # (generator.flows): 1k < 10k < 100k < 1m.
    runs = [
        _run("hi.json", "r0b", [1.0] * 5, corpus_label="c-flows-1m", rss_mib=900),
        _run("lo.json", "r0b", [5.0] * 5, corpus_label="c-flows-1k", rss_mib=100),
        _run("mid.json", "r-all", [3.0] * 5, corpus_label="c-flows-10k", rss_mib=400),
    ]
    md = _section_md(runs)
    rows = [line for line in md.splitlines() if line.startswith("| c-flows")]
    labels = [line.split("|")[1].strip() for line in rows]
    assert labels == ["c-flows-1k", "c-flows-10k", "c-flows-1m"]
    assert "| c-flows-1k | 1000 | `r0b` | 100 MiB |" in rows[0]
    assert "| c-flows-10k | 10000 | `r-all` | 400 MiB |" in rows[1]
    assert "| c-flows-1m | 1000000 | `r0b` | 900 MiB |" in rows[2]


def test_flow_table_without_rss_and_without_manifest_record() -> None:
    # No resources record -> RSS "—"; a c-flows label absent from the
    # manifest -> flows "?" and the row sorts last.
    runs = [
        _run("unk.json", "r0b", [1.0] * 5, corpus_label="c-flows-7k"),
        _run("k.json", "r0b", [5.0] * 5, corpus_label="c-flows-1k"),
    ]
    md = _section_md(runs)
    rows = [line for line in md.splitlines() if line.startswith("| c-flows")]
    assert rows[0].startswith("| c-flows-1k | 1000 |")
    assert "| c-flows-7k | ? | `r0b` | — |" in rows[1]


# --- the rule-set-size table -----------------------------------------------------


def test_rules_table_orders_by_rule_count_and_deltas_r0b() -> None:
    runs = [
        _run("s10.json", "r-syn-10k", [1.0] * 5, corpus_label="c-attack", rss_mib=800),
        _run("r0b.json", "r0b", [5.0] * 5, corpus_label="c-attack", rss_mib=100),
        _run("s1.json", "r-syn-1k", [2.0] * 5, corpus_label="c-attack", rss_mib=200),
        _run("all.json", "r-all", [4.0] * 5, corpus_label="c-attack", rss_mib=150),
    ]
    md = _section_md(runs)
    assert "### Rule-set size" in md
    rows = [line for line in md.splitlines() if line.startswith("| c-attack")]
    idents = [line.split("`")[1] for line in rows]
    # r0b ships 0 rules; r-all's staged count is the committed
    # classification's; the syn ids name their own.
    assert idents == ["r0b", "r-all", "r-syn-1k", "r-syn-10k"]
    assert "| c-attack | 0 | `r0b` | 100 MiB | 5 |" in rows[0]
    assert "| c-attack | 94 | `r-all` |" in rows[1]
    assert "| c-attack | 1000 | `r-syn-1k` |" in rows[2]
    assert "| c-attack | 10000 | `r-syn-10k` |" in rows[3]
    # Deltas vs r0b's 5.0 Mpps median; r0b's own row reads —.
    assert "| — | — |" in rows[0]
    assert "+1 | +20.0%" in rows[1]
    assert "+3 | +60.0%" in rows[2]
    assert "+4 | +80.0%" in rows[3]


def test_rules_table_needs_a_syn_set_on_the_corpus() -> None:
    # The r0b/r-all pair alone is every campaign's two ends — no syn set,
    # no ladder table; the section still opens on the c-flows cell.
    runs = [
        _run("r0b.json", "r0b", [5.0] * 5, corpus_label="c-attack"),
        _run("all.json", "r-all", [4.0] * 5, corpus_label="c-attack"),
        _run("f.json", "r0b", [3.0] * 5, corpus_label="c-flows-1k"),
    ]
    md = _section_md(runs)
    assert "## P3 — scale" in md
    assert "### Flow count" in md
    assert "### Rule-set size" not in md


def test_rules_table_groups_per_corpus() -> None:
    runs = [
        _run("a1.json", "r-syn-1k", [2.0] * 5, corpus_label="c-attack"),
        _run("ab.json", "r0b", [5.0] * 5, corpus_label="c-attack"),
        _run("l1.json", "r-syn-1k", [3.0] * 5, corpus_label="c-l7"),
        _run("lb.json", "r0b", [6.0] * 5, corpus_label="c-l7"),
    ]
    md = _section_md(runs)
    assert "#### c-attack" in md and "#### c-l7" in md


# --- the verdict ------------------------------------------------------------------


def test_verdict_reports_rss_growth_and_syn_cost() -> None:
    runs = [
        _run("f1.json", "r0b", [5.0] * 5, corpus_label="c-flows-1k", rss_mib=100),
        _run("f2.json", "r0b", [4.0] * 5, corpus_label="c-flows-1m", rss_mib=800),
        _run("sb.json", "r0b", [5.0] * 5, corpus_label="c-attack"),
        _run("s.json", "r-syn-10k", [1.0] * 5, corpus_label="c-attack"),
    ]
    md = _section_md(runs)
    assert "**P3:** r0b peak RSS 100→800 MiB over 1000→1000000 flows" in md
    assert "r-syn-10k costs +80.0% Mpps vs r0b on c-attack" in md


def test_verdict_is_absent_without_a_ladder() -> None:
    # One flow cell only: no endpoints to compare, no headline claim.
    runs = [_run("f.json", "r0b", [5.0] * 5, corpus_label="c-flows-1k", rss_mib=100)]
    md = _section_md(runs)
    assert "**P3:**" not in md
    assert "## P3 — scale" in md
