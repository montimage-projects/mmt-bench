"""The P3 scale section of REPORT.md (#106).

The P3 campaigns (``campaigns/p3-*.yaml``) measure mmt-probe at scale:
the flow-count sweep — the ``c-flows-{1k,10k,100k,1m}`` corpora holding
N flows concurrently open — and the rule-set-size ladder — the
generated ``r-syn-1k``/``r-syn-10k`` sets against r0b and r-all. The
section adds, over the same run records the results table renders:

- **Flow count** — per ``c-flows-*`` corpus and ruleset: the cgroup
  ``memory.peak`` high-water mark, Mpps and Gbit/s;
- **Rule-set size** — per ruleset on the size ladder on its corpus:
  the same, plus the cost against r0b.

Cells join the section by their corpus label or ruleset id — the
``c-flows-*``/``r-syn-*`` names are the axes — but the section opens
only on P3 evidence: a ``c-flows-*`` corpus cell, an ``r-syn-*``
ruleset cell or the campaign's own ``p3-*`` name. The bare controls
r0b/r-all on other corpora never open it — they are the P1 and P2
campaigns' sets too, so those reports re-render without the section
(the #104 rule). Flow counts come from the corpus manifest's recorded
``generator.flows`` and r-all's staged count from the committed
classification — committed inputs, re-rendered identically by
``mbench run`` and ``mbench validate`` from the repo root; an id that
records neither reads ``?``, never invented.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from mbench import corpus
from mbench.adapters.base import Json
from mbench.report import p2

if TYPE_CHECKING:
    from mbench.report.render import CellStats

#: The P3 axis names: the generated flow-count corpora and the
#: synthetic rule-set ladder ids.
_FLOWS_RE = re.compile(r"^c-flows-\d+[km]?$")
_SYN_RE = re.compile(r"^r-syn-(\d+)k$")

#: The controls and the image rules — the ladder ends every rules-size
#: table is bracketed by; r0b is the baseline the deltas subtract.
LADDER_SETS = ("r0b", "r-all")
BASELINE = "r0b"


def _syn_n(ident: str) -> int | None:
    """The rule count an ``r-syn-<N>k`` id names; ``None`` for other ids."""
    m = _SYN_RE.match(ident)
    return int(m.group(1)) * 1000 if m else None


def _kind(stats: CellStats) -> str | None:
    """The P3 axis a cell sits on — ``flow`` or ``rules``; ``None`` elsewhere."""
    if _FLOWS_RE.match(p2._corpus_label(stats)):
        return "flow"
    if _syn_n(p2._rs_id(stats)) is not None:
        return "rules"
    return None


def _rules_count(ident: str, cls: Mapping[int, p2.RuleInfo]) -> int | None:
    """The set's loaded-rule count — the syn ids name their own.

    r0b ships none and r-all's staged count comes from the committed
    classification via :func:`p2._set_count`; anything else is ``?``.
    """
    if (n := _syn_n(ident)) is not None:
        return n
    return p2._set_count(ident, cls)


def has_p3_cells(cells: Sequence[CellStats], campaign_name: Json = None) -> bool:
    """Whether the report carries P3 evidence — the section's gate.

    Opens on a ``p3-*`` campaign name or on a cell only a P3 campaign
    produces — a ``c-flows-*`` corpus or an ``r-syn-*`` ruleset. The
    bare controls r0b/r-all on other corpora are the P1 and P2
    campaigns' cells too and never open it alone.
    """
    if not cells:
        return False
    if isinstance(campaign_name, str) and campaign_name.startswith("p3-"):
        return True
    return any(_kind(c) is not None for c in cells)


def _flow_counts(labels: Sequence[str]) -> dict[str, int | None]:
    """``label -> concurrent flow count`` from the corpus manifest.

    The manifest is a committed input like the classification — the
    entries the generator wrote carry ``generator.flows``. A label it
    does not carry, or an entry without the record (an imported
    corpus), reads ``None`` — shown ``?``, never guessed.
    """
    try:
        manifest = corpus.load(corpus.DEFAULT_MANIFEST)
    except (OSError, corpus.ManifestError):
        return dict.fromkeys(labels)
    out: dict[str, int | None] = {}
    for label in labels:
        entry = corpus.find_entry(manifest, label)
        gen = entry.get("generator") if isinstance(entry, dict) else None
        n = gen.get("flows") if isinstance(gen, dict) else None
        out[label] = n if _is_int(n) else None
    return out


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _rss(stats: CellStats) -> str:
    """The cell's RSS-peak cell: the cgroup high-water mark, MiB."""
    return (
        f"{stats.rss_peak_median / 1048576:.0f} MiB" if stats.rss_peak_median is not None else "—"
    )


def _flow_rows(
    cells: Sequence[CellStats],
    flows: Mapping[str, int | None],
) -> list[str]:
    """The flow-count rows — ordered by flow count, then ruleset."""
    from mbench.report.render import _fmt

    order = {ident: i for i, ident in enumerate(LADDER_SETS)}
    rows = sorted(
        cells,
        key=lambda s: (
            flows.get(p2._corpus_label(s)) is None,
            flows.get(p2._corpus_label(s)) or 0,
            order.get(p2._rs_id(s), len(order)),
            s.run.name,
        ),
    )
    lines = [
        "| corpus | flows | ruleset | RSS peak | Mpps | Gbit/s | run |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for stats in rows:
        label = p2._corpus_label(stats)
        n = flows.get(label)
        lines.append(
            f"| {label} | {n if n is not None else '?'} | `{p2._rs_id(stats)}` "
            f"| {_rss(stats)} | {_fmt(stats.mpps_median)} "
            f"| {_fmt(stats.gbps_median, '{:.4g}')} | `{p2._run_name(stats)}` |"
        )
    return lines


def _rules_rows(
    cells: Sequence[CellStats],
    baselines: Mapping[tuple[Json, ...], CellStats],
    cls: Mapping[int, p2.RuleInfo],
) -> list[str]:
    """The rule-set-size rows of one corpus, ordered by rule count.

    r0b is the zero-rule end, r-all the image's staged count, the
    ``r-syn-*`` ids their own count — the ladder reads as loaded-rules
    cost, throughput and memory together.
    """
    from mbench.report.render import _fmt

    def count(stats: CellStats) -> int:
        return _rules_count(p2._rs_id(stats), cls) or 0

    rows = sorted(cells, key=lambda s: (count(s), s.run.name))
    lines = [
        "| corpus | rules | ruleset | RSS peak | Mpps | Gbit/s | Δ Mpps | Δ % | run |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for stats in rows:
        ident = p2._rs_id(stats)
        n = _rules_count(ident, cls)
        delta, delta_pct = p2._delta(stats, baselines.get(p2._key(stats)))
        lines.append(
            f"| {p2._corpus_label(stats)} | {n if n is not None else '?'} | `{ident}` "
            f"| {_rss(stats)} | {_fmt(stats.mpps_median)} "
            f"| {_fmt(stats.gbps_median, '{:.4g}')} | {delta} | {delta_pct} "
            f"| `{p2._run_name(stats)}` |"
        )
    return lines


def _summary(
    flow_cells: Sequence[CellStats],
    rules_groups: Mapping[str, Sequence[CellStats]],
    flows: Mapping[str, int | None],
    baselines: Mapping[tuple[Json, ...], CellStats],
) -> str | None:
    """The section's verdict line, assembled from whatever ran."""
    parts: list[str] = []
    for ident in LADDER_SETS:
        pairs = [
            (n, c)
            for c in flow_cells
            if p2._rs_id(c) == ident
            and c.rss_peak_median is not None
            and (n := flows.get(p2._corpus_label(c))) is not None
        ]
        pairs.sort(key=lambda t: t[0])
        if len(pairs) >= 2:
            n_lo, lo = pairs[0]
            n_hi, hi = pairs[-1]
            lo_rss = (lo.rss_peak_median or 0) / 1048576
            hi_rss = (hi.rss_peak_median or 0) / 1048576
            parts.append(f"{ident} peak RSS {lo_rss:.0f}→{hi_rss:.0f} MiB over {n_lo}→{n_hi} flows")
    for label in sorted(rules_groups):
        group = rules_groups[label]
        top = max(
            (c for c in group if _syn_n(p2._rs_id(c)) is not None and c.mpps_median is not None),
            key=lambda c: _syn_n(p2._rs_id(c)) or 0,
            default=None,
        )
        base = baselines.get(p2._key(top)) if top is not None else None
        if top is None or base is None or not base.mpps_median or top.mpps_median is None:
            continue
        cost = base.mpps_median - top.mpps_median
        parts.append(
            f"{p2._rs_id(top)} costs {100 * cost / base.mpps_median:+.1f}% Mpps vs r0b on {label}"
        )
    if not parts:
        return None
    return "**P3:** " + "; ".join(parts) + "."


def section(
    cells: Sequence[CellStats],
    classification: Mapping[int, p2.RuleInfo] | None = None,
    campaign_name: Json = None,
) -> list[str]:
    """The `P3 — scale` section lines; empty without P3 evidence.

    ``campaign_name`` is the run records' campaign name — a ``p3-*``
    campaign opens the section even on the controls alone; on every
    other campaign it needs a ``c-flows-*`` corpus or an ``r-syn-*``
    ruleset cell — never the bare r0b/r-all sets P1 and P2 run too.
    """
    if not has_p3_cells(cells, campaign_name):
        return []
    cls = classification if classification is not None else p2.load_classification()
    baselines = p2._baselines(cells)

    flow_cells = [c for c in cells if _kind(c) == "flow"]
    flows = _flow_counts([p2._corpus_label(c) for c in flow_cells])

    by_corpus: dict[str, list[CellStats]] = {}
    for stats in cells:
        ident = p2._rs_id(stats)
        if ident in LADDER_SETS or _syn_n(ident) is not None:
            by_corpus.setdefault(p2._corpus_label(stats), []).append(stats)
    # A corpus group tables the size ladder only when a synthetic set
    # sits on it — the r0b/r-all pair alone is every campaign's two
    # ends, not evidence for the rule-size axis.
    rules_groups = {
        label: group
        for label, group in by_corpus.items()
        if any(_syn_n(p2._rs_id(s)) is not None for s in group)
    }

    out = ["## P3 — scale", ""]
    if (line := _summary(flow_cells, rules_groups, flows, baselines)) is not None:
        out += [line, ""]
    if flow_cells:
        out += ["### Flow count", ""]
        out += [*_flow_rows(flow_cells, flows), ""]
    if rules_groups:
        out += ["### Rule-set size", ""]
        for label in sorted(rules_groups):
            out += [f"#### {label}", ""]
            out += [*_rules_rows(rules_groups[label], baselines, cls), ""]
    out += [
        "`RSS peak` is the cgroup `memory.peak` high-water mark, the "
        "median over the ok measured passes (MiB). `flows` is the "
        "corpus manifest's recorded concurrent-flow count — the "
        "c-flows corpora interleave their flows round-robin, all open "
        "at once (corpus/README.md). `rules` counts the set's loaded "
        "rules: r0b ships none, r-all's staged count comes from the "
        "committed classification, the r-syn ids name their own count. "
        "`Δ Mpps` / `Δ %` are the set's cost — the r0b median on the "
        "same corpus, tool, profile, thread count and cpuset minus the "
        "cell's; positive means the rules are slower.",
        "",
    ]
    return out
