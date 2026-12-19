"""The P2 rule-cost section of REPORT.md (#103).

The P2 campaigns (``campaigns/p2-*.yaml``) measure what mmt-security's
rules cost mmt-probe: the named sets against the engine-on baseline
r0b, the nested rule-count sweep, every rule alone, and detection as
the attack share grows. The section adds, over the same run records the
results table renders:

- **Rule-set cost** — each set's Mpps/Gbit/s against r0b on the same
  corpus, tool, profile, thread count and cpuset;
- **N-sweep** — the generated ``r-<N>`` prefixes (nested subsets of
  r-all) plus the r0b/r-all ends, ordered by rule count;
- **Per-rule cost** — every ``r-rule-<id>`` cell's cost vs r0b with the
  interval the two medians' order-statistic intervals propagate, the
  rule's layer and class from the committed classification, and a noise
  floor set by the R0b repeat spread: a rule whose cost is inside it is
  marked ``<= noise``, not ranked;
- **Attack density** — TP/FN/FP and the detection rate per corpus tier
  next to Mpps/Gbit/s.

Cells join the section by their ruleset id — the generated
``rulesets/p2/`` names are the axis — but the section opens only on
P2-specific evidence: a named layer/class set, an ``r-<N>`` sweep step
or an ``r-rule-<id>`` set, any ruleset on the density corpora
(``c-mix-*``, ``c-attack`` — that covers the r-all-only density
campaign), or the campaign's own ``p2-*`` name. The bare controls
r0/r0b and the full set r-all alone never open it — they are the P1
campaigns' standard sets too, so a P1 report must re-render without
the section. Rule layer/class come from
``rulesets/mmt-security.classification.yaml`` (#80): the report reads
it like the corpus manifest — a committed input of the checkout,
re-rendered identically by ``mbench run`` and ``mbench validate`` from
the repo root. Without it (or a rule it does not carry) layer/class and
the staged counts degrade to ``?`` — never invented.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

import yaml

from mbench import corpus
from mbench.adapters.base import Json

if TYPE_CHECKING:
    from mbench.report.render import CellStats


#: The two control rulesets — r0 measures the engine off, r0b on with
#: zero rules; r0b is the baseline every cost delta subtracts.
CONTROLS = ("r0", "r0b")
BASELINE = "r0b"

#: The named sets: the layer sets first, then the class sets, then the
#: full set.
LAYER_SETS = {
    "r-l23": "L2/3",
    "r-l4": "L4",
    "r-l7-web": "L7-web",
    "r-l7-dicom": "L7-dicom",
    "r-l7-5g": "L7-5g",
}
CLASS_SETS = {
    "r-single": "single",
    "r-temporal": "temporal",
    "r-embedded-state": "embedded-state",
}
NAMED_SETS = [*LAYER_SETS, *CLASS_SETS, "r-all"]

_SWEEP_RE = re.compile(r"^r-(\d+)$")
_RULE_RE = re.compile(r"^r-rule-(\d+)$")


class RuleInfo(NamedTuple):
    """What the committed classification says of one rule (#80)."""

    layer: str
    klass: str
    staged: bool  # a .so ships in the image (rule 84 is compiled in — never staged)


def load_classification(
    path: Path = corpus.DEFAULT_CLASSIFICATION,
) -> dict[int, RuleInfo]:
    """``rule id -> RuleInfo`` from the committed classification; empty when absent.

    The report must render without it — a missing or unreadable file
    degrades the P2 columns, it never fails the render.
    """
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError:
        return {}
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list):
        return {}
    out: dict[int, RuleInfo] = {}
    for entry in rules:
        if not isinstance(entry, dict):
            continue
        rid = entry.get("id")
        if isinstance(rid, bool) or not isinstance(rid, int):
            continue
        out[rid] = RuleInfo(
            str(entry.get("layer") or "?"),
            str(entry.get("class") or "?"),
            isinstance(entry.get("file"), str),
        )
    return out


def _rs_id(stats: CellStats) -> str:
    rs = stats.run.record.get("cell", {}).get("ruleset")
    ident = rs.get("id") if isinstance(rs, dict) else None
    return str(ident) if ident is not None else ""


def _sweep_n(ident: str) -> int | None:
    m = _SWEEP_RE.match(ident)
    return int(m.group(1)) if m else None


def _rule_n(ident: str) -> int | None:
    m = _RULE_RE.match(ident)
    return int(m.group(1)) if m else None


def _kind(ident: str) -> str | None:
    """The P2 cell kind a ruleset id belongs to; ``None`` for foreign sets."""
    if ident in CONTROLS:
        return "control"
    if ident in NAMED_SETS:
        return "set"
    if _rule_n(ident) is not None:
        return "rule"
    if _sweep_n(ident) is not None:
        return "sweep"
    return None


def _corpus_label(stats: CellStats) -> str:
    item = stats.run.record.get("cell", {}).get("corpus")
    return str(item.get("label", "?")) if isinstance(item, dict) else "?"


def _density_corpus(label: str) -> bool:
    """A density-ladder corpus label: the attack mixes and c-attack."""
    return label.startswith("c-mix-") or label == "c-attack"


def _is_p2_evidence(stats: CellStats) -> bool:
    """Whether a cell is evidence only a P2 campaign produces.

    The controls r0/r0b and the full set r-all are the P1 campaigns'
    standard rulesets too — on a non-density corpus they say nothing
    about rule cost, so they never open the section alone. Evidence is
    a named layer/class set, an ``r-<N>`` sweep step, an ``r-rule-<id>``
    set, or any set on the density corpora — the last keeps the
    r-all-only density campaign covered.
    """
    ident = _rs_id(stats)
    if _kind(ident) in ("rule", "sweep") or ident in (*LAYER_SETS, *CLASS_SETS):
        return True
    return _density_corpus(_corpus_label(stats))


def has_p2_cells(cells: Sequence[CellStats], campaign_name: Json = None) -> bool:
    """Whether the report carries P2 evidence — the section's gate.

    The section opens on P2-specific cells (see :func:`_is_p2_evidence`)
    or on the campaign's own ``p2-*`` name; the bare controls and r-all
    alone never open it.
    """
    if not any(_kind(_rs_id(c)) is not None for c in cells):
        return False
    if isinstance(campaign_name, str) and campaign_name.startswith("p2-"):
        return True
    return any(_is_p2_evidence(c) for c in cells)


def _key(stats: CellStats) -> tuple[Json, ...]:
    """The fields a cost comparison must share: corpus, tool, profile, threads, cpuset."""
    cell = stats.run.record.get("cell", {})
    return (
        _corpus_label(stats),
        cell.get("tool"),
        cell.get("config_profile"),
        cell.get("threads"),
        cell.get("cpuset"),
    )


def _baselines(cells: Sequence[CellStats]) -> dict[tuple[Json, ...], CellStats]:
    """The r0b cells the deltas subtract, keyed like :func:`_key`.

    Two runs of one baseline keep the one with more ok passes — the same
    rule the layer section applies (#89).
    """
    out: dict[tuple[Json, ...], CellStats] = {}
    for stats in cells:
        if _rs_id(stats) != BASELINE:
            continue
        key = _key(stats)
        cur = out.get(key)
        if cur is None or len(stats.ok) > len(cur.ok):
            out[key] = stats
    return out


def _mpps_values(stats: CellStats) -> list[float]:
    from mbench.report.render import _is_num

    return [float(p["mpps"]) for p in stats.ok if _is_num(p.get("mpps"))]


def _mpps_ci(stats: CellStats) -> tuple[float, float, str] | None:
    from mbench.report.render import median_ci

    return median_ci(_mpps_values(stats))


def _set_count(ident: str, cls: Mapping[int, RuleInfo]) -> int | None:
    """The staged-rule count a set id names; ``None`` without the classification."""
    if ident in CONTROLS:
        return 0
    if _rule_n(ident) is not None:
        return 1
    if (n := _sweep_n(ident)) is not None:
        return n
    if not cls:
        return None
    staged = [r for r in cls.values() if r.staged]
    if ident == "r-all":
        return len(staged)
    if (layer := LAYER_SETS.get(ident)) is not None:
        return sum(1 for r in staged if r.layer == layer)
    if (klass := CLASS_SETS.get(ident)) is not None:
        return sum(1 for r in staged if r.klass == klass)
    return None


def _delta(stats: CellStats, base: CellStats | None) -> tuple[str, str]:
    """``(Δ Mpps, Δ %)`` of the cell against the baseline — positive means cost."""
    if base is None or stats is base or stats.mpps_median is None or not base.mpps_median:
        return ("—", "—")
    cost = base.mpps_median - stats.mpps_median
    return (f"{cost:+.4g}", f"{100 * cost / base.mpps_median:+.1f}%")


def _run_name(stats: CellStats) -> str:
    status = stats.run.record.get("status")
    name = stats.run.name
    return f"{name} ({status})" if status not in (None, "ok") else name


def _sets_rows(
    cells: Sequence[CellStats],
    baselines: Mapping[tuple[Json, ...], CellStats],
    cls: Mapping[int, RuleInfo],
) -> list[str]:
    """The rule-set cost rows — controls first, then the named sets."""
    from mbench.report.render import _fmt

    order = {ident: i for i, ident in enumerate([*CONTROLS, *NAMED_SETS])}
    rows = sorted(
        cells,
        key=lambda s: (order.get(_rs_id(s), len(order)), s.run.name),
    )
    lines = [
        "| corpus | ruleset | rules | Mpps | Gbit/s | Δ Mpps | Δ % | run |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for stats in rows:
        ident = _rs_id(stats)
        count = _set_count(ident, cls)
        delta, delta_pct = _delta(stats, baselines.get(_key(stats)))
        lines.append(
            f"| {_corpus_label(stats)} | `{ident}` | {count if count is not None else '?'} "
            f"| {_fmt(stats.mpps_median)} | {_fmt(stats.gbps_median, '{:.4g}')} "
            f"| {delta} | {delta_pct} | `{_run_name(stats)}` |"
        )
    return lines


def _sweep_rows(
    cells: Sequence[CellStats],
    baselines: Mapping[tuple[Json, ...], CellStats],
    cls: Mapping[int, RuleInfo],
) -> list[str]:
    """The N-sweep rows, ordered by rule count.

    r0b is the zero-rule end, ``r-all`` the full set (the staged count);
    the ``r-<N>`` prefixes sit between, so the curve reads as rule-count
    cost.
    """
    from mbench.report.render import _fmt

    def rule_n(stats: CellStats) -> int:
        ident = _rs_id(stats)
        if ident == BASELINE:
            return 0
        if ident == "r-all":
            return _set_count("r-all", cls) or 999
        return _sweep_n(ident) or 999  # kind gate: only sweep ids reach here

    rows = sorted(cells, key=lambda s: (rule_n(s), s.run.name))
    lines = [
        "| corpus | rules | ruleset | Mpps | Gbit/s | Δ Mpps | Δ % | run |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for stats in rows:
        delta, delta_pct = _delta(stats, baselines.get(_key(stats)))
        lines.append(
            f"| {_corpus_label(stats)} | {rule_n(stats)} | `{_rs_id(stats)}` "
            f"| {_fmt(stats.mpps_median)} | {_fmt(stats.gbps_median, '{:.4g}')} "
            f"| {delta} | {delta_pct} | `{_run_name(stats)}` |"
        )
    return lines


def _rules_rows(
    cells: Sequence[CellStats],
    baselines: Mapping[tuple[Json, ...], CellStats],
    cls: Mapping[int, RuleInfo],
) -> list[str]:
    """The per-rule cost rows of one corpus group, most expensive first.

    A rule's cost is the r0b median minus its own; the bracket under it
    propagates the two medians' intervals — [r0b.lo - rule.hi, r0b.hi -
    rule.lo]. The noise floor is the r0b cell's own repeat spread: a
    rule whose cost is inside it is marked ``<= noise`` and not ranked.
    """
    from mbench.report.render import _fmt

    base = next(
        (b for s in cells if (b := baselines.get(_key(s))) is not None),
        None,
    )
    base_ci = _mpps_ci(base) if base is not None else None
    # The floor needs a real repeat spread: one pass measures no spread.
    floor = (
        base_ci[1] - base_ci[0]
        if base is not None and base_ci is not None and len(base.ok) >= 2
        else None
    )
    lines: list[str]
    if base is not None and base.mpps_median is not None and floor is not None and base_ci:
        lines = [
            f"**Noise floor:** {floor:.4g} Mpps — the r0b repeat spread "
            f"({base_ci[2]} {_fmt(base_ci[0], '{:.4g}')}-{_fmt(base_ci[1], '{:.4g}')} on "
            f"{len(base.ok)} passes; a rule whose |cost| stays under it is "
            "not ranked as a cost.",
            "",
        ]
    elif base is not None and base.mpps_median is not None:
        lines = [
            f"**Noise floor:** unmeasured — r0b has {len(base.ok)} measured "
            "pass(es), no repeat spread; the costs below vs the r0b median "
            "are shown unranked.",
            "",
        ]
    elif base is not None:
        lines = ["*(r0b has no ok measured pass — no noise floor and no costs)*", ""]
    else:
        lines = ["*(no r0b baseline on this corpus — costs not computed)*", ""]
    lines += [
        "| corpus | rule | layer | class | Mpps | cost Mpps | cost interval | rank | run |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    base_med = base.mpps_median if base is not None else None

    def cost_of(stats: CellStats) -> float | None:
        if base_med is None or stats.mpps_median is None:
            return None
        return base_med - stats.mpps_median

    # Most expensive first; unmeasured cells last.
    ranked = sorted(cells, key=lambda s: (cost_of(s) is None, -(cost_of(s) or 0), _rs_id(s)))
    rank = 0
    for stats in ranked:
        rid = _rule_n(_rs_id(stats))
        info = cls.get(rid) if rid is not None else None
        cost = cost_of(stats)
        interval = "—"
        rule_ci = _mpps_ci(stats)
        if cost is not None and rule_ci is not None and base_ci is not None:
            interval = f"{base_ci[0] - rule_ci[1]:+.4g} … {base_ci[1] - rule_ci[0]:+.4g}"
        if cost is None or floor is None:
            mark = "—"
        elif abs(cost) <= floor:
            mark = "≤ noise"
        else:
            rank += 1
            mark = str(rank)
        cost_cell = f"{cost:+.4g}" if cost is not None else "—"
        lines.append(
            f"| {_corpus_label(stats)} | {rid if rid is not None else '?'} "
            f"| {info.layer if info else '?'} "
            f"| {info.klass if info else '?'} | {_fmt(stats.mpps_median)} "
            f"| {cost_cell} | {interval} | {mark} "
            f"| `{_run_name(stats)}` |"
        )
    return lines


def _attack_share(labels: Sequence[str]) -> dict[str, float | None]:
    """``label -> attack-packet share`` from the corpus manifest's mix records.

    The manifest is a committed input like the classification. A
    manifest without the label, or an entry that records no
    ``attack_packets`` (c-attack: every unit is an attack capture but
    the share was never counted packet-wise), gives ``None`` — shown
    ``—``, never guessed.
    """
    try:
        manifest = corpus.load(corpus.DEFAULT_MANIFEST)
    except (OSError, corpus.ManifestError):
        return dict.fromkeys(labels)
    out: dict[str, float | None] = {}
    for label in labels:
        entry = corpus.find_entry(manifest, label)
        gen = entry.get("generator") if isinstance(entry, dict) else None
        attack = gen.get("attack_packets") if isinstance(gen, dict) else None
        packets = entry.get("packets") if isinstance(entry, dict) else None
        if isinstance(attack, int) and isinstance(packets, int) and packets:
            out[label] = attack / packets
        else:
            out[label] = 0.0 if label == "c-small" else None
    return out


def _density_rows(cells: Sequence[CellStats]) -> list[str]:
    """The attack-density rows: TP/FN/FP and detection next to throughput.

    Rows order by attack share; c-small (the k=0 control — truth-less,
    so its every alert is a false positive of construction) leads and
    c-attack's uncounted share sorts last.
    """
    from mbench.report.render import _detected, _fmt, _is_num, _median

    share = _attack_share([_corpus_label(c) for c in cells])
    ordered = sorted(
        cells,
        key=lambda s: (
            share.get(_corpus_label(s)) is None,
            share.get(_corpus_label(s)) or 0,
            _corpus_label(s),
        ),
    )
    lines = [
        "| corpus | attack share | TP | FN | FP | detection | Mpps | Gbit/s | run |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for stats in ordered:
        label = _corpus_label(stats)
        k = share.get(label)
        tps: list[float] = []
        fns: list[float] = []
        fps: list[float] = []
        for p in stats.ok:
            det = p.get("detection")
            if not isinstance(det, dict):
                continue
            for key, acc in (("tp", tps), ("fn", fns), ("fp", fps)):
                if _is_num(det.get(key)):
                    acc.append(float(det[key]))
        if tps or fns or fps:
            tp = f"{_median(tps):.0f}" if tps else "—"
            fn = f"{_median(fns):.0f}" if fns else "—"
            fp = f"{_median(fps):.0f}" if fps else "—"
        elif stats.ok:
            # Truth-less corpus (c-small, k=0): the alert counter is the
            # false-positive count — every alert is unmatched by design.
            alerts = [float(p["alerts"]) for p in stats.ok if _is_num(p.get("alerts"))]
            tp, fn = "—", "—"
            fp = f"{_median(alerts):.0f}*" if alerts else "—"
        else:
            tp = fn = fp = "—"
        share_cell = f"{k:.2%}" if k is not None else "—"
        lines.append(
            f"| {label} | {share_cell} | {tp} | {fn} | {fp} "
            f"| {_detected(stats)} | {_fmt(stats.mpps_median)} "
            f"| {_fmt(stats.gbps_median, '{:.4g}')} | `{_run_name(stats)}` |"
        )
    return lines


def _summary(
    cells: Sequence[CellStats],
    baselines: Mapping[tuple[Json, ...], CellStats],
    cls: Mapping[int, RuleInfo],
) -> str | None:
    """The section's verdict line, assembled from whatever ran."""
    from mbench.report.render import _fmt

    parts: list[str] = []
    costs: list[str] = []
    for key in sorted(baselines):
        base = baselines[key]
        cell = next(
            (
                c
                for c in cells
                if _rs_id(c) == "r-all" and _key(c) == key and c.mpps_median is not None
            ),
            None,
        )
        if cell is None or not base.mpps_median or cell.mpps_median is None:
            continue
        costs.append(
            f"{100 * (base.mpps_median - cell.mpps_median) / base.mpps_median:+.1f}% on {key[0]}"
        )
    if costs:
        parts.append("r-all costs " + " and ".join(costs) + " Mpps vs r0b")
    rules = [c for c in cells if _kind(_rs_id(c)) == "rule"]
    if rules:
        floors: list[tuple[CellStats, CellStats, float]] = []
        for stats in rules:
            b = baselines.get(_key(stats))
            if b is None or len(b.ok) < 2:
                continue
            ci = _mpps_ci(b)
            if ci is not None:
                floors.append((stats, b, ci[1] - ci[0]))
        above = sum(
            1
            for stats, base, floor in floors
            if stats.mpps_median is not None
            and base.mpps_median is not None
            and abs(base.mpps_median - stats.mpps_median) > floor
        )
        if floors:
            parts.append(f"{above} of {len(rules)} rules cost above the noise floor")
    density = [c for c in cells if _density_corpus(_corpus_label(c))]
    rates = sorted(c.detection_rate for c in density if c.detection_rate is not None)
    if rates:
        parts.append(
            f"detection {_fmt(rates[0], '{:.0%}')}-{_fmt(rates[-1], '{:.0%}')} "
            f"over {len(density)} density cell(s)"
        )
    if not parts:
        return None
    return "**P2:** " + "; ".join(parts) + "."


def section(
    cells: Sequence[CellStats],
    classification: Mapping[int, RuleInfo] | None = None,
    campaign_name: Json = None,
) -> list[str]:
    """The `P2 — rule cost` section lines; empty without P2 evidence.

    ``campaign_name`` is the run records' campaign name — a ``p2-*``
    campaign opens the section even on the controls alone; without it
    (and on every other campaign) the section needs P2-specific cells —
    never the bare r0/r0b/r-all sets P1 runs too.
    """
    if not has_p2_cells(cells, campaign_name):
        return []
    p2_cells = [c for c in cells if _kind(_rs_id(c)) is not None]
    cls = classification if classification is not None else load_classification()
    baselines = _baselines(p2_cells)

    by_corpus: dict[str, list[CellStats]] = {}
    for stats in p2_cells:
        by_corpus.setdefault(_corpus_label(stats), []).append(stats)

    out = ["## P2 — rule cost", ""]
    if (line := _summary(p2_cells, baselines, cls)) is not None:
        out += [line, ""]
    # A corpus group tables sets only when it carries a real ladder —
    # controls plus a layer/class set. A lone set, or just the r0b/r-all
    # pair of a sweep dir, has nothing a ladder table adds.
    set_cells = [
        c
        for corpus_cells in by_corpus.values()
        if (
            sum(1 for s in corpus_cells if _kind(_rs_id(s)) in ("control", "set")) > 1
            and any(_rs_id(s) in (*LAYER_SETS, *CLASS_SETS) for s in corpus_cells)
        )
        for c in corpus_cells
        if _kind(_rs_id(c)) in ("control", "set")
    ]
    if set_cells:
        out += ["### Rule sets vs r0b", ""]
        out += [*_sets_rows(set_cells, baselines, cls), ""]
    sweep_cells = [
        c for c in p2_cells if _kind(_rs_id(c)) == "sweep" or _rs_id(c) in ("r0b", "r-all")
    ]
    if any(_kind(_rs_id(c)) == "sweep" for c in sweep_cells):
        out += ["### N-sweep", ""]
        for label in sorted({_corpus_label(c) for c in sweep_cells}):
            group = [c for c in sweep_cells if _corpus_label(c) == label]
            out += [f"#### {label}", ""]
            out += [*_sweep_rows(group, baselines, cls), ""]
    rule_cells = [c for c in p2_cells if _kind(_rs_id(c)) == "rule"]
    if rule_cells:
        out += ["### Per-rule cost", ""]
        for label in sorted({_corpus_label(c) for c in rule_cells}):
            group = [c for c in rule_cells if _corpus_label(c) == label]
            out += [f"#### {label}", ""]
            out += [*_rules_rows(group, baselines, cls), ""]
    density_cells = [c for c in cells if _density_corpus(_corpus_label(c))]
    if density_cells:
        ladder = [
            c for c in cells if _corpus_label(c) == "c-small" or _density_corpus(_corpus_label(c))
        ]
        out += ["### Attack density", ""]
        out += [*_density_rows(ladder), ""]
    out += [
        "`Δ Mpps` / `Δ %` are the set's cost — the r0b median on the same "
        "corpus, tool, profile, thread count and cpuset minus the cell's; "
        "positive means the rules are slower. `rules` counts the set's "
        "staged rules from the committed classification (r0/r0b ship "
        "none). The per-rule `cost interval` propagates the two medians' "
        "order-statistic intervals, and the noise floor is the r0b cell's "
        "repeat spread — a rule inside it is marked `≤ noise`, never "
        "ranked. `attack share` is the manifest's recorded injected share; "
        "`*` on the k=0 row marks a truth-less corpus — its alert count is "
        "the false-positive count by construction.",
        "",
    ]
    return out
