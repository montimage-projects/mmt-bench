"""Campaign YAML to the list of runs it expands into (#8, plan §B1).

A campaign file under ``campaigns/`` asks one question and lists the
dimensions of its matrix: tools, rule sets, config profiles, corpus entries,
thread counts and cpusets. :func:`load` reads and resolves one (schema plus
references: every ruleset, corpus file and ground truth must exist and match
its pin) and expands the cartesian product of :class:`Cell`\\ s — one run
each — that ``runner.py`` executes and ``report/render.py`` compares.
Relative paths in the file resolve against its *anchor*: the directory that
holds ``campaigns/`` when there is one (the repo root), else the file's own
directory.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from mbench import cores, corpus, pcap, sut, truth
from mbench.adapters.base import Ruleset


class CampaignError(ValueError):
    """The campaign file cannot be read, validated or resolved."""

    def __init__(self, message: str, problems: Sequence[str] = ()) -> None:
        self.problems = list(problems)
        super().__init__(message)


#: What a ``core:`` cpuset resolves against: a live or recorded Topology,
#: or the plain ``{model name: cpus}`` mapping the pre-#57 tests pass.
TopologyArg = cores.Topology | Mapping[str, tuple[int, ...]]


@dataclass(frozen=True)
class CorpusRef:
    """A corpus entry resolved to its file, hash and display name.

    ``ref`` is what results and reports may show, through
    :func:`mbench.corpus.result_ref` semantics: label and sha256, plus the
    public fields for a non-local entry. ``packets`` is the declared packet
    count a pass's counters are checked against: the tool must account for
    every packet of the pinned capture (review B2). ``unreported_packets``
    is the manifest's derived declaration of how many of them the tool's
    reports will not carry — ``None`` for a corpus that declares none
    (a path-pinned capture or an entry with no generator block).
    ``replay`` is the campaign item's declared loop count (#53): above 1
    the runner stages the capture looped once per batch — the corpus's
    packets, unreported gap and truth are scaled by it.
    """

    label: str
    path: Path
    sha256: str
    truth: truth.GroundTruth | None
    ref: dict[str, Any]
    packets: int | None = None
    unreported_packets: int | None = None
    replay: int = 1


@dataclass(frozen=True)
class NotExpressible:
    """A ruleset slot a tool cannot express (#89): the cell exists in the
    matrix — the dry run lists it and the report shows it — but it never
    runs: no adapter call, no container, and never a substituted trigger.
    ``layer`` is the axis label the report groups it under.
    """

    id: str
    layer: str | None = None


@dataclass(frozen=True)
class Cell:
    """One run of the matrix: the full assignment of every dimension."""

    index: int
    tool: str
    ruleset: Ruleset | NotExpressible
    config_profile: str
    corpus: CorpusRef
    threads: int
    cpuset: tuple[int, ...]
    cpuset_str: str
    #: Mode-specific dimensions that are not campaign-file fields and so
    #: cannot be swept through the matrix dimensions: the online mode's
    #: offered rate (#13) is pinned here by ``mbench sweep`` and recorded
    #: in the run's ``cell``.
    extra: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Campaign:
    """A campaign file, resolved: every reference points at a real object."""

    name: str
    question: str
    description: str
    mode: str
    quiet_host: bool
    repeats: int
    timeout_s: float
    path: Path
    cells: tuple[Cell, ...]
    # ``perf`` trails so existing positional constructions keep working.
    perf: bool = False
    #: The cell the report's verdict answers on (``verdict_cell`` in the
    #: file), resolved: ``cpuset`` is the canonical cpulist. ``None`` leaves
    #: the verdict on the fastest measured cell.
    verdict_cell: dict[str, Any] | None = None
    #: The cgroup the run containers are placed under (``cgroup_parent`` in
    #: the file, #75): the adapter adds ``--cgroup-parent`` to ``docker
    #: run``. ``None`` keeps docker's default cgroup — today's behaviour.
    cgroup_parent: str | None = None
    #: The ``--cpuset-filter`` the CLI applied (not a campaign-file field):
    #: the filter text as given, recorded so a window's batch says which
    #: core cluster it covered. ``None`` = the whole matrix ran.
    cpuset_filter: str | None = None
    #: The ``--image TOOL=REF`` overrides ``mbench run`` applied (not a
    #: campaign-file field, #84): the adapter image each named tool's cells
    #: run on instead of its adapter's default. ``None`` = every tool on
    #: its default image.
    image_overrides: dict[str, str] | None = None
    #: The ``model_units`` of the file (#78): the model-server units the
    #: quiet-host gate watches and ``noise.services``/``model_stopped``
    #: record — default :data:`mbench.sut.MODEL_UNITS`; ``[]`` watches no
    #: unit (the gate then only watches processes).
    model_units: tuple[str, ...] = sut.MODEL_UNITS
    #: The ``quiet_host_allow`` of the file (#78): unit names or matched
    #: patterns the quiet-host gate excuses — a process is excused only
    #: when every pattern it matched is allowed; a bare comm never
    #: excuses. Recorded under ``noise.quiet_host`` and warned about,
    #: never silent. Default ``()``.
    quiet_host_allow: tuple[str, ...] = ()

    def meta(self) -> dict[str, Any]:
        """The campaign fields a run record and REPORT.md embed."""
        return {
            "name": self.name,
            "question": self.question,
            "description": self.description or None,
            "mode": self.mode,
            "quiet_host": self.quiet_host,
            "perf": self.perf,
            "repeats": self.repeats,
            "timeout_s": self.timeout_s,
            "verdict_cell": self.verdict_cell,
            "cgroup_parent": self.cgroup_parent,
            "cpuset_filter": self.cpuset_filter,
            "image_overrides": (
                dict(self.image_overrides) if self.image_overrides is not None else None
            ),
            "model_units": list(self.model_units),
            "quiet_host_allow": list(self.quiet_host_allow),
        }


def _resolve_def(ident: str, path: Path, base: Path) -> tuple[Ruleset, str]:
    """A ``rulesets/<id>.yaml`` definition: a rule set described, not stored.

    The def points at where the ``.so`` files live (for r-all, the pinned
    image's rules extracted into ``local/``) and says what the tool does
    with them (``security.enable``, ``allow_empty``); the rules themselves
    are never committed. ``provenance.from_image: false`` is the def's
    opt-out of the run's provenance check (#66): the staged rules are not
    extracted from the image under test and need none — the default is
    ``true``, so a hand-made set must say so.

    Returns the ruleset and the def's ``tool`` — the adapter the set's
    files are for (#89): a def-resolved ruleset only produces cells for
    that tool, whichever tools the campaign lists.
    """
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise CampaignError(f"ruleset {ident!r}: {path} cannot be read: {exc}") from None
    if not isinstance(data, dict) or data.get("kind") != "ruleset":
        raise CampaignError(f"ruleset {ident!r}: {path} is not a ruleset definition")
    from mbench import validate

    problems = validate.ruleset_errors(data)
    if problems:
        raise CampaignError(f"ruleset {ident!r}: INVALID", problems)
    provenance = data.get("provenance") or {}
    rules = Path(data["rules"])
    if not rules.is_absolute():
        rules = base / rules
    if not rules.exists():
        hint = f" — {provenance['extract']}" if provenance.get("extract") else ""
        raise CampaignError(f"ruleset {ident!r}: no such file or directory: {rules}{hint}")
    rule_files = data.get("rule_files")
    expected = provenance.get("expect_rules")
    if rule_files is not None:
        # A subset of the directory's .so files (#80): every name must exist
        # and expect_rules counts the subset, not the directory.
        missing = [name for name in rule_files if not (rules / name).is_file()]
        if missing:
            raise CampaignError(f"ruleset {ident!r}: {', '.join(missing)} not under {rules}")
        if expected is not None and len(rule_files) != expected:
            raise CampaignError(
                f"ruleset {ident!r}: rule_files lists {len(rule_files)} .so "
                f"rules, expected {expected} (the definition's provenance)"
            )
    elif expected is not None and rules.is_dir():
        found = len(list(rules.glob("*.so")))
        if found != expected:
            raise CampaignError(
                f"ruleset {ident!r}: {found} .so rules under {rules}, "
                f"expected {expected} (the definition's provenance)"
            )
    security = data.get("security") or {}
    return Ruleset(
        ident,
        rules,
        security=bool(security.get("enable", True)),
        allow_empty=bool(data.get("allow_empty", False)),
        from_image=bool(provenance.get("from_image", True)),
        rule_files=tuple(rule_files) if rule_files is not None else None,
        layer=data.get("layer"),
        none=data.get("none"),
        baseline=data.get("baseline"),
    ), str(data["tool"])


def _resolve_ruleset(
    item: str | dict[str, Any], base: Path
) -> tuple[Ruleset | NotExpressible, frozenset[int], frozenset[str] | None]:
    """A ruleset entry: an id under ``rulesets/``, or ``{id, path?, threads?}``.

    Returns the ruleset (or the :class:`NotExpressible` marker), the thread
    counts it applies to, and its tool scope — ``None`` means every tool,
    an empty set none at all. ``threads`` keeps a rule set out of thread
    counts it cannot run under — the r0/r0b baseline cells, which only the
    main-thread pipeline (t0) survives on the pinned image. ``tools``
    (#89) is the campaign-side restriction; a rulesets def's own ``tool``
    field restricts it further — a def-resolved set never lands on a tool
    whose files it does not carry.

    A ``not_expressible`` item produces the marker, never a ruleset: the
    cell it names exists for the report but never runs (#89).
    """
    threads = frozenset(item.get("threads", ())) if isinstance(item, dict) else frozenset()
    ident = item["id"] if isinstance(item, dict) else item
    if isinstance(item, dict) and item.get("not_expressible"):
        extra = sorted(set(item) - {"id", "tools", "layer", "threads", "not_expressible"})
        if extra:
            raise CampaignError(
                f"ruleset {ident!r}: not_expressible takes only id, tools, layer "
                f"and threads — unexpected {', '.join(extra)}"
            )
        tools = frozenset(item.get("tools") or ())
        if not tools:
            raise CampaignError(
                f"ruleset {ident!r}: not_expressible must name the tool(s) that cannot express it"
            )
        return NotExpressible(ident, layer=item.get("layer")), threads, tools
    raw = item.get("path") if isinstance(item, dict) else None
    scope = frozenset(item["tools"]) if isinstance(item, dict) and "tools" in item else None
    ruleset = None
    tool: str | None = None
    if raw is None:
        path = base / "rulesets" / ident
        definition = path.with_suffix(".yaml")
        if not definition.exists() and re.fullmatch(r"[A-Za-z0-9_-]+", ident):
            # A bare id also resolves one level deeper: the generated P2
            # defs live under rulesets/p2/ and rulesets/p2/rules/ (#80), so
            # `r-5` finds rulesets/p2/r-5.yaml. More than one match is
            # ambiguous and refused; none falls through to the plain path.
            candidates = sorted((base / "rulesets").rglob(f"{ident}.yaml"))
            if len(candidates) > 1:
                raise CampaignError(
                    f"ruleset {ident!r}: ambiguous — " + ", ".join(str(c) for c in candidates)
                )
            if candidates:
                definition = candidates[0]
        if definition.exists():
            ruleset, tool = _resolve_def(ident, definition, base)
        else:
            if not path.exists():
                alt = path.with_suffix(".so")
                if alt.exists():
                    path = alt
    else:
        path = Path(raw)
        if not path.is_absolute():
            path = base / path
    if ruleset is None:
        if not path.exists():
            raise CampaignError(f"ruleset {ident!r}: no such file or directory: {path}")
        ruleset = Ruleset(ident, path)
    if isinstance(item, dict):
        overrides: dict[str, Any] = {}
        if "from_image" in item:
            # The campaign item's own word overrides the resolved default:
            # a hand-made set opts out of the provenance check (#66).
            overrides["from_image"] = bool(item["from_image"])
        for name in ("layer", "none", "baseline"):
            if name in item:
                overrides[name] = item[name]
        if overrides:
            ruleset = replace(ruleset, **overrides)
    # The def's own tool scopes it too: a def-resolved set applies to the
    # item's `tools` (or every tool) intersected with the def's — the
    # intersection may be empty, which selects no tool, never all.
    if tool is not None:
        scope = scope & {tool} if scope is not None else frozenset({tool})
    return ruleset, threads, scope


def _resolve_label(
    item: dict[str, Any], manifest_path: Path, manifest: dict[str, Any]
) -> CorpusRef:
    """A ``{label}`` corpus entry, resolved through the manifest."""
    label = item["label"]
    entry = corpus.find_entry(manifest, label)
    if entry is None:
        raise CampaignError(
            f"corpus: no manifest entry for {label!r} in {manifest_path}",
            [f"{label!r} is not a label of {manifest_path}"],
        )
    check = corpus.check_entry(manifest_path, entry)
    if check.status != "ok":
        raise CampaignError(
            f"corpus {label!r}: {check.status}",
            [f"corpus {label!r}: {p}" for p in check.problems],
        )
    path = manifest_path.parent / str(entry["path"])
    replay = int(item.get("replay", 1))
    if replay > 1:
        _check_classic(path, f"corpus {label!r}")
    gt = None
    if entry.get("ground_truth"):
        gt = _load_truth(manifest_path.parent / str(entry["ground_truth"]), entry["sha256"])
    gen = entry.get("generator")
    declared = gen.get("unreported_packets") if isinstance(gen, dict) else None
    return CorpusRef(
        label,
        path,
        entry["sha256"],
        gt,
        corpus.result_ref(entry),
        packets=entry.get("packets"),
        unreported_packets=declared if isinstance(declared, int) else None,
        replay=replay,
    )


def _load_truth(path: Path, pcap_sha256: str) -> truth.GroundTruth:
    try:
        gt = truth.load(path)
    except (truth.TruthError, OSError) as exc:
        raise CampaignError(str(exc)) from None
    if gt.pcap_sha256 != pcap_sha256:
        raise CampaignError(
            f"{path}: the ground truth is for pcap {gt.pcap_sha256}, not {pcap_sha256}"
        )
    return gt


def _resolve_pcap(item: dict[str, Any], base: Path) -> CorpusRef:
    """A ``{path, sha256, truth?, name?}`` corpus entry, checked against its pin."""
    path = Path(item["path"])
    if not path.is_absolute():
        path = base / path
    if not path.is_file():
        raise CampaignError(f"corpus {item['path']!r}: no such file: {path}")
    try:
        st = pcap.stats(path)
    except (OSError, pcap.CaptureError) as exc:
        raise CampaignError(str(exc)) from None
    if st.sha256 != item["sha256"]:
        raise CampaignError(
            f"corpus {item['path']!r}: sha256 {st.sha256} "
            f"does not match the campaign's {item['sha256']}"
        )
    label = item.get("name") or path.stem
    gt = _load_truth(base / item["truth"], st.sha256) if item.get("truth") else None
    entry = {
        "label": label,
        "sha256": st.sha256,
        "size_bytes": st.size_bytes,
        "packets": st.packets,
        "avg_packet_bytes": st.avg_packet_bytes,
        # The path is never recorded, and the entry is local-only: a
        # path-pinned capture is the private-capture case — results name it
        # by its label and sha256 only (AGENTS.md).
        "source": "a path pinned in the campaign file",
        "licence": "unspecified (campaign-local capture)",
        "ground_truth": Path(item["truth"]).name if item.get("truth") else None,
        "local_only": True,
    }
    replay = int(item.get("replay", 1))
    if replay > 1:
        _check_classic(path, f"corpus {item['path']!r}")
    return CorpusRef(
        label, path, st.sha256, gt, corpus.result_ref(entry), packets=st.packets, replay=replay
    )


def _check_classic(path: Path, where: str) -> None:
    """A ``replay`` > 1 needs a classic pcap: the loop writer keeps packet
    records verbatim, which pcapng's block structure does not carry."""
    if not pcap.is_classic(path):
        raise CampaignError(
            f"{where}: replay > 1 needs a classic pcap, "
            f"{path.name} is not one (pcapng cannot be looped)"
        )


def _cpuset(item: str, topology: TopologyArg | None) -> tuple[int, ...]:
    """One cpuset string as its cpu tuple, ``core:`` items resolved."""
    if cores.selector(item) is not None:
        if topology is None:
            topology = cores.live()
        return cores.resolve(item, topology)
    return tuple(sut.parse_cpulist(item))


def _resolve_cpusets(
    items: Sequence[str | dict[str, Any]], topology: TopologyArg | None
) -> list[tuple[tuple[int, ...], str, frozenset[int]]]:
    """Each ``cpusets`` item as ``(cpus, canonical cpulist, thread counts)``.

    A ``core:<fragment>[@<n>]`` item resolves against the host's topology
    (``topology``, live-derived when not given): the run then records the
    resolved cpulist, and the campaign file never hard-codes host CPU
    numbers. An object form ``{cpuset, threads}`` applies its cpuset only
    to the named thread counts (an empty set means every count) — the form
    the P1 matrix uses to give the 1-thread cell its own single-core set.
    """
    resolved = []
    for item in items:
        text = item["cpuset"] if isinstance(item, dict) else item
        threads = frozenset(item.get("threads", ())) if isinstance(item, dict) else frozenset()
        if cores.selector(text) is not None:
            if topology is None:
                topology = cores.live()
            try:
                cpus = cores.resolve(text, topology)
            except LookupError as exc:
                raise CampaignError(str(exc)) from None
            resolved.append((cpus, sut.format_cpulist(cpus), threads))
        else:
            resolved.append((tuple(sut.parse_cpulist(text)), text, threads))
    return resolved


def anchor(path: str | Path) -> Path:
    """The directory a campaign file's relative paths resolve against.

    The directory holding ``campaigns/`` when there is one (the repo root,
    so ``rulesets/<id>`` names the committed rule sets), else the file's
    own directory.
    """
    resolved = Path(path).resolve()
    return resolved.parent.parent if resolved.parent.name == "campaigns" else resolved.parent


def _resolve_profiles(
    items: Sequence[str | dict[str, Any]],
) -> list[tuple[str, frozenset[str] | None]]:
    """Each ``config_profiles`` item as ``(profile id, tools scope)`` —
    ``None`` means every tool, an empty set none at all (#89: the P5 pairs
    scope tuned to mmt-probe and minimal to the other three)."""
    return [
        (item["id"], frozenset(item["tools"]) if "tools" in item else None)
        if isinstance(item, dict)
        else (item, None)
        for item in items
    ]


def load(
    path: str | Path,
    *,
    manifest_path: Path = corpus.DEFAULT_MANIFEST,
    topology: TopologyArg | None = None,
) -> Campaign:
    """Read, validate and resolve a campaign file.

    Raises :class:`CampaignError` with every problem found.
    """
    p = Path(path)
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise CampaignError(f"{p}: cannot be read as YAML: {exc}") from None
    name = data.get("name") if isinstance(data, dict) else None
    return expand(
        data,
        base=anchor(p),
        manifest_path=manifest_path,
        topology=topology,
        name=name or p.stem,
        path=p,
    )


def expand(
    data: Any,
    *,
    base: Path,
    manifest_path: Path = corpus.DEFAULT_MANIFEST,
    topology: TopologyArg | None = None,
    name: str | None = None,
    path: Path | None = None,
) -> Campaign:
    """The resolved campaign of an already-parsed campaign document.

    ``load`` reads the file and calls this; ``mbench sweep`` calls it on a
    campaign document it edited in memory, so the matrix logic — schema,
    reference resolution and the cell product — is not written twice.
    ``base`` is the anchor the document's relative paths resolve against
    (:func:`anchor`).
    """
    from mbench import validate

    problems = validate.campaign_errors(data, manifest_path=manifest_path)
    if problems:
        raise CampaignError(f"{path or 'campaign'}: INVALID ({len(problems)} problems)", problems)
    assert isinstance(data, dict)
    manifest: dict[str, Any] = {"entries": []}
    if any("label" in item for item in data["corpus"]):
        try:
            manifest = corpus.load(manifest_path)
        except (OSError, corpus.ManifestError) as exc:
            raise CampaignError(f"{manifest_path}: {exc}") from None
    campaign_tools = frozenset(data["tools"])
    rulesets = [_resolve_ruleset(item, base) for item in data["rulesets"]]
    profiles = _resolve_profiles(data.get("config_profiles") or ["recommended"])
    # Every declared tools: scope — on a ruleset, profile or not_expressible
    # item — names tools the campaign itself lists; a scope outside them is a
    # typo that would silently shrink the matrix (#89). A ruleset def's own
    # ``tool`` field is not checked here: it only subsets the campaign's
    # tools, so listing every tool's defs and running one is legal.
    problems = [
        f"{what} {ident!r}: tools {sorted(set(declared) - campaign_tools)} "
        "are not in the campaign's tools:"
        for ident, what, declared in (
            *(
                (item.get("id", "?"), "ruleset", item["tools"])
                for item in data["rulesets"]
                if isinstance(item, dict) and item.get("tools")
            ),
            *(
                (item.get("id", "?"), "config_profile", item["tools"])
                for item in data.get("config_profiles") or ()
                if isinstance(item, dict) and item.get("tools")
            ),
        )
        if not set(declared) <= campaign_tools
    ]
    if problems:
        raise CampaignError("campaign: INVALID", problems)
    corpus_refs = [
        _resolve_label(item, manifest_path, manifest)
        if "label" in item
        else _resolve_pcap(item, base)
        for item in data["corpus"]
    ]
    cpusets = _resolve_cpusets(data["cpusets"], topology)
    cells = [
        Cell(
            index=0,
            tool=tool,
            ruleset=ruleset,
            config_profile=profile,
            corpus=ref,
            threads=threads,
            cpuset=cpuset,
            cpuset_str=cpuset_str,
        )
        for (
            tool,
            (ruleset, ruleset_threads, ruleset_tools),
            (profile, profile_tools),
            ref,
            threads,
            (cpuset, cpuset_str, cpuset_threads),
        ) in itertools.product(
            data["tools"],
            rulesets,
            profiles,
            corpus_refs,
            data["threads"],
            cpusets,
        )
        # A ruleset's or cpuset's ``threads`` list keeps it out of thread
        # counts it does not apply to (r0/r0b run t0 only; the P1 1-thread
        # cell gets its own single-core cpuset); a ruleset's or profile's
        # ``tools`` list keeps it off the tools it does not apply to (#89 —
        # the P5 per-tool rule files and profile pairs). A ``None`` scope
        # applies to every tool; an empty one to none.
        if (not ruleset_threads or threads in ruleset_threads)
        and (not cpuset_threads or threads in cpuset_threads)
        and (ruleset_tools is None or tool in ruleset_tools)
        and (profile_tools is None or tool in profile_tools)
    ]
    # Dense, stable indexes over the filtered product — never the sparse
    # positions of cells the threads filters dropped.
    cells = [
        Cell(
            index=i,
            tool=c.tool,
            ruleset=c.ruleset,
            config_profile=c.config_profile,
            corpus=c.corpus,
            threads=c.threads,
            cpuset=c.cpuset,
            cpuset_str=c.cpuset_str,
            extra=c.extra,
        )
        for i, c in enumerate(cells)
    ]
    # A layer ruleset's ``baseline`` names the 'none' ruleset the report
    # deltas it against (#89) — the target must exist as a none cell of the
    # same tool, or the delta column would name a reference that never ran.
    baselines = {
        (cell.tool, cell.ruleset.id)
        for cell in cells
        if isinstance(cell.ruleset, Ruleset) and cell.ruleset.none is not None
    }
    problems = [
        f"ruleset {cell.ruleset.id!r}: baseline {cell.ruleset.baseline!r} "
        f"is no 'none' cell of tool {cell.tool!r}"
        for cell in cells
        if isinstance(cell.ruleset, Ruleset)
        and cell.ruleset.baseline is not None
        and (cell.tool, cell.ruleset.baseline) not in baselines
    ]
    if problems:
        raise CampaignError("campaign: INVALID", sorted(set(problems)))
    verdict_cell = _resolve_verdict(data.get("verdict_cell"), cells, topology)
    return Campaign(
        name=name or data.get("name") or "campaign",
        question=data["question"],
        description=data.get("description") or "",
        mode=data.get("mode") or "offline",
        quiet_host=bool(data.get("quiet_host", False)),
        perf=bool(data.get("perf", False)),
        repeats=data["repeats"],
        timeout_s=float(data["timeout_s"]),
        path=path if path is not None else Path("."),
        cells=tuple(cells),
        verdict_cell=verdict_cell,
        cgroup_parent=data.get("cgroup_parent"),
        model_units=(
            tuple(sut.MODEL_UNITS) if "model_units" not in data else tuple(data["model_units"])
        ),
        quiet_host_allow=tuple(data.get("quiet_host_allow") or ()),
    )


def filter_cells(
    campaign: Campaign, cpuset_filter: str, topology: TopologyArg | None = None
) -> Campaign:
    """The campaign with only the cells whose cpuset sits inside the filter.

    ``--cpuset-filter core:x925`` runs one core cluster per window (#75):
    the filter resolves like a ``cpusets`` item — a cpulist or a
    ``core:<fragment>[@<n>]`` selector — and a cell survives only when its
    cpuset is non-empty and covered by it, so an unpinned cell (``""``)
    never slips into a fenced window. The kept cells keep the indexes the
    full matrix gave them, so the two windows' run files never collide,
    and the filter text is recorded on the campaign's meta. The full
    campaign still runs as today when no filter is given.
    """
    try:
        cpus = set(_cpuset(cpuset_filter, topology))
    except (LookupError, ValueError) as exc:
        raise CampaignError(f"--cpuset-filter: {cpuset_filter!r}: {exc}") from None
    if not cpus:
        raise CampaignError(f"--cpuset-filter: {cpuset_filter!r} selects no cpu")
    cells = [c for c in campaign.cells if c.cpuset and set(c.cpuset) <= cpus]
    return replace(campaign, cells=tuple(cells), cpuset_filter=cpuset_filter)


def _resolve_verdict(
    declared: dict[str, Any] | None,
    cells: Sequence[Cell],
    topology: TopologyArg | None,
) -> dict[str, Any] | None:
    """The campaign's ``verdict_cell``, resolved and checked against the matrix.

    ``cpuset`` is resolved like a ``cpusets`` item (``core:`` selectors to
    the canonical cpulist a cell record carries). Every declared field must
    match at least one cell — a selector that names no cell is a typo, and
    a verdict that cannot point at its cell would silently fall back to
    "fastest".
    """
    if not declared:
        return None
    verdict = dict(declared)
    if "cpuset" in verdict:
        text = verdict["cpuset"]
        try:
            cpus = _cpuset(text, topology)
        except LookupError as exc:
            raise CampaignError(f"verdict_cell.cpuset: {exc}") from None
        verdict["cpuset"] = sut.format_cpulist(cpus)
    matches = [
        cell
        for cell in cells
        if ("ruleset" not in verdict or cell.ruleset.id == verdict["ruleset"])
        and ("corpus" not in verdict or cell.corpus.label == verdict["corpus"])
        and ("threads" not in verdict or cell.threads == verdict["threads"])
        and ("cpuset" not in verdict or cell.cpuset_str == verdict["cpuset"])
    ]
    if not matches:
        raise CampaignError(
            "verdict_cell: no matrix cell matches "
            + ", ".join(f"{k}={v!r}" for k, v in declared.items())
        )
    return verdict
