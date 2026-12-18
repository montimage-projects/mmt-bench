"""The Adapter interface (plan §B3), the normalised alert model and the tools record.

Every tool under test (mmt-probe, Suricata, Snort 3) is driven through one
:class:`Adapter`. Its members are those of plan §B3:

- :attr:`Adapter.name`, :meth:`Adapter.version` and :attr:`Adapter.image`
  (the image reference and digest);
- :meth:`Adapter.prepare` writes the tool's config files for a rule set and a
  config profile;
- :meth:`Adapter.run_offline` and :meth:`Adapter.run_online` start the tool and
  return a :class:`ProcessHandle`;
- :meth:`Adapter.counters` reads the tool's own stats (:class:`Counters`);
- :meth:`Adapter.alerts` returns its alerts as normalised :class:`Alert`\\ s, so
  ``truth.py`` scores every tool the same way;
- :meth:`Adapter.rule_inventory` lists the rules of a rule set
  (:class:`RuleInfo`);

plus :meth:`Adapter.tools_record`, the "tools under test" record (plan §B4)
that the runner (#8) embeds in each run's sut.json. :func:`tools_record_errors`
checks it against the ``tools`` section of the committed sut.json schema (#4).
"""

from __future__ import annotations

import abc
import hashlib
import ipaddress
import math
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar, Protocol, runtime_checkable

from jsonschema import Draft202012Validator

from mbench import sut

Json = Any

#: A protocol name: lowercase, as the tools and ``/etc/protocols`` spell it
#: (``tcp``, ``udp``, ``icmp``, ``sctp``, ``http``, ``ngap``...).
PROTO_PATTERN = re.compile(r"^[a-z][a-z0-9_.+-]*$")

#: The config profiles, one scheme for every tool (docs/methodology.md,
#: "Fair comparison"): ``recommended`` is the tool's documented config and
#: every adapter offers it; ``tuned`` is mmt-probe's second profile;
#: ``minimal`` is the P5 tools' second profile, stripped to what the ruleset
#: needs (Suricata #85, Snort 3 #86, Zeek bare mode #87). Each adapter keeps
#: its own ``PROFILES`` pair and refuses the others.
CONFIG_PROFILES = ("recommended", "tuned", "minimal")

#: An image digest, as the sut.json schema spells it.
DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")

#: The file ``tools/docker/mmt-probe/extract-rules.sh`` writes beside the
#: ``.so`` rules it copies out of the probe image (#66): it describes the
#: set — the image and commit it came from, the files' digests — it is not
#: a rule, so the rule set's hash leaves it out.
PROVENANCE_FILE = "PROVENANCE.json"


class InvalidValue(ValueError):
    """A value that does not fit the normalised model, naming the field."""


def _text(name: str, value: object) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise InvalidValue(f"{name}: must be a non-empty string without surrounding spaces")
    return value


def _number(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise InvalidValue(f"{name}: must be a number, not {type(value).__name__}")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise InvalidValue(f"{name}: must be a finite number >= 0, not {value!r}")
    return number


def _count(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise InvalidValue(f"{name}: must be an integer >= 0, not {value!r}")
    return value


def normalise_address(name: str, value: object) -> str:
    """An IPv4 or IPv6 address in its canonical text form."""
    if not isinstance(value, str):
        raise InvalidValue(f"{name}: must be an IP address string, not {type(value).__name__}")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise InvalidValue(f"{name}: not an IP address: {value!r}") from None


def normalise_proto(name: str, value: object) -> str:
    """A protocol name, lowercased."""
    if not isinstance(value, str) or not PROTO_PATTERN.match(value.lower()):
        raise InvalidValue(f"{name}: not a protocol name: {value!r}")
    return value.lower()


def _maybe_address(name: str, value: object) -> str | None:
    """``normalise_address`` that also accepts ``None`` — an alert naming
    no address (a verdict without network endpoints)."""
    return None if value is None else normalise_address(name, value)


# --- The normalised alert ----------------------------------------------------


@dataclass(frozen=True)
class Alert:
    """One alert, in the form every adapter normalises its tool's alerts to.

    - ``ts``: when the attack was seen, in seconds since the epoch, in the
      packets' time (the pcap's timestamps offline), not the wall clock;
    - ``rule_id``: the tool's own id of the rule that fired;
    - ``category``: the tool's category for the rule (free text, kept as given);
    - ``src`` and ``dst``: the IP addresses of the packet or flow the alert is
      about, canonicalised (``2001:DB8::1`` becomes ``2001:db8::1``) —
      ``None`` when the tool's alert names no address at all (#103);
    - ``proto``: the protocol the rule matched on, lowercased.

    Construction rejects an invalid value with :class:`InvalidValue`.
    """

    ts: float
    rule_id: str
    category: str
    src: str | None
    dst: str | None
    proto: str

    def __post_init__(self) -> None:
        set_ = object.__setattr__
        set_(self, "ts", _number("ts", self.ts))
        set_(self, "rule_id", _text("rule_id", self.rule_id))
        set_(self, "category", _text("category", self.category))
        set_(self, "src", _maybe_address("src", self.src))
        set_(self, "dst", _maybe_address("dst", self.dst))
        set_(self, "proto", normalise_proto("proto", self.proto))

    FIELDS: ClassVar[tuple[str, ...]] = ("ts", "rule_id", "category", "src", "dst", "proto")

    @classmethod
    def from_dict(cls, data: Mapping[str, Json]) -> Alert:
        """An alert from its JSON form; unknown or missing fields are rejected."""
        if not isinstance(data, Mapping):
            raise InvalidValue(f"alert: must be an object, not {type(data).__name__}")
        missing = [f for f in cls.FIELDS if f not in data]
        extra = sorted(set(data) - set(cls.FIELDS))
        if missing:
            raise InvalidValue(f"alert: missing field: {', '.join(missing)}")
        if extra:
            raise InvalidValue(f"alert: unknown field: {', '.join(extra)}")
        return cls(**{f: data[f] for f in cls.FIELDS})

    def to_dict(self) -> dict[str, Json]:
        return {f: getattr(self, f) for f in self.FIELDS}


# --- Counters, rules, rule sets ------------------------------------------------


@dataclass(frozen=True)
class Counters:
    """What the tool says it processed, from its own stats output.

    ``drops`` are the packets the tool itself dropped; the kernel's drops
    (``rx_dropped``, ``rx_missed``) are read by the online mode (#13), not here.
    ``drops`` is ``None`` when no counter source reported drops — a pass
    never records a ``0`` the tool did not say. ``extra`` holds any other
    counter or provenance note the tool reports, by its own name; values
    are JSON scalars (numbers, strings, booleans or ``None``).
    """

    packets: int
    bytes: int
    drops: int | None
    extra: Mapping[str, Json] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _count("packets", self.packets)
        _count("bytes", self.bytes)
        if self.drops is not None:
            _count("drops", self.drops)
        for key, value in self.extra.items():
            _text("extra key", key)
            if key in {"packets", "bytes", "drops"}:
                raise InvalidValue(f"extra.{key}: shadows a main counter")
            if value is not None and not isinstance(value, int | float | str | bool):
                raise InvalidValue(
                    f"extra.{key}: must be a JSON scalar, not {type(value).__name__}"
                )
        object.__setattr__(self, "extra", dict(self.extra))

    def to_dict(self) -> dict[str, Json]:
        return {"packets": self.packets, "bytes": self.bytes, "drops": self.drops, **self.extra}


#: A rule's temporal class, derived from its mmt-security XML (#80 review):
#: ``temporal`` — some ``<property>``/``<operator>`` has ``delay_max`` > 0
#: (the engine's complex rule: FSM instances correlate events across
#: packets); ``embedded-state`` — ``delay_max`` is 0 but the rule's
#: ``<embedded_functions>`` keep mutable cross-packet state; ``single`` —
#: neither (the engine's simple rule: verified per packet, no instances).
RULE_CLASSES = ("single", "temporal", "embedded-state")


@dataclass(frozen=True)
class RuleInfo:
    """One rule of a rule set, as :meth:`Adapter.rule_inventory` lists it.

    ``layer`` is the layer table of plan P2 (``L2/3``, ``L4``, ``L7-web``...),
    ``protocols`` the protocols the rule reads, ``events`` how many event
    slots its compiled FSM has. ``rule_class`` is the temporal class the
    rule's XML gives (:data:`RULE_CLASSES`) and ``stateful`` is
    ``rule_class != "single"`` — both ``None`` when the rule has no XML to
    classify: an honest unknown, never the ``events > 1`` guess
    (``events_count`` counts FSM slots, not cross-packet correlation —
    every compiled rule reports at least 2, #80 review). ``delay_max`` is
    the XML's highest ``delay_max`` bound. ``description`` is the rule's
    own text, when the tool reports one (mmt-security's ``rule_info``).
    """

    id: str
    category: str
    layer: str
    protocols: tuple[str, ...]
    stateful: bool | None
    events: int = 1
    description: str = ""
    rule_class: str | None = None
    delay_max: float | None = None

    def __post_init__(self) -> None:
        _text("id", self.id)
        _text("category", self.category)
        _text("layer", self.layer)
        if isinstance(self.protocols, str) or not isinstance(self.protocols, Sequence):
            raise InvalidValue("protocols: must be a list of protocol names")
        protocols = tuple(normalise_proto("protocols", p) for p in self.protocols)
        object.__setattr__(self, "protocols", protocols)
        if self.stateful is not None and not isinstance(self.stateful, bool):
            raise InvalidValue("stateful: must be true, false or null (unknown)")
        if isinstance(self.events, bool) or not isinstance(self.events, int) or self.events < 1:
            raise InvalidValue(f"events: must be an integer >= 1, not {self.events!r}")
        if not isinstance(self.description, str):
            raise InvalidValue("description: must be a string")
        if self.rule_class is not None and self.rule_class not in RULE_CLASSES:
            raise InvalidValue(
                f"rule_class: must be one of {RULE_CLASSES} or null (unknown), "
                f"not {self.rule_class!r}"
            )
        if self.delay_max is not None:
            if isinstance(self.delay_max, bool) or not isinstance(self.delay_max, int | float):
                raise InvalidValue(
                    f"delay_max: must be a number or null, not {type(self.delay_max).__name__}"
                )
            if not math.isfinite(self.delay_max) or self.delay_max < 0:
                raise InvalidValue(
                    f"delay_max: must be a finite number >= 0, not {self.delay_max!r}"
                )

    def to_dict(self) -> dict[str, Json]:
        return {
            "id": self.id,
            "category": self.category,
            "layer": self.layer,
            "protocols": list(self.protocols),
            "stateful": self.stateful,
            "events": self.events,
            "description": self.description,
            "rule_class": self.rule_class,
            "delay_max": self.delay_max,
        }


@dataclass(frozen=True)
class Ruleset:
    """A rule set under ``rulesets/``: its id and the file or directory holding it.

    ``security`` is the tool's own meaning of "the engine is on" — for
    mmt-probe it is the ``security.enable`` the generated config writes (R0
    is a run with the engine off, R0b a run with the engine on and no rules
    to match). ``allow_empty`` marks a rule set that legitimately holds zero
    ``.so`` files, so the adapter's "no rule staged" guard still catches a
    silently missing extraction everywhere else. ``from_image`` declares
    the rules were extracted from the image under test — the default, so a
    set that was not must say so (``from_image: false`` on a rulesets def or
    a campaign item, #66).

    ``rule_files`` names a subset of a directory rule set's ``.so`` files
    (the P2 layer, N-sweep and per-rule sets, #80): the adapter stages only
    those, and the provenance check verifies each against the extraction's
    recorded digests. ``None`` means the whole directory — or the file
    itself when ``path`` is a single ``.so``.

    The last three fields are the P5 layer axis (#89): ``layer`` names the
    layer the rule covers (``l4-udp``) for the layer report; ``none``
    marks the set itself as a "no detection" baseline of that variant
    (``r0``, ``r0b``, ``none``) — the delta reference; ``baseline`` names
    the id of the ``none`` ruleset a layer set deltas against, same tool.
    """

    id: str
    path: Path
    security: bool = True
    allow_empty: bool = False
    from_image: bool = True
    rule_files: tuple[str, ...] | None = None
    layer: str | None = None
    none: str | None = None
    baseline: str | None = None

    def __post_init__(self) -> None:
        _text("id", self.id)
        for name in ("layer", "none", "baseline"):
            value = getattr(self, name)
            if value is not None and not isinstance(value, str):
                raise InvalidValue(f"{name}: {value!r} is not a string")
        if self.none is not None and (self.baseline is not None or self.layer is not None):
            raise InvalidValue("none is exclusive — a baseline set names no layer or baseline")
        if self.rule_files is None:
            return
        names = tuple(self.rule_files)
        for name in names:
            if not isinstance(name, str) or Path(name).name != name or not name.endswith(".so"):
                raise InvalidValue(f"rule_files: {name!r} is not a plain .so file name")
        if len(set(names)) != len(names):
            raise InvalidValue("rule_files: duplicate file names")
        object.__setattr__(self, "rule_files", names)

    def sha256(self) -> str:
        """The rule set's hash — the rules alone.

        For a directory it is the same digest ``extract-rules.sh`` records:
        one sorted ``<sha256>  <name>`` line per rule file — the extraction
        also holds the rules' ``.xml`` sources and the
        :data:`PROVENANCE_FILE` beside them, neither of which is a compiled
        rule, so neither is hashed (#80 review: the XML sits in the same
        dir). For a ``rule_files`` subset it is the same hash over the
        named files alone."""
        if self.rule_files is None:
            if self.path.is_file():
                return tree_sha256(self.path)
            if not self.path.is_dir():
                raise FileNotFoundError(f"no such file or directory: {self.path}")
            lines = []
            for item in sorted(
                p
                for p in self.path.rglob("*")
                if p.is_file()
                and not p.is_symlink()
                and p.name != PROVENANCE_FILE
                and p.suffix != ".xml"
            ):
                rel = item.relative_to(self.path).as_posix()
                lines.append(f"{hashlib.sha256(item.read_bytes()).hexdigest()}  {rel}\n")
            return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()
        lines = []
        for name in sorted(self.rule_files):
            digest = hashlib.sha256((self.path / name).read_bytes()).hexdigest()
            lines.append(f"{digest}  {name}\n")
        return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ImageRef:
    """A container image, by reference and by ``sha256:`` digest (plan §B1)."""

    ref: str
    digest: str

    def __post_init__(self) -> None:
        _text("ref", self.ref)
        if not isinstance(self.digest, str) or not DIGEST_PATTERN.match(self.digest):
            raise InvalidValue(f"digest: not a sha256:<64 hex> digest: {self.digest!r}")

    def to_dict(self) -> dict[str, Json]:
        return {"ref": self.ref, "digest": self.digest}


# --- Hashes for the tools record ----------------------------------------------


def tree_sha256(path: Path, *, exclude: Collection[str] = ()) -> str:
    """The sha256 of a file, or of a directory's files.

    For a directory it is the sha256 of one line per regular file, sorted by
    relative path: ``<sha256 of the file>  <relative path>\\n``, the output of
    ``find . -type f | sort | xargs sha256sum`` with the ``./`` removed. So a
    renamed, added or changed rule file changes the hash. ``exclude`` names
    files that are not hashed — the provenance file beside a rule set is
    metadata about the set, never a rule in it.
    """
    if path.is_file():
        return hashlib.sha256(path.read_bytes()).hexdigest()
    if not path.is_dir():
        raise FileNotFoundError(f"no such file or directory: {path}")
    lines = []
    for item in sorted(p for p in path.rglob("*") if p.is_file() and not p.is_symlink()):
        if item.name in exclude:
            continue
        rel = item.relative_to(path).as_posix()
        lines.append(f"{hashlib.sha256(item.read_bytes()).hexdigest()}  {rel}\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def config_record(files: Sequence[Path], root: Path) -> dict[str, Json]:
    """The ``config`` part of a tools record: the full config and its hash.

    ``content`` is every config file in order, each after a
    ``# mbench-config-file: <path relative to root>`` line, so a tool with
    several config files is recorded whole; ``sha256`` is the sha256 of
    ``content`` (UTF-8), so anyone can check it from the record alone. The
    files are named relative to ``root`` (the run's workdir), so no host path
    gets into the record.
    """
    if not files:
        raise ValueError("config_record: no config file")
    parts = []
    for f in files:
        path = f if f.is_absolute() else root / f
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        parts.append(f"# mbench-config-file: {rel}\n{text}")
        if not text.endswith("\n"):
            parts.append("\n")
    content = "".join(parts)
    return {"sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(), "content": content}


# --- The process handle -------------------------------------------------------


@runtime_checkable
class ProcessHandle(Protocol):
    """A started tool. :class:`subprocess.Popen` is one.

    ``wait`` raises :class:`subprocess.TimeoutExpired` when ``timeout`` passes,
    so the runner (#8) can kill a run that exceeds its cap.
    """

    def poll(self) -> int | None: ...

    def wait(self, timeout: float | None = None) -> int: ...

    def kill(self) -> None: ...


# --- The adapter --------------------------------------------------------------


class Adapter(abc.ABC):
    """One tool under test, behind the members of plan §B3.

    Every member is abstract: a subclass that misses one cannot be
    instantiated. A member that does not apply yet still has to be written,
    and raises :class:`NotImplementedError` naming the issue or phase that
    adds it (``run_online`` of the mmt-probe adapter until P4).

    The calls of one run come in order: :meth:`prepare`, then
    :meth:`run_offline` or :meth:`run_online`, and once the process has
    exited :meth:`counters` and :meth:`alerts`, which read that run's output.
    """

    @property
    @abc.abstractmethod
    def name(self) -> str:
        """The tool's name, as results and reports show it (``mmt-probe``)."""

    @abc.abstractmethod
    def version(self) -> str | sut.Marker:
        """The tool's version string, or an unavailable marker with the reason."""

    @property
    @abc.abstractmethod
    def image(self) -> ImageRef | sut.Marker:
        """The image the tool runs from, pinned by digest, or a marker."""

    @abc.abstractmethod
    def prepare(self, ruleset: Ruleset, config_profile: str, workdir: Path) -> list[Path]:
        """Write the tool's config for ``ruleset`` and ``config_profile`` under ``workdir``.

        Returns the config files written, in the order the tool reads them.
        ``config_profile`` is one of the adapter's own profiles, a pair out
        of :data:`CONFIG_PROFILES`: ``recommended`` plus ``tuned``
        (mmt-probe) or ``minimal`` (Suricata, Snort 3, Zeek).
        """

    @abc.abstractmethod
    def run_offline(
        self,
        pcap: Path,
        threads: int,
        cpuset: Sequence[int],
        *,
        cgroup_parent: str | None = None,
    ) -> ProcessHandle:
        """Start the tool on ``pcap`` with ``threads`` threads, pinned to ``cpuset``.

        ``cgroup_parent`` places the tool's container under that cgroup
        (``docker run --cgroup-parent``, #75); ``None`` keeps docker's own.
        """

    @abc.abstractmethod
    def run_online(self, iface: str, threads: int, cpuset: Sequence[int]) -> ProcessHandle:
        """Start the tool on the live interface ``iface`` (a veth end, P4)."""

    @abc.abstractmethod
    def container_limits(
        self, cpuset: Sequence[int], *, cgroup_parent: str | None = None
    ) -> dict[str, Json]:
        """The cgroup limits a run pinned to ``cpuset`` is started with.

        The ``{cpu_max, memory_max, cpuset_cpus}`` record (the cgroup v2
        ``cpu.max``, ``memory.max`` and ``cpuset.cpus.effective`` contents) of
        the run's container, as the runner (#8) embeds it in the run's
        sut.json at ``container_runtime.limits.per_run``. A containerised
        adapter reads them inside a scratch container, so the record shows
        what the tool actually got, not what was requested; the scratch
        container takes the run's ``cgroup_parent`` too, so a fenced slice's
        intersection shows in the recorded cpuset.
        """

    @abc.abstractmethod
    def counters(self) -> Counters:
        """The last run's counters, from the tool's own stats output."""

    @abc.abstractmethod
    def alerts(self) -> list[Alert]:
        """The last run's alerts, normalised."""

    @abc.abstractmethod
    def rule_inventory(self, ruleset: Ruleset) -> list[RuleInfo]:
        """The rules of ``ruleset``: id, category, layer, protocols, stateful."""

    @abc.abstractmethod
    def tools_record(self) -> dict[str, Json]:
        """The tools-under-test record of the prepared run (plan §B4).

        One item of sut.json's ``tools`` array: ``name``, ``version``,
        ``image``, ``version_strings``, ``build_flags``, ``ruleset`` (id and
        sha256) and ``config`` (see :func:`config_record`). It must pass
        :func:`tools_record_errors`.
        """

    def check_ruleset_provenance(self, ruleset: Ruleset) -> dict[str, Json]:
        """The ``ruleset.provenance`` record of the tools record (#66).

        A ruleset declared ``from_image`` is checked before the runner
        pauses anything or starts a container: the staged rules must come
        from the image under test — the adapter refuses the run with
        ``mbench.provenance.ProvenanceError`` when they do not. Only an
        adapter that performs that check may emit ``from_image: true`` —
        the schema wants the verified ``image_id`` and ``digest`` beside
        it, so this default, which cannot check, records ``false`` even
        for a declared set (#68); an adapter whose rules are built inside
        its image (mmt-probe's ``.so`` sets) overrides it with the real
        check. Not abstract: not every tool has an image to check
        against.

        An overriding adapter must run the same check from ``prepare``
        too: the runner's pre-pass skips a tool whose adapter fails to
        build, leaving the per-pass ``prepare`` the barrier that keeps a
        transient build failure from letting unverified rules run
        (mmt_probe does, #70).
        """
        return {"from_image": False}


# --- Validation of the tools record against the sut.json schema ---------------


def _tools_item_schema() -> dict[str, Json]:
    from mbench import validate

    root = validate.schema()
    # The tools item schema (identical in the base ``properties`` and the
    # run-scope ``allOf → then`` branch).
    tools = root["properties"]["tools"]["anyOf"][0]
    return {
        "$schema": root["$schema"],
        "$defs": root["$defs"],
        **tools["items"],
    }


def tools_record_errors(record: Json) -> list[str]:
    """Every reason ``record`` is not a valid item of sut.json's ``tools``; empty if valid.

    The check is the committed sut.json schema's own (#4), so a record that
    passes here passes ``mbench validate`` once embedded in a run.
    """
    from mbench import validate

    validator = Draft202012Validator(_tools_item_schema())
    return sorted(
        {
            validate.describe(leaf)
            for error in validator.iter_errors(record)
            for leaf in validate._leaf_errors(error)
        }
    )
