"""The Suricata adapter (plan §B3), offline mode (#85).

The tool under test is Suricata, running in the image built by
``tools/docker/suricata/`` — the upstream ``jasonish/suricata`` release
pinned by its manifest digest, multi-arch. The image is referenced by
digest: ``name@sha256:...``, or the image id the daemon reports for a
built tag.

- :meth:`SuricataAdapter.prepare` writes ``suricata.yaml`` — a transform of
  the upstream config the pinned image ships (kept verbatim at
  ``tools/docker/suricata/suricata-upstream.yaml``) — and stages the
  ruleset's ``.rules`` files under the run's workdir;
- :meth:`SuricataAdapter.run_offline` starts ``docker run --rm`` with an
  ``mbench-suricata-`` name, ``--network none``, the workdir read-write and
  the pcap, config and rules mounted read-only;
- :meth:`SuricataAdapter.counters` reads the eve ``stats`` event's
  ``decoder.pkts``/``decoder.bytes`` (the B2 gate's packet count) and the
  engine log's ``time elapsed`` line for the processing interval;
- :meth:`SuricataAdapter.alerts` turns the eve ``alert`` events into
  normalised :class:`Alert`\\ s, so ``truth.py`` scores Suricata like every
  other tool;
- :meth:`SuricataAdapter.run_online` waits for P4.

Config profiles (#85): ``recommended`` is the upstream ``suricata.yaml``
with only the eve ``alert`` and ``stats`` loggers on; ``minimal`` is the
same with every app-layer parser not needed by the ruleset's protocols
turned off. Both are written, hashed and recorded like every config.

The adapter starts, stops and mounts only its own ``mbench-`` containers
and its own workdir; it never touches other containers or data dirs.
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from mbench import sut
from mbench.adapters.base import (
    DIGEST_PATTERN,
    Adapter,
    Alert,
    Counters,
    ImageRef,
    InvalidValue,
    Json,
    ProcessHandle,
    RuleInfo,
    Ruleset,
    config_record,
)
from mbench.adapters.mmt_probe import (
    CliDocker,
    Docker,
    _Container,
    _layer,
    _LogTap,
)

#: Every container this adapter starts is named with this prefix, so a bench
#: run can never touch the production ``mmt-*`` containers.
CONTAINER_PREFIX = "mbench-"

#: The image the adapter uses by default; built by tools/docker/suricata/.
DEFAULT_IMAGE = "mmt-bench/suricata:local"

#: The build context of the suricata image, relative to the repo root
#: (src/mbench/adapters/suricata.py -> parents[3] is the repo root).
BUILD_CONTEXT = Path(__file__).resolve().parents[3] / "tools" / "docker" / "suricata"

#: The default ``suricata.yaml`` the pinned image ships
#: (``/etc/suricata.dist/suricata.yaml``), kept verbatim beside the
#: Dockerfile; the config profiles transform it. Its load pins the yaml
#: version the transform was written against.
UPSTREAM_CONFIG = BUILD_CONTEXT / "suricata-upstream.yaml"

#: Inside the container: where the workdir, the pcap and the staged rules go.
WORKDIR_MOUNT = "/data"
PCAP_MOUNT = "/pcap"
RULES_MOUNT = "/rules"

#: Under the run's workdir: the generated config, the staged rules, the log
#: dir (eve.json + suricata.log land there through ``-l``), the docker
#: client's own output, the container id file.
CONFIG_NAME = "suricata.yaml"
RULES_DIR = "suricata-rules"
LOG_DIR = "log"
EVE_NAME = "eve.json"
ENGINE_LOG = "suricata.log"
CLIENT_LOG = "client.log"
CID_NAME = "container.id"

#: The adapter's config profiles (#85): the upstream config with only the
#: eve alert and stats loggers on, and the same with every app-layer parser
#: the ruleset's protocols do not need turned off. Deliberately not
#: ``recommended`` + ``tuned``: Suricata's second cell is a parser-minimal
#: config, the tool's own tuning question being which parsers run.
PROFILES = ("recommended", "minimal")

#: A rule's protocol in the rule header can be an app-layer protocol name
#: (``alert http ...``); the ``app-layer-protocol`` keyword names one too.
#: Header names that mean a different app-layer protocol entry.
_APP_PROTO_ALIASES = {"ssl": "tls", "ftp-data": "ftp", "msn": "smb"}

#: The eve alert's ``alert.category`` when the rule has no ``classtype``.
_UNKNOWN_CATEGORY = "unknown"


def parse_image_ref(ref: str, docker: Docker | None = None) -> ImageRef:
    """An image reference pinned by digest (plan §B1).

    Same rule as the probe adapter's: ``name@sha256:`` parses directly, a
    tag resolves to the daemon's image id, and a tag with no daemon behind
    is refused — a tag is mutable, so a tools record that only says
    ``name:tag`` cannot prove what ran.
    """
    if "@" in ref:
        name, _, digest = ref.rpartition("@")
        return ImageRef(f"{name}@{digest}", digest)
    if docker is None:
        raise InvalidValue(
            f"image: {ref!r} is a tag-only reference; pin it by digest (name@sha256:...) "
            "or let the daemon resolve it"
        )
    found = docker.run(["image", "inspect", "-f", "{{.Id}}", ref], timeout=60)
    digest = found.stdout.decode("utf-8", "replace").strip()
    if found.returncode != 0 or not DIGEST_PATTERN.match(digest):
        raise InvalidValue(
            f"image: {ref!r} is a tag-only reference and the daemon did not return "
            f"a sha256 digest for it (rc={found.returncode}); build it with "
            "tools/docker/suricata first"
        )
    return ImageRef(ref, digest)


def _container_name(purpose: str) -> str:
    return f"{CONTAINER_PREFIX}suricata-{purpose}-{secrets.token_hex(4)}"


# --- the generated suricata.yaml ----------------------------------------------

#: The eve-log types the profiles keep: the alert the detection score reads
#: and the stats the counters read (issue #85: only the eve alert and stats
#: loggers on). ``tagged-packets`` is off — it logs packets of ``tag`` rules,
#: an output the counters never read.
_EVE_TYPES = [
    {"alert": {"tagged-packets": False}},
    {"stats": {"totals": True, "threads": False, "deltas": False}},
]


def _load_upstream() -> dict[str, Any]:
    """The upstream config as a dict; the ``%YAML`` header is not data."""
    text = UPSTREAM_CONFIG.read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or "outputs" not in data:
        raise RuntimeError(f"{UPSTREAM_CONFIG}: not the upstream suricata.yaml")
    return data


def _set_parser(name: str, settings: Any, protocols: dict[str, Any], off: bool) -> None:
    """Turn one ``app-layer.protocols`` entry off (``off``) or leave it.

    A needed parser keeps its upstream entry untouched — ``detection-only``
    and friends stay as shipped. A parser the ruleset does not need is
    switched off at each of its three shapes: the common ``enabled: yes``
    key, the per-transport nesting (``dns``/``ldap`` hold ``tcp``/``udp``
    sub-maps), and the null entries (``websocket``/``rdp``/``sip`` ship
    ``#enabled: yes`` commented out — a bare ``enabled: false`` turns them
    off).
    """
    if not off:
        return
    if settings is None:
        protocols[name] = {"enabled": False}
    elif isinstance(settings, dict):
        if "enabled" in settings:
            settings["enabled"] = False
        else:
            for sub in settings.values():
                if isinstance(sub, dict) and "enabled" in sub:
                    sub["enabled"] = False


def _eve_timestamp(text: str) -> float:
    """An eve timestamp (``2024-12-18T05:33:20.100000+0000``) as epoch seconds."""
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def render_config(
    profile: str,
    *,
    rule_files: Sequence[str],
    needed: set[str] | None = None,
    threads: int = 1,
) -> str:
    """The ``suricata.yaml`` text of a config profile.

    ``recommended`` is the upstream ``suricata.yaml`` with only the eve
    ``alert`` and ``stats`` loggers on: every other output off, the
    profiling sections off (they are loggers too), the engine log kept on
    file — the counters' exit evidence lives there. ``minimal`` is the
    same plus every ``app-layer.protocols`` entry not in ``needed``
    disabled (the rule protocols the layer ruleset names, resolved through
    :data:`_APP_PROTO_ALIASES`). ``rule_files`` are the staged ``.rules``
    names under :data:`RULES_MOUNT` — empty for the no-rule cell — and
    ``threads >= 2`` selects ``autofp``'s worker count through the
    ``worker-cpu-set`` (the run then passes ``--runmode autofp``).
    """
    if profile not in PROFILES:
        raise ValueError(f"unknown config profile: {profile!r} (expected one of {PROFILES})")
    config = _load_upstream()
    config["default-log-dir"] = f"{WORKDIR_MOUNT}/{LOG_DIR}/"
    config["default-rule-path"] = RULES_MOUNT
    config["rule-files"] = list(rule_files)
    outputs = config.get("outputs")
    if isinstance(outputs, list):
        for entry in outputs:
            if not isinstance(entry, dict) or len(entry) != 1:
                continue
            kind, settings = next(iter(entry.items()))
            if not isinstance(settings, dict):
                continue
            if kind == "eve-log":
                settings["enabled"] = True
                settings["filename"] = EVE_NAME
                settings["append"] = False
                settings["types"] = [dict(t) for t in _EVE_TYPES]
            else:
                settings["enabled"] = False
    logging_outputs = (config.get("logging") or {}).get("outputs")
    if isinstance(logging_outputs, list):
        for entry in logging_outputs:
            if not isinstance(entry, dict) or len(entry) != 1:
                continue
            kind, settings = next(iter(entry.items()))
            if isinstance(settings, dict):
                # The engine log on file only: the console copy would go to
                # the (empty) stdout stream; the file is the counters'
                # clean-exit and elapsed-time evidence.
                settings["enabled"] = kind == "file"
                if kind == "file":
                    settings["append"] = False
    profiling = config.get("profiling")
    if isinstance(profiling, dict):
        for settings in profiling.values():
            if isinstance(settings, dict) and "enabled" in settings:
                settings["enabled"] = False
    if profile == "minimal":
        keep = set(needed or ())
        protocols = (config.get("app-layer") or {}).get("protocols")
        if isinstance(protocols, dict):
            for name, settings in protocols.items():
                _set_parser(name, settings, protocols, name not in keep)
    if threads >= 2:
        threading = config.setdefault("threading", {})
        # autofp's detect-thread count comes from the cpu-affinity block —
        # Suricata sizes it from *configured* cpus, which inside the
        # container is the whole host, so the count is written explicitly.
        threading["set-cpu-affinity"] = "yes"
        affinity = threading.setdefault("cpu-affinity", {})
        workers = affinity.setdefault("worker-cpu-set", {})
        workers["threads"] = threads
    header = "%YAML 1.1\n---\n"
    return header + yaml.safe_dump(config, sort_keys=False, allow_unicode=True, width=4096)


# --- Suricata's own outputs ----------------------------------------------------

#: The engine log's shutdown line: ``suricata: time elapsed 0.023s`` — the
#: engine's own run-duration statement, the counters' processing interval
#: (the eve stats' ``uptime`` is whole seconds, useless under one second).
_ELAPSED = re.compile(r"time elapsed ([0-9.]+)s")

#: The engine log's level-tagged lines: ``... Info: ...``, ``... Error: ...``.
_ENGINE_STARTED = re.compile(r"Engine started\.")
_ERROR_LINE = re.compile(r"\bError:")


def _eve_events(path: Path) -> Iterator[dict[str, Json]]:
    """Every event of one eve.json file; a stray non-JSON line is skipped."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            yield event


def _eve_alert(
    event: Mapping[str, Json], rule_protos: Mapping[str, Sequence[str]] | None = None
) -> Alert | None:
    """One eve ``alert`` event as an :class:`Alert`; ``None`` when it is not one.

    ``timestamp`` is the packet's time (the pcap's, offline). ``rule_id``
    is the signature's ``sid`` as ``sid:<n>`` — the truth file's suricata
    spelling (a truth ``rule_ids`` entry keys on it, and the plain number
    could collide with another tool's ids); ``category`` is the classtype's
    category (or ``unknown`` — a rule with no classtype reports an empty
    string), the endpoints ``src_ip``/``dest_ip``. ``proto`` is the rule's
    protocol — the ``rule_protos`` entry for the sid (``prepare``/
    ``rule_inventory`` seed it), most specific last — falling back to the
    packet's IP protocol when the sid is not in the inventory. An alert
    event without an IP pair — a decoder event on a non-IP frame — is
    skipped: fabricating addresses would make it scoreable on a flow it
    never saw.
    """
    src, dst = event.get("src_ip"), event.get("dest_ip")
    proto = event.get("proto")
    alert = event.get("alert")
    ts = event.get("timestamp")
    if not (
        isinstance(src, str)
        and isinstance(dst, str)
        and isinstance(proto, str)
        and isinstance(alert, Mapping)
        and isinstance(ts, str)
    ):
        return None
    sid = alert.get("signature_id")
    if not isinstance(sid, int):
        return None
    rule_id = f"sid:{sid}"
    protos = (rule_protos or {}).get(rule_id)
    if protos:
        proto = protos[-1]
    category = alert.get("category")
    if not isinstance(category, str) or not category:
        category = _UNKNOWN_CATEGORY
    try:
        seconds = _eve_timestamp(ts)
    except ValueError:
        return None
    return Alert(
        ts=seconds,
        rule_id=rule_id,
        category=category,
        src=src,
        dst=dst,
        proto=proto.lower(),
    )


# --- the ruleset's .rules ------------------------------------------------------

#: A signature line: ``alert <proto> <src> <sport> <dir> <dst> <dport> (opts)``.
#: ``#`` lines are comments — a disabled rule is a comment, not a rule.
_RULE_HEAD = re.compile(r"^\s*(alert|drop|reject|pass|log|rejectsrc)\s+(\S+)\s")
_RULE_SID = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
_RULE_CLASSTYPE = re.compile(r"\bclasstype\s*:\s*([a-zA-Z0-9_-]+)\s*;")
_RULE_MSG = re.compile(r'\bmsg\s*:\s*"((?:[^"\\]|\\.)*)"')
_RULE_APP_PROTO = re.compile(r"\bapp-layer-protocol\s*:\s*!?([a-zA-Z0-9_-]+)")
#: The ``flow:`` keyword names state the rule already needs the engine's
#: flow tracking for — inventory evidence, not an app-layer parser.
_RULE_STATEFUL = re.compile(
    r"\b(?:flowbits|xbits|flowint|threshold|detection_filter|rate_filter|"
    r"flow\.pkts|stream_size)\s*:"
)


def _parse_rule_line(line: str) -> RuleInfo | None:
    """One signature line as a :class:`RuleInfo`; ``None`` on comments/blanks.

    ``id`` is the ``sid`` as ``sid:<n>`` — the same spelling the alerts
    carry, so an inventory entry and its alerts join on one id;
    ``category`` the ``classtype`` (``unknown`` when absent), ``protocols``
    the header protocol plus every ``app-layer-protocol`` the options name,
    ``layer`` the plan's table layer for those, ``description`` the
    ``msg``. ``stateful`` is ``rule_class``'s honest unknown (``None``):
    Suricata has no per-rule delay bound to derive it from — a
    ``flowbits``-style keyword only says the rule keeps state, not its
    class.
    """
    head = _RULE_HEAD.match(line)
    if head is None or line.lstrip().startswith("#"):
        return None
    sid = _RULE_SID.search(line)
    if sid is None:
        return None
    header_proto = head.group(2).lower()
    protos = [header_proto]
    protos += [p.lower() for p in _RULE_APP_PROTO.findall(line)]
    cls = _RULE_CLASSTYPE.search(line)
    msg = _RULE_MSG.search(line)
    description = msg.group(1) if msg else ""
    return RuleInfo(
        id=f"sid:{sid.group(1)}",
        category=cls.group(1) if cls else _UNKNOWN_CATEGORY,
        layer=_layer(protos),
        protocols=tuple(dict.fromkeys(protos)),
        stateful=True if _RULE_STATEFUL.search(line) else None,
        description=description,
    )


def _rules_files(path: Path) -> list[Path]:
    """The ``.rules`` files a ruleset path names, sorted."""
    if path.is_file():
        return [path] if path.suffix == ".rules" else []
    if path.is_dir():
        return sorted(p for p in path.glob("*.rules") if p.is_file() and not p.is_symlink())
    return []


def needed_app_protos(rules: Sequence[RuleInfo]) -> set[str]:
    """The ``app-layer.protocols`` entries a minimal profile keeps on.

    The rule protocols that name an app-layer parser — resolved through
    :data:`_APP_PROTO_ALIASES` (``alert ssl`` reads the ``tls`` parser) —
    minus the transport names (``tcp``, ``udp``, ``ip``...), which are not
    parsers. Anything else is turned off.
    """
    keep: set[str] = set()
    available = (_load_upstream().get("app-layer") or {}).get("protocols") or {}
    for rule in rules:
        for proto in rule.protocols:
            target = _APP_PROTO_ALIASES.get(proto, proto)
            if target in available:
                keep.add(target)
    return keep


@dataclass
class _Run:
    """The last ``run_offline``: where its outputs land."""

    workdir: Path
    log_dir: Path
    log_path: Path
    container_name: str
    events: dict[str, float] = field(default_factory=dict)


class SuricataAdapter(Adapter):
    """Suricata in a container, offline (#85).

    ``image`` is an :class:`ImageRef` or a reference string; a string must
    be digest-pinned (``name@sha256:...``) or resolvable by the daemon to
    the image's sha256 id. ``docker`` is the docker CLI; tests inject a
    fake.
    """

    def __init__(
        self, image: ImageRef | str = DEFAULT_IMAGE, *, docker: Docker | None = None
    ) -> None:
        self.docker: Docker = docker if docker is not None else CliDocker()
        self._image = image if isinstance(image, ImageRef) else parse_image_ref(image, self.docker)
        self._prepared: dict[str, Json] | None = None
        self._run: _Run | None = None
        self._versions: dict[str, str] | sut.Marker | None = None
        #: rule id → the rule's protocols, for the alerts' ``proto``.
        self._rule_protos: dict[str, tuple[str, ...]] = {}

    # -- construction helpers --------------------------------------------------

    @classmethod
    def build(
        cls,
        tag: str = DEFAULT_IMAGE,
        *,
        context: Path = BUILD_CONTEXT,
        docker: Docker | None = None,
    ) -> SuricataAdapter:
        """Build the suricata image and return an adapter on it, pinned by its sha256 id."""
        docker = docker if docker is not None else CliDocker()
        built = docker.run(["build", "-t", tag, str(context)], timeout=3600)
        if built.returncode != 0:
            raise RuntimeError(
                "docker build of the suricata image failed:\n"
                + built.stdout.decode("utf-8", "replace")[-2000:]
            )
        return cls(parse_image_ref(tag, docker), docker=docker)

    @property
    def name(self) -> str:
        return "suricata"

    def _run_image(self) -> str:
        """The reference ``docker run`` must start (the probe adapter's rule)."""
        return self._image.ref if "@" in self._image.ref else self._image.digest

    # -- lifecycle --------------------------------------------------------------

    def prepare(self, ruleset: Ruleset, config_profile: str, workdir: Path) -> list[Path]:
        """Write ``suricata.yaml`` and stage the ruleset's ``.rules`` files.

        The rules are staged under ``workdir/suricata-rules/`` and named in
        the config's ``rule-files:`` under ``default-rule-path: /rules`` —
        zero of them is the "no rule" cell (the ruleset's
        ``allow_empty``). ``Ruleset.rule_files`` stays unsupported: it
        names ``.so`` files by contract; a Suricata subset is a directory
        or a single ``.rules`` file on ``path`` instead.
        """
        if config_profile not in PROFILES:
            raise ValueError(
                f"unknown config profile: {config_profile!r} (expected one of {PROFILES})"
            )
        if ruleset.rule_files is not None:
            raise InvalidValue(
                f"ruleset {ruleset.id}: rule_files names .so files; a Suricata "
                "rule set is a .rules file or a directory of them on `path`"
            )
        workdir.mkdir(parents=True, exist_ok=True)
        (workdir / LOG_DIR).mkdir(exist_ok=True)
        rules_dir = workdir / RULES_DIR
        rules_dir.mkdir(exist_ok=True)
        staged = self._stage_rules(ruleset, rules_dir)
        if not staged and not ruleset.allow_empty:
            raise FileNotFoundError(
                f"ruleset {ruleset.id}: no .rules rule file found under {ruleset.path}"
            )
        inventory = self.rule_inventory(ruleset)
        needed = needed_app_protos(inventory) if config_profile == "minimal" else None
        conf = workdir / CONFIG_NAME
        conf.write_text(
            render_config(config_profile, rule_files=[p.name for p in staged], needed=needed),
            encoding="utf-8",
        )
        self._prepared = {
            "ruleset": ruleset,
            "profile": config_profile,
            "workdir": workdir,
            "conf": conf,
            "rules_dir": rules_dir,
            "rule_files": [p.name for p in staged],
            "needed": needed,
            "security": ruleset.security,
            "inventory": [r.to_dict() for r in inventory],
            "provenance": self.check_ruleset_provenance(ruleset),
        }
        return [conf]

    @staticmethod
    def _stage_rules(ruleset: Ruleset, rules_dir: Path) -> list[Path]:
        """Copy the ruleset's ``.rules`` files into ``rules_dir``; returns the copies."""
        if ruleset.path.is_file():
            if ruleset.path.suffix != ".rules":
                raise InvalidValue(
                    f"ruleset {ruleset.id}: {ruleset.path.name} is not a .rules rule file"
                )
            sources = [ruleset.path]
        elif ruleset.path.is_dir():
            sources = sorted(ruleset.path.glob("*.rules"))
        else:
            raise FileNotFoundError(
                f"ruleset {ruleset.id}: no such file or directory: {ruleset.path}"
            )
        staged = []
        for src in sources:
            dst = rules_dir / src.name
            dst.write_bytes(src.read_bytes())
            staged.append(dst)
        return staged

    def _require_prepared(self) -> dict[str, Json]:
        if self._prepared is None:
            raise RuntimeError("prepare() first")
        return self._prepared

    def run_offline(
        self,
        pcap: Path,
        threads: int,
        cpuset: Sequence[int],
        *,
        cgroup_parent: str | None = None,
    ) -> ProcessHandle:
        """Run Suricata on ``pcap``; outputs land in ``<workdir>/log/``.

        ``threads`` selects the runmode: ``--runmode single`` for 0 or 1
        (one worker reads and detects), ``--runmode autofp`` with the
        config's ``worker-cpu-set.threads`` rewritten to ``threads`` for
        more — the reader plus N detect threads (the issue leaves tN's
        mode open; autofp is the pcap-file multi-thread mode). The config
        is rewritten per pass with the real count, so the recorded file is
        always the one that ran. ``cpuset`` pins the container's cores and
        ``cgroup_parent`` its cgroup (--cgroup-parent, #75); the pcap and
        the staged rules are mounted read-only, the workdir is the only
        read-write mount.
        """
        prepared = self._require_prepared()
        workdir = prepared["workdir"]
        pcap = Path(pcap)
        if not pcap.is_file():
            raise FileNotFoundError(f"pcap: no such file: {pcap}")
        log_dir = workdir / LOG_DIR
        log_dir.mkdir(exist_ok=True)
        conf = Path(prepared["conf"])
        conf.write_text(
            render_config(
                str(prepared["profile"]),
                rule_files=prepared["rule_files"],
                needed=prepared["needed"],
                threads=threads,
            ),
            encoding="utf-8",
        )
        name = _container_name("run")
        cid_path = workdir / CID_NAME
        argv = [
            "run",
            "--rm",
            "--name",
            name,
            "--cidfile",
            str(cid_path),
            "--network",
            "none",
            "-w",
            "/",
        ]
        if cpuset:
            argv += ["--cpuset-cpus", sut.format_cpulist(cpuset)]
        if cgroup_parent:
            argv += ["--cgroup-parent", cgroup_parent]
        argv += [
            "-v",
            f"{workdir.resolve()}:{WORKDIR_MOUNT}",
            "-v",
            f"{pcap.resolve()}:{PCAP_MOUNT}/{pcap.name}:ro",
            "-v",
            f"{Path(prepared['rules_dir']).resolve()}:{RULES_MOUNT}:ro",
            self._run_image(),
            "suricata",
            "-c",
            f"{WORKDIR_MOUNT}/{CONFIG_NAME}",
            "-r",
            f"{PCAP_MOUNT}/{pcap.name}",
            "-l",
            f"{WORKDIR_MOUNT}/{LOG_DIR}",
            "--runmode",
            "single" if threads <= 1 else "autofp",
            "--init-errors-fatal",
        ]
        if not prepared["security"]:
            # The ruleset's engine-off cell (the probe's `security.enable
            # = false` analog): --disable-detection keeps capture and
            # stats, kills the detect stage.
            argv.append("--disable-detection")
        log_path = workdir / CLIENT_LOG
        log = log_path.open("wb")
        try:
            proc = self.docker.spawn(argv, log)
        except Exception:
            log.close()
            raise
        self._run = _Run(workdir, log_dir, log_path, name)
        # The client streams whatever reaches stdout — normally nothing
        # (the engine log goes to suricata.log), on a startup error the
        # reason. The tap copies it to the client log; the container's
        # run slot stays None — Suricata keeps its own _Run, and no
        # client-line markers feed the counters (eve's stats and the
        # engine log do).
        tap = None
        stream = getattr(proc, "stdout", None)
        if stream is not None:
            tap = _LogTap.start(stream, log)
        return _Container(
            proc, self.docker, name, log, tap, None, cid_path, _cgroup_parent=cgroup_parent
        )

    def run_online(self, iface: str, threads: int, cpuset: Sequence[int]) -> ProcessHandle:
        raise NotImplementedError("suricata online mode is not implemented yet (P4)")

    def container_limits(
        self, cpuset: Sequence[int], *, cgroup_parent: str | None = None
    ) -> dict[str, Json]:
        """The run container's cgroup limits, read inside a scratch container.

        Same construction as the probe adapter's: a ``mbench-``-named
        ``--rm`` scratch container reads its own ``/sys/fs/cgroup/*`` — the
        run's own cgroup, so the record shows the daemon's effective
        cpuset, not only the requested one.
        """
        argv = [
            "run",
            "--rm",
            "--name",
            _container_name("limits"),
            "--network",
            "none",
            "-w",
            "/",
        ]
        if cpuset:
            argv += ["--cpuset-cpus", sut.format_cpulist(cpuset)]
        if cgroup_parent:
            argv += ["--cgroup-parent", cgroup_parent]
        argv += [
            self._run_image(),
            "sh",
            "-c",
            "cat /sys/fs/cgroup/cpu.max; cat /sys/fs/cgroup/memory.max; "
            "cat /sys/fs/cgroup/cpuset.cpus.effective",
        ]
        proc = self.docker.run(argv, timeout=120)

        def missing(reason: str) -> sut.Marker:
            return sut.unavailable("error", f"the run container's cgroup limits: {reason}")

        if proc.returncode != 0:
            marker = missing(f"the limits probe exited with status {proc.returncode}")
            return {"cpu_max": marker, "memory_max": marker, "cpuset_cpus": marker}
        lines = proc.stdout.decode("utf-8", "replace").splitlines()
        keys = ("cpu_max", "memory_max", "cpuset_cpus")
        return {
            key: lines[i].strip() if i < len(lines) else missing(f"no {key} in the output")
            for i, key in enumerate(keys)
        }

    # -- outputs ----------------------------------------------------------------

    def _require_run(self) -> _Run:
        if self._run is None:
            raise RuntimeError("run_offline() first")
        return self._run

    def _events(self) -> Iterator[dict[str, Json]]:
        run = self._require_run()
        yield from _eve_events(run.log_dir / EVE_NAME)

    def _last_stats(self) -> tuple[dict[str, Json] | None, int]:
        """The last eve ``stats`` event's ``stats`` body, and how many events."""
        last = None
        count = 0
        for event in self._events():
            if event.get("event_type") == "stats" and isinstance(event.get("stats"), Mapping):
                last = event["stats"]
                count += 1
        return last, count

    def counters(self) -> Counters:
        """Packets, bytes and drops from the eve ``stats`` event and the log.

        ``packets`` and ``bytes`` are the last stats event's
        ``decoder.pkts``/``decoder.bytes`` (cumulative totals — the merged
        ``threads: no`` view is on). ``drops`` stays ``None`` in pcap-file
        mode, which has no drop counter (kernel drops are live-capture
        counters): a pass never records a ``0`` the tool did not say.
        ``extra`` carries the run's own evidence: the engine's ``time
        elapsed`` as ``processing_s``, the exit state read off the engine
        log and the stats' own alert count for cross-checking.
        """
        run = self._require_run()
        stats, stats_events = self._last_stats()
        if stats is None:
            raise RuntimeError(
                f"suricata wrote no stats event under {run.log_dir}: the run "
                f"produced nothing (the engine log is {run.log_dir / ENGINE_LOG}, "
                f"the client's log is {run.log_path})"
            )
        decoder_raw = stats.get("decoder")
        decoder = decoder_raw if isinstance(decoder_raw, Mapping) else {}
        packets = int(decoder.get("pkts", 0))
        nbytes = int(decoder.get("bytes", 0))
        drops = self._drops(stats)
        exit_state, exit_detail = self._exit_state()
        extra: dict[str, Json] = {
            "stats_events": stats_events,
            "exit_state": exit_state,
            "abnormal_exit": exit_state != "clean",
            "processing_s": self._processing_s(),
        }
        if exit_detail:
            extra["exit_detail"] = exit_detail
        detect_raw = stats.get("detect")
        detect = detect_raw if isinstance(detect_raw, Mapping) else {}
        if isinstance(detect.get("alert"), int):
            extra["detect_alerts"] = detect["alert"]
        uptime = stats.get("uptime")
        if isinstance(uptime, int):
            extra["uptime_s"] = uptime
        if drops is None:
            extra["drops_reason"] = (
                "pcap-file mode has no drop counter: kernel drops are live-capture counters"
            )
        return Counters(packets=packets, bytes=nbytes, drops=drops, extra=extra)

    @staticmethod
    def _drops(stats: Mapping[str, Json]) -> int | None:
        """The run's drop count when a counter source reported one, else None."""
        capture = stats.get("capture")
        if isinstance(capture, Mapping) and isinstance(capture.get("kernel_drops"), int):
            return int(capture["kernel_drops"])
        decoder = stats.get("decoder")
        if isinstance(decoder, Mapping):
            drops = [v for k, v in decoder.items() if k.startswith("drop") and isinstance(v, int)]
            if drops:
                return sum(drops)
        return None

    def _exit_state(self) -> tuple[str, str]:
        """``(state, detail)``: how the run ended, from the engine log.

        ``clean`` needs the engine's own end marker — ``Engine started.``
        after ``Threads created`` and the ``time elapsed`` shutdown line.
        ``abnormal`` is a level-tagged ``Error:`` line; ``incomplete`` is
        neither (a log that stopped mid-run, or never got up).
        """
        run = self._require_run()
        try:
            text = (run.log_dir / ENGINE_LOG).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return "incomplete", "engine log unreadable"
        error = next((ln.strip() for ln in text.splitlines() if _ERROR_LINE.search(ln)), "")
        if error:
            return "abnormal", error
        clean = bool(_ENGINE_STARTED.search(text)) and bool(_ELAPSED.search(text))
        return ("clean", "") if clean else ("incomplete", "no clean-exit marker in the engine log")

    def _processing_s(self) -> float | None:
        """The engine's own run duration — its ``time elapsed`` shutdown line."""
        run = self._require_run()
        try:
            text = (run.log_dir / ENGINE_LOG).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        found = _ELAPSED.findall(text)
        return float(found[-1]) if found else None

    def alerts(self) -> list[Alert]:
        """The run's eve ``alert`` events, normalised."""
        out: list[Alert] = []
        for event in self._events():
            if event.get("event_type") != "alert":
                continue
            alert = _eve_alert(event, self._rule_protos)
            if alert is not None:
                out.append(alert)
        return out

    # -- rules ------------------------------------------------------------------

    def rule_inventory(self, ruleset: Ruleset) -> list[RuleInfo]:
        """The rules of ``ruleset``, parsed from its ``.rules`` text.

        No container is needed: a signature line gives the ``sid``, the
        ``classtype``, the ``msg`` and the protocols it reads — the header
        protocol and each ``app-layer-protocol``. Disabled lines (``# …``)
        are comments, not rules.
        """
        if ruleset.rule_files is not None:
            raise InvalidValue(
                f"ruleset {ruleset.id}: rule_files names .so files; a Suricata "
                "rule set is a .rules file or a directory of them on `path`"
            )
        sources = _rules_files(ruleset.path)
        if not ruleset.path.exists():
            raise FileNotFoundError(
                f"ruleset {ruleset.id}: no such file or directory: {ruleset.path}"
            )
        if ruleset.path.is_file() and ruleset.path.suffix != ".rules":
            raise InvalidValue(
                f"ruleset {ruleset.id}: {ruleset.path.name} is not a .rules rule file"
            )
        rules: list[RuleInfo] = []
        for source in sources:
            for line in source.read_text(encoding="utf-8", errors="replace").splitlines():
                rule = _parse_rule_line(line)
                if rule is not None:
                    rules.append(rule)
        # ``alerts()`` names the rule's protocol, not the packet's.
        self._rule_protos.update({r.id: r.protocols for r in rules})
        return rules

    # -- the tools record ---------------------------------------------------------

    def version(self) -> str | sut.Marker:
        info = self._versions_info()
        if isinstance(info, dict) and "suricata" in info:
            return info["suricata"].split(" ", 1)[0]
        return (
            info
            if not isinstance(info, dict)
            else sut.unavailable("error", "no Suricata version in --build-info")
        )

    @property
    def image(self) -> ImageRef | sut.Marker:
        return self._image

    def _versions_info(self) -> dict[str, str] | sut.Marker:
        """The ``--build-info`` output, parsed and cached."""
        if self._versions is not None:
            return self._versions
        proc = self.docker.run(
            [
                "run",
                "--rm",
                "--name",
                _container_name("versions"),
                "--network",
                "none",
                self._run_image(),
                "suricata",
                "--build-info",
            ],
            timeout=120,
        )
        if proc.returncode != 0:
            self._versions = sut.unavailable(
                "error", f"`suricata --build-info` failed (rc={proc.returncode})"
            )
            return self._versions
        self._versions = _parse_build_info(proc.stdout.decode("utf-8", "replace"))
        return self._versions

    def tools_record(self) -> dict[str, Json]:
        """The tools-under-test record of the prepared run (plan §B4).

        ``version_strings`` carries the ``--build-info`` identification
        (engine, libhtp, the compiler), ``build_flags`` the ``Features:``
        line the engine was compiled with. ``config`` is the generated
        ``suricata.yaml`` — re-read, so the record hashes exactly what the
        last pass ran.
        """
        prepared = self._require_prepared()
        ruleset = prepared["ruleset"]
        info = self._versions_info()
        strings: dict[str, Json] = dict(info) if isinstance(info, dict) else {}
        features = strings.pop("features", "")
        return {
            "name": self.name,
            "version": self.version(),
            "image": self._image.to_dict() if isinstance(self._image, ImageRef) else self._image,
            "version_strings": strings if strings else info,
            "build_flags": {f.strip().lower(): True for f in features.split() if f.strip()}
            if features
            else sut.unavailable("error", "no Features line in suricata --build-info"),
            "ruleset": {
                "id": ruleset.id,
                "sha256": ruleset.sha256(),
                "provenance": prepared["provenance"],
            },
            "config": config_record([Path(prepared["conf"])], Path(prepared["workdir"])),
        }


def _parse_build_info(text: str) -> dict[str, str]:
    """The ``suricata --build-info`` output: version, libs, features.

    ``suricata`` is the ``This is Suricata version X RELEASE`` number,
    ``libhtp`` and ``gcc``/``rustc`` the build toolchain lines, and
    ``features`` the ``Features:`` line verbatim — the build's compiled-in
    capability list (the tools record turns it into the flag map).
    """
    info: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("This is Suricata version "):
            info["suricata"] = (
                line.removeprefix("This is Suricata version ").removesuffix(" RELEASE").strip()
            )
        elif line.startswith("Features:"):
            info["features"] = line.split(":", 1)[1].strip()
        elif line.startswith("compiled with LibHTP v"):
            info["libhtp"] = line.rsplit("v", 1)[1].strip()
        elif line.startswith("GCC version "):
            info["gcc"] = line.removeprefix("GCC version ").split(",", 1)[0].strip()
        elif line.startswith("Rust compiler version:"):
            info["rustc"] = line.split(":", 1)[1].strip()
    return info
