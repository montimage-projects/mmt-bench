"""The Snort 3 adapter (plan §B3), offline mode (#86).

The tool under test is Snort 3 (with libdaq), running in the image built by
``tools/docker/snort3/`` (libdaq and snort3 pinned by source sha256, base by
digest — see its README). The image is referenced by digest:
``name@sha256:...``, or the image id the daemon reports for a built tag.

- :meth:`Snort3Adapter.prepare` writes the run's ``snort.lua`` under the
  workdir for a config profile — ``recommended`` is the image's shipped
  ``snort.lua`` (and ``snort_defaults.lua``) fetched out of the image plus
  the bench block, ``minimal`` a generated config holding only the
  inspectors the bench needs — and stages the ruleset's ``.rules`` files
  under ``<workdir>/rules/`` behind a generated ``mbench.rules`` index;
- :meth:`Snort3Adapter.run_offline` starts ``docker run --rm`` with an
  ``mbench-`` prefixed name, ``--network none``, the workdir and the pcap
  mounted read-only where they are inputs;
- :meth:`Snort3Adapter.counters` reads the exit statistics Snort prints at
  shutdown — the ``daq`` group's ``analyzed``/``rx_bytes``/``dropped``
  counters and the ``timing`` group's ``seconds`` interval (and the
  ``perf_monitor`` counter the config enables) — from the run's stdout log;
- :meth:`Snort3Adapter.alerts` normalises the ``alert_json`` records the
  run's config writes to ``<workdir>/alert_json.txt``;
- :meth:`Snort3Adapter.run_online` waits for P4.

Snort rules are text files, never extracted from the image: a snort3
ruleset opts out of the image provenance check (``from_image: false``) and
the default :meth:`Adapter.check_ruleset_provenance` records that.

The adapter starts, stops and mounts only its own ``mbench-`` containers and
its own workdir; it never touches other containers or data dirs.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Protocol, runtime_checkable

from mbench import sut
from mbench.adapters.base import (
    CONFIG_PROFILES,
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

#: Every container this adapter starts is named with this prefix, so a bench
#: run can never touch the production ``mmt-*`` containers.
CONTAINER_PREFIX = "mbench-"

#: The image the adapter uses by default; built by tools/docker/snort3/.
DEFAULT_IMAGE = "mmt-bench/snort3:local"

#: The build context of the snort3 image, relative to the repo root
#: (src/mbench/adapters/snort3.py -> parents[3] is the repo root).
BUILD_CONTEXT = Path(__file__).resolve().parents[3] / "tools" / "docker" / "snort3"

#: Inside the container: where the workdir and the pcap go.
WORKDIR_MOUNT = "/data"
PCAP_MOUNT = "/pcap"

#: Inside the image: the shipped lua configs ``prepare`` reads for the
#: ``recommended`` profile (and ``snort_defaults.lua`` for both).
IMAGE_LUA_DIR = "/opt/snort3/etc/snort"

#: Inside the workdir: the generated config, the staged rules and the run's
#: outputs.
CONF_NAME = "snort.lua"
DEFAULTS_NAME = "snort_defaults.lua"
RULES_INDEX = "mbench.rules"
RULES_DIR = "rules"
LOG_NAME = "snort.log"
ALERTS_NAME = "alert_json.txt"
CID_NAME = "container.id"

#: The config profiles snort3 runs under (#86): the shipped ``snort.lua``
#: unmodified in what it inspects (``recommended``), and a generated config
#: with only the inspectors the bench needs — stream, stream_tcp,
#: stream_udp and http_inspect over the shipped defaults
#: (``minimal``). Both carry the bench block: ``alert_json`` to a file,
#: ``perf_monitor`` for its exit-stats counter, and the staged rules.
PROFILES = ("recommended", "minimal")

#: The ``alert_json`` fields the bench block requests, in record order.
#: ``seconds`` is the packet's ``tv_sec`` and ``timestamp`` its
#: ``MM/DD-HH:MM:SS.usec`` print — together they give the pcap timestamp
#: exactly, without the yearless ``timestamp`` ambiguity.
ALERT_FIELDS = (
    "seconds timestamp pkt_num proto dir "
    "src_addr src_port dst_addr dst_port "
    "gid sid rev rule class msg priority action"
)

#: Log markers the pump timestamps as they arrive (the container's
#: CLOCK_REALTIME is the host's): ``timing`` — the exit statistics'
#: ``seconds`` line (the run's whole packet work done by then); ``stats``
#: — the first counter line of the daq group, a cheaper signal; ``eof`` is
#: not printed by snort (the pcap daq just ends), so ``timing`` bounds the
#: processing window's end. ``clean_exit`` — ``Snort exiting`` on the
#: normal shutdown path; ``fatal`` — a ``Fatal Error`` or a crash the
#: shell reports. A clean run shows all three of timing, clean_exit; a
#: crash before them is what ``abnormal_exit`` reports.
_LOG_MARKERS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("timing", re.compile(rb"^\s*seconds:\s*\d+\.\d{1,6}\s*$")),
    ("stats", re.compile(rb"^\s*analyzed:\s*\d")),
    ("clean_exit", re.compile(rb"Snort exiting")),
    (
        "fatal",
        re.compile(
            rb"Fatal Error|fatal error|Segmentation|core dumped|Aborted|"
            rb"assertion.*failed|terminate called",
            re.I,
        ),
    ),
)


@runtime_checkable
class Docker(Protocol):
    """The docker calls the adapter needs; a test substitutes a fake.

    ``run`` executes a one-shot command and returns the completed process;
    ``spawn`` starts a long-running ``docker run`` and returns its handle.
    Every ``docker run`` the adapter issues carries ``--rm`` and an
    ``mbench-`` prefixed ``--name``.
    """

    def run(
        self, argv: Sequence[str], timeout: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        """Run ``docker argv`` to completion; returns the completed process."""

    def spawn(self, argv: Sequence[str], stdout: BinaryIO) -> subprocess.Popen[bytes]:
        """Start ``docker argv`` without waiting; returns the client process."""


class CliDocker:
    """The real :class:`Docker`, shelling out to the ``docker`` CLI."""

    def __init__(self, exe: str = "docker") -> None:
        self.exe = exe

    def run(
        self, argv: Sequence[str], timeout: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [self.exe, *argv],
            capture_output=True,
            timeout=timeout if timeout is not None else 300,
            check=False,
        )

    def spawn(self, argv: Sequence[str], stdout: BinaryIO) -> subprocess.Popen[bytes]:
        # stdout is piped, not redirected into the log file: the adapter's
        # :class:`_LogTap` copies the stream while timestamping each
        # marker's arrival — the exit-stats arrival is the processing
        # interval's end evidence (review B3), impossible to recover from a
        # file with no timestamps.
        del stdout
        return subprocess.Popen([self.exe, *argv], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


class _LogTap:
    """Copies the docker client's stdout to the snort log, timestamping markers.

    The container's CLOCK_REALTIME is the host's: the moment each marker
    line arrives is a wall-clock bound on what Snort was doing — the
    ``timing`` marker arrives when every packet is counted. ``clock`` is
    injectable for tests.
    """

    def __init__(
        self, stream: BinaryIO, out: BinaryIO, clock: Callable[[], float] = time.time
    ) -> None:
        self.events: dict[str, float] = {}
        self._stream = stream
        self._out = out
        self._clock = clock
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._pump, daemon=True)

    @classmethod
    def start(
        cls, stream: BinaryIO, out: BinaryIO, clock: Callable[[], float] = time.time
    ) -> _LogTap:
        tap = cls(stream, out, clock)
        tap._thread.start()
        return tap

    def _pump(self) -> None:
        try:
            for line in self._stream:
                at = self._clock()
                try:
                    self._out.write(line)
                    self._out.flush()
                except (ValueError, OSError):
                    pass  # the log closed under us: markers still land
                for kind, marker in _LOG_MARKERS:
                    if marker.search(line):
                        self.events[kind] = at
        finally:
            self._done.set()

    def join(self, timeout: float = 10) -> None:
        """Wait for the stream to drain; the events dict is then final."""
        self._done.wait(timeout)


def parse_image_ref(ref: str, docker: Docker | None = None) -> ImageRef:
    """An image reference pinned by digest (plan §B1).

    ``name[@tag]@sha256:<digest>`` gives the digest directly; a tag-only
    reference (``name:tag``) resolves to the daemon's image id — that needs a
    running daemon, and without one the reference is refused: a tag is
    mutable, so a tools record that only says ``name:tag`` cannot prove what
    ran. The returned :class:`ImageRef` keeps the full reference, so
    ``docker run`` starts exactly the pinned image.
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
            "tools/docker/snort3 first"
        )
    return ImageRef(ref, digest)


@dataclass
class _Container:
    """A ``docker run --rm`` process, as a :class:`ProcessHandle`.

    ``kill`` kills the *container* by name (``docker kill`` — always an
    ``mbench-`` name, never another container), since killing the client
    leaves the container running. The client's stdout is drained by a
    :class:`_LogTap`; on exit the tap's marker timestamps land on the
    run's ``events``.

    ``on_exit`` is an optional hook run the instant the client exits —
    before the ``--rm`` teardown poll — so a caller's measured window
    closes at the tool's death, not after daemon-side slack (#60).
    """

    proc: subprocess.Popen[bytes]
    docker: Docker
    name: str
    _log: BinaryIO | None = field(default=None, repr=False)
    _tap: _LogTap | None = field(default=None, repr=False)
    _run: _Run | None = field(default=None, repr=False)
    _cid_path: Path | None = field(default=None, repr=False)
    _cid: str | None = field(default=None, repr=False)
    _cgroup: str | None = field(default=None, repr=False)
    _cgroup_looked: bool = field(default=False, repr=False)
    _cgroup_root: Path = field(default=Path("/sys/fs/cgroup"), repr=False)
    _cgroup_parent: str | None = field(default=None, repr=False)
    on_exit: Callable[[], None] | None = field(default=None, repr=False)

    def poll(self) -> int | None:
        return self.proc.poll()

    def _exited(self) -> None:
        """Run the exit hook: the tool is dead, teardown has not started."""
        if self.on_exit is not None:
            with contextlib.suppress(Exception):
                self.on_exit()

    def wait(self, timeout: float | None = None) -> int:
        try:
            return self.proc.wait(timeout)
        finally:
            if self.proc.poll() is not None:
                self._exited()
                self._drain()
                self._gone()

    def _gone(self) -> None:
        """Wait out the daemon's ``--rm`` teardown.

        ``docker run`` returns when the container exits; the removal it
        asked for is daemon-side and asynchronous — a caller checking
        ``docker ps`` right after can still see the name. Poll briefly so
        a returned pass means no ``mbench-`` container is left.
        """
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                if self.docker.run(["inspect", self.name], timeout=10).returncode != 0:
                    return
            except Exception:
                return
            time.sleep(0.2)

    def kill(self) -> None:
        self.docker.run(["kill", self.name], timeout=30)
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self._exited()
        self._drain()
        self._gone()

    def _drain(self) -> None:
        """Collect the tap's marker events and close the log."""
        if self._tap is not None:
            self._tap.join()
            if self._run is not None:
                self._run.events.update(self._tap.events)
            self._tap = None
        if self._log is not None:
            self._log.close()
            self._log = None

    def _container_id(self) -> str | None:
        """The container's full id, without a daemon round-trip when possible.

        ``run_offline`` starts the container with ``--cidfile``: the CLI
        writes the id at create time, so even a sub-second container is
        resolved on the watcher's first poll (#60). ``docker inspect`` is
        the fallback for a cidfile that is not there yet, is garbled, or
        never wrote. The id is stable once known, so a resolved one is
        cached: a retrying ``cgroup`` poll then only re-stats the cgroup
        dir, never re-spawning ``docker inspect`` while the dir is late
        or never appears (#61).
        """
        if self._cid is not None:
            return self._cid
        if self._cid_path is not None:
            try:
                cid = self._cid_path.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeDecodeError):
                cid = ""
            if re.fullmatch(r"[0-9a-f]{64}", cid):
                self._cid = cid
                return cid
        found = self.docker.run(["inspect", "-f", "{{.Id}}", self.name], timeout=30)
        cid = found.stdout.decode("utf-8", "replace").strip()
        if found.returncode == 0 and re.fullmatch(r"[0-9a-f]{64}", cid):
            self._cid = cid
            return cid
        return None

    @property
    def cgroup(self) -> str | None:
        """The container's cgroup, named as ``perf stat -G`` wants it.

        ``system.slice/docker-<id>.scope`` under cgroup v2 (systemd), or
        ``<cgroup_parent>/docker-<id>.scope`` when the run was placed under
        a fenced slice (--cgroup-parent, #75); ``<parent>/<id>`` is the
        cgroupfs-driver layout. Resolved lazily from the container id —
        ``None`` when the id cannot be learned (the perf session then
        falls back to the cpuset).
        """
        if not self._cgroup_looked:
            cid = self._container_id()
            if cid is not None:
                parent = self._cgroup_parent
                candidates = (
                    [f"{parent}/docker-{cid}.scope", f"{parent}/{cid}"]
                    if parent is not None
                    else [f"system.slice/docker-{cid}.scope", f"docker/{cid}"]
                )
                for candidate in candidates:
                    if (self._cgroup_root / candidate).exists():
                        self._cgroup = candidate
                        break
                if self._cgroup is None:
                    systemd = (self._cgroup_root / "system.slice").is_dir()
                    if parent is not None and parent.endswith(".slice") and systemd:
                        self._cgroup = f"{parent}/docker-{cid}.scope"
                    elif parent is None and systemd:
                        self._cgroup = f"system.slice/docker-{cid}.scope"
            self._cgroup_looked = self._cgroup is not None
        return self._cgroup


def _container_name(purpose: str) -> str:
    return f"{CONTAINER_PREFIX}snort3-{purpose}-{secrets.token_hex(4)}"


# --- the exit statistics and the alert file ---------------------------------

#: A counter line of the text stats: ``                  analyzed: 123``.
#: ``LogCount``/``LogStat`` pad the name right-aligned in 25 columns; a
#: stat with a total adds a ``( 12.345%)`` group after the value.
_STAT_LINE = re.compile(r"^\s*(?P<name>\S[^:]+):\s*(?P<value>\S+)")

#: The group labels of the text stats whose counters the adapter reads:
#: ``daq`` (received/analyzed/dropped/rx_bytes), ``codec`` (the decode
#: pegs — ``total`` counts every decode event: each wire frame plus each
#: datagram the defragmenter injects back for re-decode), ``detection``
#: and ``ips_actions`` (snort's own alert counts), ``perf_monitor`` (the
#: counter #86's plan lists beside daq's — it also counts injected
#: rebuilt packets, so it can exceed the wire total), ``stream`` (flow
#: counts), ``stream_ip`` (the defragmenter's fragment/reassembly pegs),
#: ``process`` (process counters of the Summary section) and ``timing``
#: (runtime/seconds/pkts-sec/Mbits-sec of the exit block).
_STAT_GROUPS = (
    "daq",
    "codec",
    "detection",
    "ips_actions",
    "perf_monitor",
    "stream",
    "stream_ip",
    "process",
    "timing",
)


def _stat_lines(text: str) -> dict[str, dict[str, str]]:
    """The exit statistics' counter values, by group name.

    The text dump prints a ``-----`` rule then the group's name on its own
    line, then ``name: value`` rows; zero counters are never printed. Rows
    carrying a ``(pct%)`` total keep only their count.
    """
    groups: dict[str, dict[str, str]] = {}
    current: dict[str, str] | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped in _STAT_GROUPS:
            current = groups.setdefault(stripped, {})
            continue
        match = _STAT_LINE.match(line)
        if match is None or current is None:
            continue
        value = match.group("value").rstrip("%)(")
        current[match.group("name").strip()] = value
    return groups


def _count(group: Mapping[str, str], name: str) -> int | None:
    """One counter's integer value; ``None`` when it was not printed."""
    raw = group.get(name)
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _alert(
    record: Mapping[str, Json], rule_protos: Mapping[str, Sequence[str]] | None = None
) -> Alert | None:
    """One ``alert_json`` record as an :class:`Alert`; ``None`` when unusable.

    ``seconds`` is the packet's epoch second and ``timestamp`` carries its
    microseconds in the ``.%06u`` tail — combined they are the pcap's own
    timestamp (no year guesswork). ``rule`` is ``"gid:sid:rev"`` as the
    tool's rule id; ``category`` the rule's ``class`` field ("none" when
    the rule names none). ``proto`` is the rule's protocol — the
    ``rule_protos`` entry for ``rule`` (``prepare``/``rule_inventory``
    seed it), most specific last — falling back to Snort's packet type
    when the rule is not in the inventory. ``src``/``dst`` are the plain
    addresses (an alert without both cannot normalise).
    """
    try:
        seconds = int(str(record["seconds"]))
        usec = int(str(record["timestamp"]).rsplit(".", 1)[1])
        rule = str(record["rule"])
        category = str(record["class"])
        src = record["src_addr"]
        dst = record["dst_addr"]
        proto = record["proto"]
    except (KeyError, IndexError, ValueError):
        return None
    if not rule or rule == "0:0:0" or not isinstance(src, str) or not isinstance(dst, str):
        return None
    if not isinstance(proto, str):
        return None
    protos = (rule_protos or {}).get(rule)
    if protos:
        proto = protos[-1]
    try:
        return Alert(
            ts=seconds + usec / 1e6,
            rule_id=rule,
            category=category if category else "none",
            src=src,
            dst=dst,
            proto=proto,
        )
    except InvalidValue:
        return None


# --- the rules --------------------------------------------------------------

#: A snort rule's option fields the inventory reads: ``gid``, ``sid``,
#: ``rev``, ``msg``, ``classtype``, ``priority``; the header's first word is
#: the protocol (``alert tcp any any -> any any (...)``).
_RULE_HEAD = re.compile(r"^\s*(?:alert|drop|block|reject|pass|log|sdrop)\s+(\S+)", re.I)
_RULE_OPT = re.compile(r"^\s*(gid|sid|rev|msg|classtype|priority|service)\s*:\s*")
_RULE_STATEFUL = re.compile(r"\b(flowbits|flowint|flowage|detection_filter)\s*:")
_RULE_TEMPORAL = re.compile(r"\bdetection_filter\s*:[^)]*\bseconds\s+(\d+)")
_RULE_INCLUDE = re.compile(r"^\s*include\b\s*(\S+)")


def _rules_files(ruleset: Ruleset) -> list[Path]:
    """The ruleset's ``.rules`` sources, in stage order.

    A file ruleset is itself (``.rules`` or not — a hand-made file is the
    user's word for a snort rule file); a directory contributes its
    ``*.rules`` files, recursively, kept in sorted order.
    """
    if ruleset.path.is_file():
        return [ruleset.path]
    if ruleset.path.is_dir():
        return sorted(
            p for p in ruleset.path.rglob("*.rules") if p.is_file() and not p.is_symlink()
        )
    raise FileNotFoundError(f"ruleset {ruleset.id}: no such file or directory: {ruleset.path}")


def _rule_lines(path: Path) -> list[tuple[int, str]]:
    """The rule lines of a ``.rules`` file: non-empty, non-comment lines."""
    lines = []
    for n, raw in enumerate(
        path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
    ):
        line = raw.strip()
        if line and not line.startswith("#"):
            lines.append((n, line))
    return lines


def _rule_options(text: str) -> dict[str, str]:
    """The rule's ``key: value`` options, from its ``(...)`` body.

    Options split on ``;`` outside double quotes, so a ``content:"a;b"``
    cannot truncate a later option; a quoted value is unwrapped.
    """
    body = text.split("(", 1)[1] if "(" in text else text
    segments: list[str] = []
    quoted = False
    start = 0
    for i, char in enumerate(body):
        if char == '"':
            quoted = not quoted
        elif char == ";" and not quoted:
            segments.append(body[start:i])
            start = i + 1
    segments.append(body[start:])
    out: dict[str, str] = {}
    for segment in segments:
        match = _RULE_OPT.search(segment)
        if match is not None:
            out[match.group(1)] = segment[match.end() :].strip().strip('"')
    return out


def _rule_inventory(ruleset: Ruleset) -> list[RuleInfo]:
    """The rules of a staged set: one :class:`RuleInfo` per rule line.

    ``id`` is ``gid:sid:rev`` (the ``alert_json`` ``rule`` field's own
    spelling), ``category`` the rule's ``classtype`` (``none`` when the
    rule names none), ``layer`` and ``protocols`` the header protocol.
    ``rule_class``: ``detection_filter`` seconds make it ``temporal``;
    flowbits/flowint/detection_filter keep cross-packet state —
    ``embedded-state``; else ``single`` (#80's classes applied to snort's
    own state mechanisms).
    """
    protos_of = {
        "ip": ("L2/3", ("ip",)),
        "icmp": ("L4", ("icmp",)),
        "tcp": ("L4", ("tcp",)),
        "udp": ("L4", ("udp",)),
        "http": ("L7-web", ("tcp", "http")),
    }
    rules: list[RuleInfo] = []
    for source in _rules_files(ruleset):
        for _n, line in _rule_lines(source):
            if _RULE_INCLUDE.match(line):
                continue
            head = _RULE_HEAD.match(line)
            if head is None:
                continue
            proto = head.group(1).lower()
            options = _rule_options(line)
            gid = options.get("gid", "1")
            sid = options.get("sid", "")
            rev = options.get("rev", "1")
            if not sid:
                continue
            rule_id = f"{gid}:{sid}:{rev}"
            seconds = _RULE_TEMPORAL.search(line)
            if seconds is not None:
                rule_class, delay_max = "temporal", float(seconds.group(1))
            elif _RULE_STATEFUL.search(line):
                rule_class, delay_max = "embedded-state", 0.0
            else:
                rule_class, delay_max = "single", 0.0
            layer, protos = protos_of.get(proto, ("L4", (proto,)))
            for service in options.get("service", "").replace(",", " ").split():
                if service.lower() not in protos:
                    protos = (*protos, service.lower())
            rules.append(
                RuleInfo(
                    id=rule_id,
                    category=options.get("classtype", "none") or "none",
                    layer=layer,
                    protocols=protos,
                    stateful=rule_class != "single",
                    events=1,
                    description=options.get("msg", ""),
                    rule_class=rule_class,
                    delay_max=delay_max,
                )
            )
    return rules


def _parse_versions(text: str) -> dict[str, str]:
    """The ``versions`` command output: the VERSIONS pins, ``snort -V`` and
    ``--daq-list``.

    VERSIONS holds ``key=value`` lines (``snort3=``, ``libdaq=``,
    ``snort3_sha256=``, the apt pins); ``snort -V`` prints the banner with
    ``Version X``; ``--daq-list`` the statically linked DAQ modules.
    """
    info: dict[str, str] = {}
    daq_modules: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        match = re.search(r"\bVersion\s+(\S+)", line)
        if match:
            info.setdefault("snort3", match.group(1))
        elif re.fullmatch(r"\s*[a-z_0-9]+\(v\d+\):.*", line):
            daq_modules.append(line.split("(", 1)[0].strip())
        elif "=" in stripped and " " not in stripped.split("=", 1)[0]:
            key, _, value = stripped.partition("=")
            info.setdefault(f"pin-{key.strip()}", value.strip())
            # VERSIONS' own version pin doubles as the version fallback.
            if key.strip() == "snort3":
                info.setdefault("snort3", value.strip())
    if daq_modules:
        info["daq_modules"] = " ".join(daq_modules)
    return info


#: The generated minimal profile: only the inspectors the bench needs
#: (#86), on top of the shipped ``snort_defaults.lua`` variable tables.
#: ``stream_ip`` is needed too — the corpora carry IP fragments and every
#: other tool under test reassembles them, so a defragmenting minimal
#: keeps the accounting (and the measured work) comparable (#89).
_MINIMAL_LUA = """\
-- mmt-bench minimal Snort 3 config (#86).
-- Only the inspectors the bench needs — the stream framework with
-- stream_ip/stream_tcp/stream_udp for fragment reassembly and L4
-- session state and http_inspect for the web rules — over the shipped
-- snort_defaults.lua variable tables.

HOME_NET = 'any'
EXTERNAL_NET = 'any'

include 'snort_defaults.lua'

references = default_references
classifications = default_classifications

stream = { }
stream_ip = { }
stream_tcp = { }
stream_udp = { }
http_inspect = { }

-- the bench's rules detect the packet, not the reassembled PDU: without
-- detect_raw_tcp a payload-bearing SYN's data is queued for reassembly
-- before detection, and `flags:S; dsize:>0` can never qualify (the stock
-- profile fires anyway — through its file-data path).
search_engine = { detect_raw_tcp = true }

binder =
{
    { when = { proto = 'tcp', service = 'http' }, use = { type = 'http_inspect' } },
    { when = { proto = 'tcp', ports = '80 8080' }, use = { type = 'http_inspect' } },
}

"""


def _bench_block(rules_path: str | None) -> str:
    """The bench additions to either profile's ``snort.lua``.

    ``alert_json`` writes one JSON record per alert to the log dir;
    ``perf_monitor`` is enabled so its ``packets`` counter lands in the
    exit statistics beside ``daq``'s (#86); ``ips`` is re-issued with the
    staged rules' ``include`` when the ruleset enables detection — for
    ``recommended`` this replaces the stock ``ips`` table, so it keeps
    ``variables = default_variables`` verbatim.
    """
    ips_include = ""
    if rules_path is not None:
        ips_include = f',\n    include = "{rules_path}"'
    return f"""\
---------------------------------------------------------------------------
-- mmt-bench additions (#86): the alert file, the perf_monitor counter and
-- the staged rules.
---------------------------------------------------------------------------

alert_json =
{{
    file = true,
    fields = "{ALERT_FIELDS}",
}}

perf_monitor =
{{
    base = true,
}}

-- the shipped snort.lua names file_magic.rules relative to its own
-- install dir; the run's conf dir is {WORKDIR_MOUNT}, so re-point it at
-- the file inside the image (harmless when file_inspect stays unused).
file_inspect =
{{
    rules_file = '{IMAGE_LUA_DIR}/file_magic.rules'
}}

ips =
{{
    variables = default_variables{ips_include}
}}
"""


def _rules_index(staged: Sequence[str]) -> str:
    """The generated ``mbench.rules``: one ``include`` per staged file.

    ``staged`` holds each file's path relative to the workdir's
    ``rules/`` dir, so a directory ruleset's layout — and a rule file's
    own ``include`` directives — resolve under ``rules/`` exactly as they
    did under the ruleset's own root.
    """
    lines = (
        "# mmt-bench rules index: the staged rule set, one include per file (#86).\n",
        *(f"include {RULES_DIR}/{rel}\n" for rel in staged),
    )
    return "".join(lines)


@dataclass
class _Run:
    """The last ``run_offline``: where its outputs land.

    ``events`` maps each log marker kind (:data:`_LOG_MARKERS`) to the
    wall-clock second the line last arrived at the docker client.
    """

    workdir: Path
    log_path: Path
    alerts_path: Path
    container_name: str
    events: dict[str, float] = field(default_factory=dict)


class Snort3Adapter(Adapter):
    """Snort 3 (with libdaq) in a container, offline (#86).

    ``image`` is an :class:`ImageRef` or a reference string; a string must be
    digest-pinned (``name@sha256:...``) or resolvable by the daemon to the
    image's sha256 id — a bare tag with no daemon behind is refused, so the
    tools record always proves which image ran. ``docker`` is the docker CLI;
    tests inject a fake.
    """

    def __init__(
        self, image: ImageRef | str = DEFAULT_IMAGE, *, docker: Docker | None = None
    ) -> None:
        self.docker: Docker = docker if docker is not None else CliDocker()
        self._image = image if isinstance(image, ImageRef) else parse_image_ref(image, self.docker)
        self._prepared: dict[str, Json] | None = None
        self._run: _Run | None = None
        self._stock_lua: dict[str, str] | None = None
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
    ) -> Snort3Adapter:
        """Build the snort3 image and return an adapter on it, pinned by its sha256 id."""
        docker = docker if docker is not None else CliDocker()
        built = docker.run(["build", "-t", tag, str(context)], timeout=3600)
        if built.returncode != 0:
            raise RuntimeError(
                "docker build of the snort3 image failed:\n"
                + built.stdout.decode("utf-8", "replace")[-2000:]
            )
        return cls(parse_image_ref(tag, docker), docker=docker)

    @property
    def name(self) -> str:
        return "snort3"

    def _run_image(self) -> str:
        """The reference ``docker run`` must start.

        A ``name@sha256:`` ref already pins the image. A tag the daemon
        resolved to an image id runs by that id instead, so a retag
        between the resolve and the run cannot start a different image
        than the one the record pins.
        """
        return self._image.ref if "@" in self._image.ref else self._image.digest

    # -- lifecycle --------------------------------------------------------------

    def _stock(self, name: str) -> str:
        """One shipped lua file's text, fetched out of the image once.

        The ``recommended`` profile is the image's own ``snort.lua`` — the
        recorded config must hold the bytes the pinned image actually
        ships, so ``prepare`` cats them out of the image rather than
        trusting a copy in the repo (which could drift from the pin).
        """
        if self._stock_lua is None:
            self._stock_lua = {}
        if name not in self._stock_lua:
            proc = self.docker.run(
                [
                    "run",
                    "--rm",
                    "--name",
                    _container_name("lua"),
                    "--network",
                    "none",
                    self._run_image(),
                    "cat",
                    f"{IMAGE_LUA_DIR}/{name}",
                ],
                timeout=120,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"the image has no {name} under {IMAGE_LUA_DIR} (rc={proc.returncode})"
                )
            self._stock_lua[name] = proc.stdout.decode("utf-8")
        return self._stock_lua[name]

    def prepare(self, ruleset: Ruleset, config_profile: str, workdir: Path) -> list[Path]:
        """Write ``snort.lua`` for ``config_profile`` and stage the rules.

        ``recommended`` writes the image's shipped ``snort.lua`` plus the
        bench block, ``minimal`` a generated config with only the bench's
        inspectors; both write the shipped ``snort_defaults.lua`` beside
        it (the stock ``include 'snort_defaults.lua'`` resolves beside the
        entry config) and stage the ruleset's ``.rules`` files under
        ``<workdir>/rules/`` behind the generated ``mbench.rules`` index —
        the ``ips.include`` path, so a staged file's own ``include``
        directives still resolve under ``rules/``.
        """
        if config_profile not in PROFILES:
            raise ValueError(
                f"unknown config profile: {config_profile!r} "
                f"(expected one of {PROFILES}; CONFIG_PROFILES is {CONFIG_PROFILES})"
            )
        rules_provenance = self.check_ruleset_provenance(ruleset)
        workdir = workdir.resolve()
        workdir.mkdir(parents=True, exist_ok=True)
        rules_dir = workdir / RULES_DIR
        rules_dir.mkdir(exist_ok=True)
        staged = self._stage_rules(ruleset, rules_dir)
        # ``alerts()`` names the rule's protocol — seed the map now; a later
        # ``rule_inventory`` refreshes it.
        self.rule_inventory(ruleset)
        if not staged and not ruleset.allow_empty:
            raise FileNotFoundError(
                f"ruleset {ruleset.id}: no .rules file found under {ruleset.path}"
            )
        index = workdir / RULES_INDEX
        index.write_text(
            _rules_index([p.relative_to(rules_dir).as_posix() for p in staged]),
            encoding="utf-8",
        )
        defaults = workdir / DEFAULTS_NAME
        defaults.write_text(self._stock(DEFAULTS_NAME), encoding="utf-8")
        rules_path = f"{WORKDIR_MOUNT}/{RULES_INDEX}" if (ruleset.security and staged) else None
        conf = workdir / CONF_NAME
        if config_profile == "recommended":
            text = self._stock(CONF_NAME)
            if not text.endswith("\n"):
                text += "\n"
            conf.write_text(text + _bench_block(rules_path), encoding="utf-8")
        else:
            conf.write_text(_MINIMAL_LUA + _bench_block(rules_path), encoding="utf-8")
        self._prepared = {
            "ruleset": ruleset,
            "profile": config_profile,
            "workdir": workdir,
            "conf": conf,
            "defaults": defaults,
            "index": index,
            "rules_dir": rules_dir,
            "provenance": rules_provenance,
        }
        return [conf, defaults, index]

    @staticmethod
    def _stage_rules(ruleset: Ruleset, rules_dir: Path) -> list[Path]:
        """Copy the ruleset's ``.rules`` files into ``rules_dir``; returns the copies.

        ``rule_files`` is the ``.so``-set mechanism of the mmt-probe path
        and does not apply to text rules — a snort3 def using it is
        refused. A directory ruleset's files keep their relative layout
        under ``rules_dir``, so a rule file's own ``include`` directives
        resolve exactly as under the ruleset's root.
        """
        if ruleset.rule_files is not None:
            raise InvalidValue(
                f"ruleset {ruleset.id}: rule_files names .so files; "
                "snort3 stages whole .rules files or directories"
            )
        staged = []
        for src in _rules_files(ruleset):
            # A directory ruleset keeps its layout under ``rules/``, so its
            # files' own ``include`` directives resolve as before.
            rel = src.relative_to(ruleset.path) if ruleset.path.is_dir() else Path(src.name)
            dst = rules_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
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
        """Run Snort on ``pcap``; alerts land in ``<workdir>/alert_json.txt``.

        ``threads`` is the campaign's thread count, mapped to snort's
        ``-z`` (``--max-packet-threads``): snort's minimum is one packet
        thread, so the mmt-probe ``0`` (capture thread does the work) maps
        to ``-z 1`` — the t1 cell. ``cpuset`` pins the container's cores
        (``--cpuset-cpus``); ``cgroup_parent`` places the container under
        that cgroup (#75). The pcap is mounted read-only; the workdir is
        the only read-write mount.
        """
        prepared = self._require_prepared()
        workdir = prepared["workdir"]
        pcap = Path(pcap)
        if not pcap.is_file():
            raise FileNotFoundError(f"pcap: no such file: {pcap}")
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
            # Reading a pcap needs no privilege; as the invoking uid the
            # outputs stay host-owned — a root-run snort would write the
            # alert file 0600 root and the host could not read it (the
            # extract-rules.sh convention is the same).
            "--user",
            f"{os.getuid()}:{os.getgid()}",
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
            self._run_image(),
            "snort",
            "-c",
            f"{WORKDIR_MOUNT}/{CONF_NAME}",
            "-r",
            f"{PCAP_MOUNT}/{pcap.name}",
            "-l",
            WORKDIR_MOUNT,
            "-z",
            str(max(1, threads)),
        ]
        log_path = workdir / LOG_NAME
        log = log_path.open("wb")
        try:
            proc = self.docker.spawn(argv, log)
        except Exception:
            log.close()
            raise
        self._run = _Run(workdir, log_path, workdir / ALERTS_NAME, name)
        tap = None
        stream = getattr(proc, "stdout", None)
        if stream is not None:
            tap = _LogTap.start(stream, log)
        return _Container(
            proc, self.docker, name, log, tap, self._run, cid_path, _cgroup_parent=cgroup_parent
        )

    def run_online(self, iface: str, threads: int, cpuset: Sequence[int]) -> ProcessHandle:
        raise NotImplementedError("snort3 online mode is not implemented yet (P4)")

    def container_limits(
        self, cpuset: Sequence[int], *, cgroup_parent: str | None = None
    ) -> dict[str, Json]:
        """The run container's cgroup limits, read inside a scratch container.

        ``docker run`` gives the container a private cgroup namespace on
        cgroup v2 hosts, so ``/sys/fs/cgroup/*`` inside it is the run's own
        cgroup: this records what the run actually gets (the daemon's
        effective cpuset, not only the requested one). The scratch container
        is ``mbench-``-named and ``--rm``, like every container the adapter
        starts, and takes the run's ``cgroup_parent`` too (#75).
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

    def counters(self) -> Counters:
        """Packets, bytes and drops from the exit statistics.

        ``packets`` is the ``daq`` group's ``analyzed`` — the packets the
        tool itself processed (#86); ``bytes`` its ``rx_bytes`` — the
        bytes the daq delivered (the pcap's ``incl_len`` sum). ``drops``
        is ``None`` when the dump did not print a ``dropped`` counter —
        snort omits zero counters, so a clean run reports no drop counter
        rather than a ``0`` the tool did not say (review B2). ``extra``
        carries the other daq pegs, the ``codec`` decode counts — its
        ``total`` is the harness's ``report_packets`` cross-check — the
        ``detection``/``ips_actions`` alert counts, the ``perf_monitor``
        packet counter the config enables (#86), the ``stream`` flow
        count, the ``stream_ip`` fragment pegs, the ``timing`` rates, the
        exit state from the log markers, and ``processing_s`` — the
        ``timing`` group's ``seconds``, the interval Snort itself bounds
        between init-done and shutdown.
        """
        run = self._require_run()
        try:
            text = run.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise RuntimeError(f"the snort log cannot be read: {exc}") from None
        groups = _stat_lines(text)
        daq = groups.get("daq", {})
        packets = _count(daq, "analyzed")
        if packets is None:
            raise RuntimeError(
                "no daq analyzed counter in the exit statistics: the run "
                f"produced no stats (the snort log is {run.log_path})"
            )
        received = _count(daq, "received")
        rx_bytes = _count(daq, "rx_bytes")
        dropped = _count(daq, "dropped")
        codec = groups.get("codec", {})
        codec_total = _count(codec, "total")
        detection = groups.get("detection", {})
        ips_actions = groups.get("ips_actions", {})
        perf = groups.get("perf_monitor", {})
        stream = groups.get("stream", {})
        stream_ip = groups.get("stream_ip", {})
        ip_frags = _count(stream_ip, "total_frags")
        timing = groups.get("timing", {})
        exit_state, exit_detail = self._exit_state(text)
        extra: dict[str, Json] = {
            "daq_received": received if received is not None else 0,
            "rx_bytes": rx_bytes if rx_bytes is not None else 0,
            "pcaps": _count(daq, "pcaps"),
            "filtered": _count(daq, "filtered"),
            "outstanding": _count(daq, "outstanding"),
            "idle": _count(daq, "idle"),
            "codec_total": codec_total,
            # The decode layer's wire-record count — the independent
            # cross-check the harness compares to ``packets`` (B2).
            # ``codec.total`` counts decode events, not wire records: a
            # fragment frame is decoded like any other, and a datagram
            # the defragmenter completes is injected back and decoded
            # once more. Subtracting the wire fragments leaves one count
            # per non-fragment frame plus one per reassembled datagram —
            # the same accounting the corpus declares.
            "report_packets": None if codec_total is None else codec_total - (ip_frags or 0),
            "stream_ip_frags": ip_frags,
            "stream_ip_reassembled": _count(stream_ip, "reassembled"),
            "detection_analyzed": _count(detection, "analyzed"),
            "detection_alerts": _count(detection, "total_alerts"),
            "ips_alert": _count(ips_actions, "alert"),
            # perf_monitor's packet peg — counts injected rebuilt packets
            # too, so a tcp-reassembling run reports more than the wire.
            "perf_monitor_packets": _count(perf, "packets"),
            "stream_flows": _count(stream, "flows"),
            "pkts_sec": _count(timing, "pkts/sec"),
            "mbits_sec": _count(timing, "Mbits/sec"),
            "exit_state": exit_state,
            "abnormal_exit": exit_state != "clean",
            "processing_s": self._processing_s(timing),
        }
        if exit_detail:
            extra["exit_detail"] = exit_detail
        drops: int | None
        if dropped is not None:
            drops = dropped
        else:
            drops = None
            extra["drops_reason"] = (
                "no dropped counter in the exit statistics: snort omits "
                "zero counters, so none was reported"
            )
        return Counters(packets=packets, bytes=rx_bytes or 0, drops=drops, extra=extra)

    def _exit_state(self, text: str) -> tuple[str, str]:
        """``(state, detail)``: how the run ended, from the log's own markers.

        ``clean`` needs the shutdown banner (``Snort exiting``) *and* the
        exit statistics (the ``timing`` block's ``seconds`` line): stats
        without the banner is a truncated exit, the banner without stats
        an aborted one; ``abnormal`` a fatal-error or crash line,
        ``incomplete`` neither (a truncated log — e.g. the tap died with a
        killed client).
        """
        fatal_line = ""
        clean = timing = False
        for raw in text.splitlines():
            for kind, marker in _LOG_MARKERS:
                if not marker.search(raw.encode()):
                    continue
                if kind == "fatal":
                    fatal_line = raw.strip()
                elif kind == "clean_exit":
                    clean = True
                elif kind == "timing":
                    timing = True
        if fatal_line:
            return "abnormal", fatal_line
        if clean and timing:
            return "clean", ""
        return "incomplete", "no clean-exit marker in the snort log"

    def _processing_s(self, timing: Mapping[str, str]) -> float | None:
        """The run's processing interval, on the tool's own evidence (B3).

        The ``timing`` group's ``seconds`` — ``TimeStop() - TimeStart()``,
        the interval snort bounds between the end of init and the start of
        shutdown (src/utils/stats.cc). ``None`` when the exit statistics
        never printed it — the harness then falls back to wall time and
        labels the pass so.
        """
        raw = timing.get("seconds")
        if raw is None:
            return None
        try:
            seconds = float(raw)
        except ValueError:
            return None
        return seconds if seconds > 0 else None

    def alerts(self) -> list[Alert]:
        """The run's ``alert_json`` records, normalised."""
        run = self._require_run()
        out: list[Alert] = []
        try:
            text = run.alerts_path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            # A run with no alerts may never create the file: no alerts.
            return out
        except OSError as exc:
            raise RuntimeError(f"the alert file cannot be read: {exc}") from None
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, Mapping):
                continue
            alert = _alert(record, self._rule_protos)
            if alert is not None:
                out.append(alert)
        return out

    # -- rules ------------------------------------------------------------------

    def rule_inventory(self, ruleset: Ruleset) -> list[RuleInfo]:
        """The rules of ``ruleset``: parsed from the ``.rules`` text.

        A snort rule set is text — the inventory needs no container, only
        the staged files' contents (``gid:sid:rev``, ``classtype``, the
        header protocol and ``service``, and the state mechanisms for
        ``rule_class``). Also refreshes ``_rule_protos`` — ``alerts()``
        names the rule's protocol, not the packet's.
        """
        rules = _rule_inventory(ruleset)
        self._rule_protos.update({r.id: r.protocols for r in rules})
        return rules

    # -- the tools record ---------------------------------------------------------

    def version(self) -> str | sut.Marker:
        info = self._versions_info()
        if isinstance(info, dict):
            version = info.get("snort3")
            if version:
                return version.split(" ", 1)[0]
            return sut.unavailable("error", "no Version in snort -V")
        return info

    @property
    def image(self) -> ImageRef | sut.Marker:
        return self._image

    def _versions_info(self) -> dict[str, str] | sut.Marker:
        """The ``versions`` output, cached: VERSIONS pins, ``snort -V``,
        ``--daq-list``."""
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
                "versions",
            ],
            timeout=120,
        )
        if proc.returncode != 0:
            self._versions = sut.unavailable(
                "error", f"`versions` in the snort3 image failed (rc={proc.returncode})"
            )
            return self._versions
        self._versions = _parse_versions(proc.stdout.decode("utf-8", "replace"))
        return self._versions

    def tools_record(self) -> dict[str, Json]:
        """The tools-under-test record of the prepared run (plan §B4).

        Take it while the run's workdir still exists: ``config_record``
        re-reads the generated ``snort.lua`` and its companions.
        """
        prepared = self._require_prepared()
        ruleset = prepared["ruleset"]
        info = self._versions_info()
        strings: dict[str, Json] = dict(info) if isinstance(info, dict) else {}
        modules = {
            f"daq_module_{m.strip().lower()}": True
            for m in strings.get("daq_modules", "").split()
            if m.strip()
        }
        return {
            "name": self.name,
            "version": self.version(),
            "image": self._image.to_dict() if isinstance(self._image, ImageRef) else self._image,
            "version_strings": strings if strings else info,
            "build_flags": modules
            if modules
            else sut.unavailable("error", "no DAQ module list in the snort3 image"),
            "ruleset": {
                "id": ruleset.id,
                "sha256": ruleset.sha256(),
                "provenance": prepared["provenance"],
            },
            "config": config_record(
                [prepared["conf"], prepared["defaults"], prepared["index"]],
                prepared["workdir"],
            ),
        }
