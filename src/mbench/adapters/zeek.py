"""The Zeek adapter (plan §B3), offline mode (#87).

The tool under test is Zeek (``zeek/zeek``, BSD-3-Clause), running in the
image built by ``tools/docker/zeek/`` — the official multi-arch image,
pinned by manifest digest on the LTS line.

- :meth:`ZeekAdapter.prepare` writes ``mbench-prelude.zeek`` — the run's
  fixed instrumentation (below) — and stages the ruleset's ``.zeek``
  scripts under the run's workdir;
- :meth:`ZeekAdapter.run_offline` starts ``docker run --rm`` with an
  ``mbench-`` prefixed name, ``--network none``, the workdir mounted
  read-write at ``/data`` (Zeek's cwd: its logs land beside the scripts)
  and the pcap read-only;
- :meth:`ZeekAdapter.counters` reads ``mbench.log`` — the prelude's own
  one-row log stream: at ``zeek_done`` it writes ``get_net_stats()``, which
  is the *exact* processed-packet count. ``stats.log`` (``misc/stats``)
  cannot be the source: its last record is written before the pcap's tail
  packet's counter lands — on a 20000-packet capture it reports 19999.
  ``stats.log`` is still parsed as corroborating evidence into ``extra``;
- :meth:`ZeekAdapter.alerts` turns ``notice.log`` rows into normalised
  :class:`Alert`\\ s: ``note`` is the rule id, ``src``/``dst``/``proto``
  the endpoints (a notice with no endpoints is operational, not a
  detection, and is not an alert);
- :meth:`ZeekAdapter.run_online` waits for P4.

Two profiles (:data:`PROFILES`): ``recommended`` runs Zeek's
default site policy — ``zeek -r <pcap> local`` (the container's
``local.zeek``: base scripts plus the standard ``misc/stats`` and
``misc/capture-loss`` logging); ``minimal`` runs *bare* — ``zeek -b``, which
skips the whole ``base/`` tree so only the prelude's logging/notice/stats
frameworks and the layer's scripts work. A ruleset with ``security:
false`` loads no scripts at all (R0); an ``allow_empty`` one loads an
empty set (R0b) — both still run the prelude, so the packet count and the
notice stream stay comparable. One Zeek process is one thread (``t1``):
``threads > 1`` is refused, the cluster mode is out of scope. The docker
plumbing (``Docker``/``CliDocker``, ``parse_image_ref``, ``_Container``,
``_LogTap``) is the mmt-probe adapter's, shared inside the package.
"""

from __future__ import annotations

import contextlib
import json
import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from mbench import sut
from mbench.adapters.base import (
    CONFIG_PROFILES,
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
    parse_image_ref,
)

#: Every container this adapter starts is named with this prefix, so a bench
#: run can never touch the production ``mmt-*`` containers.
CONTAINER_PREFIX = "mbench-"

#: The image the adapter uses by default; built by tools/docker/zeek/.
DEFAULT_IMAGE = "mmt-bench/zeek:local"

#: The build context of the zeek image, relative to the repo root
#: (src/mbench/adapters/zeek.py -> parents[3] is the repo root).
BUILD_CONTEXT = Path(__file__).resolve().parents[3] / "tools" / "docker" / "zeek"

#: Inside the container: where the workdir and the pcap go.
WORKDIR_MOUNT = "/data"
PCAP_MOUNT = "/pcap"

#: The workdir names the run produces: the generated prelude, the staged
#: ruleset's scripts, the docker client's captured stdout+stderr, and the
#: Zeek logs the adapter reads back.
PRELUDE_NAME = "mbench-prelude.zeek"
SCRIPTS_DIR = "zeek-scripts"
LOG_NAME = "zeek.log"
BENCH_LOG = "mbench.log"
NOTICE_LOG = "notice.log"
STATS_LOG = "stats.log"

#: The profile's command line, minus the pcap and the scripts:
#: ``recommended`` is the default site policy (``local`` — base scripts and
#: the standard logging), ``minimal`` is bare mode (``-b``, only the prelude's
#: frameworks). Both pass ``-D`` (deterministic seeds, so a repeated pass on
#: one pcap is bit-identical) and ``-Q`` (the execution-time summary on
#: stderr — its ``processing`` field is the tool's own interval bound).
_PROFILE_ARGS: dict[str, tuple[str, ...]] = {
    "recommended": ("local",),
    "minimal": (),
}

#: The zeek adapter's config profiles: the subset of
#: :data:`~mbench.adapters.base.CONFIG_PROFILES` it implements.
PROFILES = tuple(_PROFILE_ARGS)
assert set(PROFILES) <= set(CONFIG_PROFILES)

#: ``zeek -Q``'s summary, on stderr: ``# total time T, processing P``.
_PROCESSING = re.compile(r"#\s*total\s+time\s+[\d.]+\s*,\s*processing\s+([\d.]+)")

#: ``zeek --version``: ``zeek version 9.0.2``.
_VERSION = re.compile(r"zeek\s+version\s+(\S+)")

#: A ``zeek -N`` plugin line: ``Zeek::DNS - DNS analyzer (built-in)``.
_PLUGIN = re.compile(r"^(\S+)\s+-\s+(.*)$")

#: Lifecycle events: they name no protocol, so they do not count toward a
#: rule's protocol list (everything else is <proto>_<detail> — http_request,
#: tcp_packet — or a packet-level handler: new_packet/raw_packet -> ip).
_LIFECYCLE_EVENTS = frozenset({"zeek_init", "zeek_done", "net_done", "net_stats_update"})
_PACKET_EVENTS = frozenset({"new_packet", "raw_packet", "packet"})

_EVENT_HANDLER = re.compile(r"\bevent\s+([A-Za-z_]\w*)\s*\(")
_MODULE = re.compile(r"^\s*module\s+([A-Za-z_]\w*)\s*;")
_NOTICE_TYPES = re.compile(r"redef\s+enum\s+Notice::Type\s*\+=\s*\{([^}]*)\}", re.S)
_IDENT = re.compile(r"[A-Za-z_]\w*")


def _container_name(purpose: str) -> str:
    return f"{CONTAINER_PREFIX}zeek-{purpose}-{secrets.token_hex(4)}"


def render_prelude(profile: str) -> str:
    """The ``mbench-prelude.zeek`` text of a config profile.

    One prelude serves both profiles: under bare mode it is what loads the
    logging, notice and stats frameworks; under the default policy they are
    already loaded (``@load`` is idempotent) and the site ``local`` adds the
    rest. ``zeek -b`` must not appear here — it is a command-line flag.
    """
    if profile not in PROFILES:
        raise ValueError(f"unknown config profile: {profile!r} (expected one of {PROFILES})")
    return _PRELUDE.format(profile=profile)


_PRELUDE = """\
# mbench zeek prelude ({profile} profile), generated by adapters/zeek.py (#87).
# The run's fixed instrumentation: the notice and stats streams, and the
# Mbench counter — the B2 gate's *exact* processed-packet count, written at
# zeek_done from get_net_stats() (stats.log's last record lags the pcap's
# tail by one packet). No per-packet event is used for it.
@load base/frameworks/logging
@load base/frameworks/notice
@load misc/stats

module Mbench;

export {{
    redef enum Log::ID += {{ LOG }};
    type BenchStats: record {{
        pkts_recvd: count &log;
        pkts_dropped: count &log;
        pkts_link: count &log;
        bytes_recvd: count &log;
    }};
}}

event zeek_init() {{
    Log::create_stream(Mbench::LOG, [$columns=BenchStats, $path="mbench"]);
}}

event zeek_done() {{
    local ns = get_net_stats();
    Log::write(Mbench::LOG, [$pkts_recvd=ns$pkts_recvd,
        $pkts_dropped=ns$pkts_dropped, $pkts_link=ns$pkts_link,
        $bytes_recvd=ns$bytes_recvd]);
}}
"""


def read_zeek_log(path: Path) -> tuple[list[str], list[dict[str, str | None]]]:
    """One Zeek ASCII log: ``(field names, rows)``.

    The ``#fields`` header names the columns; each data row maps to them.
    The separator comes from ``#separator`` (``\\x09`` by default);
    ``#unset_field`` (``-``) maps to ``None`` and ``#empty_field``
    (``(empty)``) to ``""``. A missing or header-less file raises
    :class:`InvalidValue` — the run record should fail loudly, not guess.
    """
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise InvalidValue(f"{path}: unreadable: {exc}") from None
    separator, unset_field, empty_field = "\t", "-", "(empty)"
    fields: list[str] | None = None
    rows: list[dict[str, str | None]] = []
    for line in lines:
        if line.startswith("#separator"):
            sep = line.split(None, 1)[1] if len(line.split(None, 1)) > 1 else r"\x09"
            separator = bytes(sep.strip(), "utf-8").decode("unicode_escape")
        elif line.startswith("#set_separator"):
            pass  # only multi-value fields use it; none of ours do
        elif line.startswith("#empty_field"):
            empty_field = line.split(None, 1)[1].strip()
        elif line.startswith("#unset_field"):
            unset_field = line.split(None, 1)[1].strip()
        elif line.startswith("#fields"):
            fields = line.split(separator)[1:]
        elif line.startswith("#"):
            continue
        elif line.strip():
            if fields is None:
                raise InvalidValue(f"{path}: a data row before #fields")
            cells = line.split(separator)
            if len(cells) != len(fields):
                raise InvalidValue(
                    f"{path}: a row has {len(cells)} fields, #fields names {len(fields)}"
                )
            rows.append(
                {
                    name: (None if cell == unset_field else "" if cell == empty_field else cell)
                    for name, cell in zip(fields, cells, strict=True)
                }
            )
    if fields is None:
        raise InvalidValue(f"{path}: no #fields header — not a Zeek ASCII log")
    return fields, rows


def _script_files(ruleset: Ruleset) -> list[Path]:
    """The ruleset's ``.zeek`` scripts, in run order (sorted)."""
    path = ruleset.path
    if ruleset.rule_files is not None:
        raise InvalidValue(
            f"ruleset {ruleset.id}: rule_files names .so files — an mmt-probe "
            "concept; a zeek ruleset stages its .zeek scripts whole"
        )
    if path.is_file():
        if path.suffix != ".zeek":
            raise InvalidValue(f"ruleset {ruleset.id}: {path.name} is not a .zeek script file")
        return [path]
    if path.is_dir():
        return sorted(path.glob("*.zeek"))
    raise FileNotFoundError(f"ruleset {ruleset.id}: no such file or directory: {path}")


def _script_inventory(text: str, script: str) -> list[RuleInfo]:
    """The rules one ``.zeek`` script declares: its ``Notice::Type``s.

    A script's detection ids are the notice types it adds to
    ``Notice::Type``, qualified by its ``module`` when it sets one. Its
    protocols come from the event handlers it defines — ``tcp_packet`` is
    ``tcp``, ``http_request`` is ``http``, ``new_packet``/``raw_packet`` are
    packet-level ``ip``; lifecycle events name none. Notices raised under a
    type the script does not declare (an existing ``Scan::`` type, say) are
    not visible statically — a documented limit, never a guess.
    """
    module = ""
    events: list[str] = []
    types: list[str] = []
    for line in text.splitlines():
        found = _MODULE.match(line)
        if found:
            module = found.group(1)
    for match in _NOTICE_TYPES.finditer(text):
        types += _IDENT.findall(match.group(1))
    for match in _EVENT_HANDLER.finditer(text):
        events.append(match.group(1))
    protos = []
    for name in events:
        if name in _LIFECYCLE_EVENTS:
            continue
        proto = "ip" if name in _PACKET_EVENTS else name.split("_", 1)[0]
        protos.append(proto)
    protos = list(dict.fromkeys(protos))
    return [
        RuleInfo(
            id=f"{module}::{name}" if module else name,
            category="notice",
            layer=_layer(protos),
            protocols=tuple(protos),
            stateful=None,
            events=max(len(events), 1),
            description=script,
        )
        for name in types
    ]


@dataclass
class _Run:
    """The last ``run_offline``: where its outputs land."""

    workdir: Path
    log_path: Path
    container_name: str
    events: dict[str, float] = field(default_factory=dict)


class ZeekAdapter(Adapter):
    """Zeek in a container, offline (#87).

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
        #: rule id → the rule's protocols, for the alerts' ``proto``.
        self._rule_protos: dict[str, tuple[str, ...]] = {}
        self._image = image if isinstance(image, ImageRef) else parse_image_ref(image, self.docker)
        self._prepared: dict[str, Json] | None = None
        self._run: _Run | None = None
        self._versions: dict[str, Json] | sut.Marker | None = None

    @classmethod
    def build(
        cls,
        tag: str = DEFAULT_IMAGE,
        *,
        context: Path = BUILD_CONTEXT,
        docker: Docker | None = None,
    ) -> ZeekAdapter:
        """Build the zeek image and return an adapter on it, pinned by its sha256 id."""
        docker = docker if docker is not None else CliDocker()
        built = docker.run(["build", "-t", tag, str(context)], timeout=600)
        if built.returncode != 0:
            raise RuntimeError(
                "docker build of the zeek image failed:\n"
                + built.stdout.decode("utf-8", "replace")[-2000:]
            )
        return cls(parse_image_ref(tag, docker), docker=docker)

    @property
    def name(self) -> str:
        return "zeek"

    def _run_image(self) -> str:
        """The reference ``docker run`` must start (see mmt_probe)."""
        return self._image.ref if "@" in self._image.ref else self._image.digest

    # -- lifecycle --------------------------------------------------------------

    def prepare(self, ruleset: Ruleset, config_profile: str, workdir: Path) -> list[Path]:
        """Write ``mbench-prelude.zeek`` and stage the ruleset's ``.zeek`` scripts.

        The scripts are staged under ``workdir/zeek-scripts/`` and returned
        after the prelude, in the order Zeek loads them — ``config_record``
        then embeds them whole, so the SUT shows the detection content, not
        only its digest.
        """
        if config_profile not in PROFILES:
            raise ValueError(
                f"unknown config profile: {config_profile!r} (expected one of {PROFILES})"
            )
        workdir.mkdir(parents=True, exist_ok=True)
        sources = _script_files(ruleset)
        # ``alerts()`` names the rule's protocol — seed the map now; a later
        # ``rule_inventory`` refreshes it.
        self.rule_inventory(ruleset)
        scripts_dir = workdir / SCRIPTS_DIR
        scripts_dir.mkdir(exist_ok=True)
        staged: list[Path] = []
        # ``security`` is the tool's "engine on": false stages and loads
        # nothing (R0) — the prelude still runs, so the pass keeps its
        # packet counter and its (empty) notice stream.
        if ruleset.security:
            for src in sources:
                dst = scripts_dir / src.name
                dst.write_bytes(src.read_bytes())
                staged.append(dst)
            if not staged and not ruleset.allow_empty:
                raise FileNotFoundError(
                    f"ruleset {ruleset.id}: no .zeek script found under {ruleset.path}"
                )
        prelude = workdir / PRELUDE_NAME
        prelude.write_text(render_prelude(config_profile), encoding="utf-8")
        files = [prelude, *staged]
        self._prepared = {
            "ruleset": ruleset,
            "profile": config_profile,
            "workdir": workdir,
            "prelude": prelude,
            "scripts": staged,
            "files": files,
        }
        return files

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
        """Run ``zeek -r`` on ``pcap``; Zeek's logs land in ``<workdir>``.

        ``threads``: one Zeek process is one thread (``t1``) — a value above
        1 is refused, the cluster mode is out of scope (#87). ``cpuset``
        pins the container's cores (``--cpuset-cpus``); ``cgroup_parent``
        places the container under that cgroup (#75).
        """
        if threads > 1:
            raise NotImplementedError(
                "one Zeek process is one thread (t1); the cluster mode is "
                f"out of scope (#87), got threads={threads}"
            )
        prepared = self._require_prepared()
        workdir = prepared["workdir"]
        pcap = Path(pcap)
        if not pcap.is_file():
            raise FileNotFoundError(f"pcap: no such file: {pcap}")
        name = _container_name("run")
        cid_path = workdir / "container.id"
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
            WORKDIR_MOUNT,
        ]
        if cpuset:
            argv += ["--cpuset-cpus", sut.format_cpulist(cpuset)]
        if cgroup_parent:
            argv += ["--cgroup-parent", cgroup_parent]
        argv += [
            "-v",
            f"{Path(workdir).resolve()}:{WORKDIR_MOUNT}",
            "-v",
            f"{pcap.resolve()}:{PCAP_MOUNT}/{pcap.name}:ro",
            self._run_image(),
            "zeek",
        ]
        profile = prepared["profile"]
        if profile == "minimal":
            argv.append("-b")  # bare mode: skip the whole base/ tree
        argv += ["-D", "-Q", "-r", f"{PCAP_MOUNT}/{pcap.name}"]
        argv += _PROFILE_ARGS[profile]
        argv.append(f"{WORKDIR_MOUNT}/{PRELUDE_NAME}")
        argv += [f"{WORKDIR_MOUNT}/{SCRIPTS_DIR}/{s.name}" for s in prepared["scripts"]]
        log_path = workdir / LOG_NAME
        log = log_path.open("wb")
        try:
            proc = self.docker.spawn(argv, log)
        except Exception:
            log.close()
            raise
        self._run = _Run(workdir, log_path, name)
        tap = None
        stream = getattr(proc, "stdout", None)
        if stream is not None:
            tap = _LogTap.start(stream, log)
        return _Container(
            proc, self.docker, name, log, tap, None, cid_path, _cgroup_parent=cgroup_parent
        )

    def run_online(self, iface: str, threads: int, cpuset: Sequence[int]) -> ProcessHandle:
        raise NotImplementedError("zeek online mode is not implemented yet (P4)")

    def container_limits(
        self, cpuset: Sequence[int], *, cgroup_parent: str | None = None
    ) -> dict[str, Json]:
        """The run container's cgroup limits, read inside a scratch container
        (see mmt_probe: the cgroup namespace shows what the run got)."""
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
        """Packets, bytes and drops from the prelude's ``mbench.log`` row.

        ``mbench.log``'s row is ``get_net_stats()`` at ``zeek_done`` — the
        exact processed-packet count (the B2 gate); ``stats.log``'s final
        record, one packet short at the pcap's tail, is kept in ``extra``
        as corroboration (``stats_pkts_proc``), not used as the source.
        ``processing_s`` is ``zeek -Q``'s ``processing`` field — the tool's
        own packet-loop interval. ``exit_state`` is ``clean`` when the row
        exists at all: ``zeek_done`` runs only on a normal shutdown.
        """
        run = self._require_run()
        bench = run.workdir / BENCH_LOG
        if not bench.is_file():
            raise RuntimeError(
                f"zeek wrote no {BENCH_LOG} under {run.workdir}: the run "
                f"produced no counter (the tool's log is {run.log_path})"
            )
        _, rows = read_zeek_log(bench)
        if not rows:
            raise RuntimeError(
                f"zeek's {BENCH_LOG} holds no row under {run.workdir}: the "
                "run did not reach zeek_done (the tool's log is "
                f"{run.log_path})"
            )
        stats = rows[-1]
        missing = [
            k
            for k in ("pkts_recvd", "pkts_dropped", "pkts_link", "bytes_recvd")
            if stats.get(k) is None
        ]
        if missing:
            raise RuntimeError(
                f"zeek's {BENCH_LOG} row lacks {', '.join(missing)} — the "
                "prelude's BenchStats record writes them all; the file is not "
                f"this run's counter (the tool's log is {run.log_path})"
            )
        packets, nbytes, drops = (
            int(stats["pkts_recvd"] or 0),
            int(stats["bytes_recvd"] or 0),
            int(stats["pkts_dropped"] or 0),
        )
        extra: dict[str, Json] = {
            "pkts_link": int(stats.get("pkts_link") or 0),
            "exit_state": "clean",
            "abnormal_exit": False,
        }
        stats_log = run.workdir / STATS_LOG
        if stats_log.is_file():
            srows: list[dict[str, str | None]] = []
            with contextlib.suppress(InvalidValue):
                _, srows = read_zeek_log(stats_log)
            if srows:
                last = srows[-1]
                extra["stats_pkts_proc"] = int(last.get("pkts_proc") or 0)
                extra["stats_rows"] = len(srows)
        weird_log = run.workdir / "weird.log"
        if weird_log.is_file():
            with contextlib.suppress(InvalidValue):
                extra["weird_count"] = len(read_zeek_log(weird_log)[1])
        processing = self._processing_s()
        if processing is not None:
            extra["processing_s"] = processing
        return Counters(packets=packets, bytes=nbytes, drops=drops, extra=extra)

    def _processing_s(self) -> float | None:
        """``zeek -Q``'s ``processing`` seconds — the tool's own interval."""
        try:
            text = self._require_run().log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        found = _PROCESSING.findall(text)
        return float(found[-1]) if found else None

    def alerts(self) -> list[Alert]:
        """The run's ``notice.log`` rows, normalised.

        ``note`` is the alert's rule id (the Zeek ``Notice::Type``) and its
        category; ``src``/``dst`` come from the notice's own ``src``/``dst``,
        falling back to the connection's ``id.orig_h``/``id.resp_h``;
        ``proto`` from the ``proto`` column, ``ip`` when unset. A notice
        carrying no endpoint at all (``PacketFilter::Dropped_Packets`` and
        friends) is an operational message, not a detection: it is skipped.
        """
        run = self._require_run()
        notice = run.workdir / NOTICE_LOG
        if not notice.is_file():
            return []
        _, rows = read_zeek_log(notice)
        out: list[Alert] = []
        for row in rows:
            src = row.get("src") or row.get("id.orig_h")
            dst = row.get("dst") or row.get("id.resp_h")
            if src is None or dst is None or row.get("note") is None:
                continue
            protos = self._rule_protos.get(row["note"] or "")
            out.append(
                Alert(
                    ts=float(row["ts"] or 0),
                    rule_id=row["note"] or "",
                    category=row["note"] or "",
                    src=src,
                    dst=dst,
                    proto=protos[-1] if protos else row.get("proto") or "ip",
                )
            )
        return out

    # -- rules ------------------------------------------------------------------

    def rule_inventory(self, ruleset: Ruleset) -> list[RuleInfo]:
        """The rules of ``ruleset``: the ``Notice::Type``s its scripts declare.

        Pure source parsing — no container: a script's detection ids are the
        notice types it declares, its protocols the event handlers it
        defines (see :func:`_script_inventory`).
        """
        inventory: list[RuleInfo] = []
        for script in _script_files(ruleset):
            text = script.read_text(encoding="utf-8", errors="replace")
            inventory += _script_inventory(text, script.name)
        # ``alerts()`` names the rule's protocol, not the conn's.
        self._rule_protos.update({r.id: r.protocols for r in inventory})
        return inventory

    # -- the tools record ---------------------------------------------------------

    def version(self) -> str | sut.Marker:
        info = self._versions_info()
        if isinstance(info, dict) and isinstance(info.get("zeek"), str):
            return str(info["zeek"])
        return (
            info
            if not isinstance(info, dict)
            else sut.unavailable("error", "no zeek version in `zeek --version`")
        )

    @property
    def image(self) -> ImageRef | sut.Marker:
        return self._image

    def _versions_info(self) -> dict[str, Json] | sut.Marker:
        """``zeek --version`` + ``zeek -V`` + ``zeek -N``, cached.

        One scratch container prints the version line, the build info (JSON)
        and the plugin list, separated by marker lines the parser keys on.
        """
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
                "sh",
                "-c",
                "zeek --version; echo MBENCH_PLUGINS; zeek -N; echo MBENCH_BUILDINFO; zeek -V",
            ],
            timeout=120,
        )
        if proc.returncode != 0:
            self._versions = sut.unavailable(
                "error", f"version probe in the zeek image failed (rc={proc.returncode})"
            )
            return self._versions
        self._versions = _parse_versions(proc.stdout.decode("utf-8", "replace"))
        return self._versions

    def tools_record(self) -> dict[str, Json]:
        """The tools-under-test record of the prepared run (plan §B4).

        Take it while the run's workdir still exists: ``config_record``
        re-reads the prelude and the staged scripts.
        """
        prepared = self._require_prepared()
        ruleset = prepared["ruleset"]
        info = self._versions_info()
        strings: dict[str, Json] = dict(info) if isinstance(info, dict) else {}
        plugins = strings.pop("plugins", None)
        flags = (
            {str(name): True for name in plugins}
            if isinstance(plugins, list)
            else sut.unavailable("error", "no plugin list in the zeek image")
        )
        return {
            "name": self.name,
            "version": self.version(),
            "image": self._image.to_dict() if isinstance(self._image, ImageRef) else self._image,
            "version_strings": strings if strings else info,
            "build_flags": flags,
            "ruleset": {
                "id": ruleset.id,
                "sha256": ruleset.sha256(),
                # Zeek scripts never come from the image: from_image is
                # always false (the base class's record).
                "provenance": self.check_ruleset_provenance(ruleset),
            },
            "config": config_record(prepared["files"], prepared["workdir"]),
        }


def _parse_versions(text: str) -> dict[str, Json]:
    """The version probe's output: the ``--version`` line, the ``-N`` plugin
    list (``plugins``) and the ``-V`` build info's headline fields."""
    info: dict[str, Json] = {}
    plugins: list[str] = []
    in_plugins = False
    for line in text.splitlines():
        if line == "MBENCH_PLUGINS":
            in_plugins = True
            continue
        if line == "MBENCH_BUILDINFO":
            in_plugins = False
            continue
        if in_plugins:
            match = _PLUGIN.match(line.strip())
            if match:
                plugins.append(match.group(1))
        else:
            match = _VERSION.search(line)
            if match:
                info["zeek"] = match.group(1)
    if plugins:
        info["plugins"] = plugins
    buildinfo = text.split("MBENCH_BUILDINFO", 1)[-1]
    try:
        data = json.loads(buildinfo)
    except ValueError:
        data = {}
    for key in ("describe", "commit", "version"):
        value = data.get(key)
        if isinstance(value, str):
            info[f"zeek_{key}"] = value
    zkg = data.get("zkg")
    if isinstance(zkg, str):
        info["zkg"] = zkg
    return info
