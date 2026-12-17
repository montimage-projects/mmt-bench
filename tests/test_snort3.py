"""The Snort 3 adapter (#86), offline mode — unit tests, no Docker needed.

The fixtures under ``tests/fixtures/snort3/`` are recorded output of the
pinned image (``mmt-bench/snort3``, built from tools/docker/snort3): a
run's stdout log with the exit statistics (``snort.log``), the
``alert_json`` records it wrote (``alert_json.txt``), the image's shipped
``snort.lua``/``snort_defaults.lua`` (``stock-*.lua``, what ``prepare``
reads out of the image for ``recommended``) and the ``versions`` output
(``versions.txt``). They hold only the check captures' own test addresses
— no host identifier.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO

import pytest
from fakeadapter import FakeProcess

from mbench import sut
from mbench.adapters import snort3
from mbench.adapters.base import (
    Adapter,
    ImageRef,
    InvalidValue,
    Ruleset,
    tools_record_errors,
)
from mbench.adapters.snort3 import Snort3Adapter

FIXTURES = Path(__file__).parent / "fixtures" / "snort3"
DIGEST = "sha256:" + "ab" * 32


class RecordingDocker:
    """A :class:`snort3.Docker` that never touches a daemon.

    It records every argv, answers ``image inspect`` with a fixed digest,
    ``run ... versions`` with the fixture, ``run ... cat <lua>`` with the
    shipped lua fixtures, and ``spawn`` with an already-exited process.
    """

    def __init__(self, digest: str = DIGEST) -> None:
        self.calls: list[list[str]] = []
        self.spawned: list[list[str]] = []
        self.digest = digest
        self.versions_text = (FIXTURES / "versions.txt").read_text(encoding="utf-8")

    def run(
        self, argv: Sequence[str], timeout: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        self.calls.append(list(argv))
        out = b""
        if argv[:2] == ["image", "inspect"]:
            out = self.digest.encode()
        elif argv[0] == "inspect":
            # after --rm teardown the container is gone
            return subprocess.CompletedProcess(list(argv), 1, b"", b"")
        elif argv[0] == "run" and argv[-1] == "versions":
            out = self.versions_text.encode()
        elif argv[0] == "run" and argv[-2] == "cat":
            out = (FIXTURES / f"stock-{Path(argv[-1]).name}").read_bytes()
        return subprocess.CompletedProcess(list(argv), 0, out, b"")

    def spawn(self, argv: Sequence[str], stdout: BinaryIO) -> subprocess.Popen[bytes]:
        self.spawned.append(list(argv))
        return FakeProcess()  # type: ignore[return-value]


def _ruleset(tmp_path: Path, *, security: bool = True) -> Ruleset:
    """A two-file ruleset: a plain rule and one with a classtype."""
    rules = tmp_path / "set"
    rules.mkdir(parents=True, exist_ok=True)
    (rules / "detect.rules").write_text(
        "# a comment is not a rule\n"
        'alert tcp any any -> any any (msg:"TCP SYN carrying payload"; '
        "flags:S; classtype:misc-attack; sid:1000001; rev:1;)\n"
        'alert udp any any -> any 53 (msg:"dns lookup"; sid:1000002; rev:2;)\n',
        encoding="utf-8",
    )
    (rules / "sub").mkdir(exist_ok=True)
    (rules / "sub" / "stateful.rules").write_text(
        'alert tcp any any -> any any (msg:"marks a flow"; '
        "flowbits:set,seen; sid:1000003;)\n"
        'alert tcp any any -> any any (msg:"rate bound"; '
        "detection_filter:track by_src, count 5, seconds 60; sid:1000004;)\n",
        encoding="utf-8",
    )
    return Ruleset("detect", rules, security=security)


def _prepared(
    tmp_path: Path, docker: RecordingDocker | None = None
) -> tuple[Snort3Adapter, RecordingDocker, Path]:
    docker = docker or RecordingDocker()
    adapter = Snort3Adapter(f"img@example.test/snort3@{DIGEST}", docker=docker)
    workdir = tmp_path / "work"
    adapter.prepare(_ruleset(tmp_path), "recommended", workdir)
    return adapter, docker, workdir


def _run(adapter: Snort3Adapter, workdir: Path, tmp_path: Path) -> None:
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    adapter.run_offline(pcap, 1, [0, 1])


def _fill_log(workdir: Path) -> None:
    shutil.copy(FIXTURES / "snort.log", workdir / "snort.log")


def _fill_alerts(workdir: Path) -> None:
    shutil.copy(FIXTURES / "alert_json.txt", workdir / "alert_json.txt")


# --- The adapter, image pinning and lifecycle ------------------------------------


def test_it_is_an_adapter() -> None:
    assert isinstance(Snort3Adapter(ImageRef("img", DIGEST), docker=RecordingDocker()), Adapter)
    assert Snort3Adapter(ImageRef("img", DIGEST), docker=RecordingDocker()).name == "snort3"


def test_a_digest_pinned_reference_is_kept_whole() -> None:
    ref = snort3.parse_image_ref(f"registry.test/mmt/snort3@{DIGEST}")
    assert ref.ref == f"registry.test/mmt/snort3@{DIGEST}"
    assert ref.digest == DIGEST


def test_a_tag_only_reference_fails() -> None:
    # The criterion: a bare tag cannot prove which image ran.
    with pytest.raises(InvalidValue, match="tag-only"):
        snort3.parse_image_ref("snort3:latest")
    with pytest.raises(InvalidValue, match="tag-only"):
        Snort3Adapter("snort3:latest", docker=None)


def test_a_tag_resolves_to_the_daemon_digest() -> None:
    ref = snort3.parse_image_ref("mmt-bench/snort3:local", RecordingDocker())
    assert ref == ImageRef("mmt-bench/snort3:local", DIGEST)


def test_a_tag_the_daemon_cannot_pin_fails() -> None:
    class NoImage(RecordingDocker):
        def run(
            self, argv: Sequence[str], timeout: float | None = None
        ) -> subprocess.CompletedProcess[bytes]:
            self.calls.append(list(argv))
            return subprocess.CompletedProcess(list(argv), 1, b"", b"no such image")

    with pytest.raises(InvalidValue, match="tag-only"):
        snort3.parse_image_ref("missing:tag", NoImage())


def test_run_online_is_a_named_not_implemented(tmp_path: Path) -> None:
    adapter = Snort3Adapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    with pytest.raises(NotImplementedError, match="P4"):
        adapter.run_online("veth0", 1, [0])


def test_run_offline_needs_prepare(tmp_path: Path) -> None:
    adapter = Snort3Adapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    with pytest.raises(RuntimeError, match="prepare"):
        adapter.run_offline(tmp_path / "x.pcap", 1, [0])


def test_run_offline_needs_a_pcap(tmp_path: Path) -> None:
    adapter, _, _ = _prepared(tmp_path)
    with pytest.raises(FileNotFoundError):
        adapter.run_offline(tmp_path / "missing.pcap", 1, [0])


def test_a_spawn_failure_closes_the_log(tmp_path: Path) -> None:
    class SpawnFails(RecordingDocker):
        def __init__(self) -> None:
            super().__init__()
            self.stdout: BinaryIO | None = None

        def spawn(self, argv: Sequence[str], stdout: BinaryIO) -> subprocess.Popen[bytes]:
            self.stdout = stdout
            raise RuntimeError("spawn failed")

    docker = SpawnFails()
    adapter, _, _ = _prepared(tmp_path, docker)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    with pytest.raises(RuntimeError, match="spawn failed"):
        adapter.run_offline(pcap, 1, [0])
    assert docker.stdout is not None
    assert docker.stdout.closed


# --- prepare: the generated config and the staged rules ---------------------------


def test_prepare_writes_the_configs_and_stages_the_rules(tmp_path: Path) -> None:
    _, _, workdir = _prepared(tmp_path)
    written = {p.name for p in workdir.iterdir()}
    assert {"snort.lua", "snort_defaults.lua", "mbench.rules", "rules"} <= written
    conf = (workdir / "snort.lua").read_text(encoding="utf-8")
    stock = (FIXTURES / "stock-snort.lua").read_text(encoding="utf-8")
    # recommended: the shipped snort.lua, then the bench block.
    assert conf.startswith(stock)
    assert "alert_json" in conf and "file = true" in conf
    assert "perf_monitor" in conf
    assert 'include = "/data/mbench.rules"' in conf
    assert "file_magic.rules" in conf
    # snort_defaults.lua beside it, as the stock include wants.
    assert (workdir / "snort_defaults.lua").read_text(encoding="utf-8") == (
        FIXTURES / "stock-snort_defaults.lua"
    ).read_text(encoding="utf-8")
    # the index: one include per staged file, directory layout kept.
    index = (workdir / "mbench.rules").read_text(encoding="utf-8")
    assert "include rules/detect.rules" in index
    assert "include rules/sub/stateful.rules" in index
    staged = sorted(
        p.relative_to(workdir / "rules").as_posix()
        for p in (workdir / "rules").rglob("*")
        if p.is_file()
    )
    assert staged == ["detect.rules", "sub/stateful.rules"]


def test_the_minimal_profile_loads_only_the_needed_inspectors(tmp_path: Path) -> None:
    docker = RecordingDocker()
    adapter = Snort3Adapter(f"img@example.test/snort3@{DIGEST}", docker=docker)
    workdir = tmp_path / "work"
    adapter.prepare(_ruleset(tmp_path), "minimal", workdir)
    conf = (workdir / "snort.lua").read_text(encoding="utf-8")
    # Only the bench's inspectors (#86): the stream framework plus
    # stream_tcp/stream_udp and http_inspect — never the rest of the
    # shipped snort.lua's detection stack. `search_engine` is detection
    # plumbing, not an inspector: the bench needs its raw-TCP pass so
    # packet-level payload rules see the packet, not the PDU (#89).
    for module in ("stream", "stream_tcp", "stream_udp", "http_inspect"):
        assert re.search(rf"^{module} = ", conf, re.M), module
    assert "search_engine = { detect_raw_tcp = true }" in conf
    for absent in (
        "appid",
        "dce_smb",
        "file_id",
        "netflow_ipfix",
        "normalizer",
        "port_scan",
        "rate_filter",
        "reputation",
        "rna",
        "trace",
        "wizard",
    ):
        assert not re.search(rf"^{absent} = ", conf, re.M), absent
    # The bench block is the same on both profiles.
    assert "alert_json" in conf and 'include = "/data/mbench.rules"' in conf


def test_an_unknown_profile_is_refused(tmp_path: Path) -> None:
    adapter = Snort3Adapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    with pytest.raises(ValueError, match="config profile"):
        adapter.prepare(_ruleset(tmp_path), "tuned", tmp_path / "work")


def test_prepare_rejects_an_empty_ruleset(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    adapter = Snort3Adapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    with pytest.raises(FileNotFoundError, match=r"no \.rules"):
        adapter.prepare(Ruleset("empty", empty), "recommended", tmp_path / "work")


def test_an_empty_ruleset_allowed_stages_nothing(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    docker = RecordingDocker()
    adapter = Snort3Adapter(ImageRef("img", DIGEST), docker=docker)
    workdir = tmp_path / "work"
    adapter.prepare(Ruleset("empty", empty, allow_empty=True), "recommended", workdir)
    index = (workdir / "mbench.rules").read_text(encoding="utf-8")
    assert "include rules/" not in index
    conf = (workdir / "snort.lua").read_text(encoding="utf-8")
    assert "mbench.rules" not in conf  # security on but nothing staged


def test_a_security_off_ruleset_gets_no_include(tmp_path: Path) -> None:
    docker = RecordingDocker()
    adapter = Snort3Adapter(ImageRef("img", DIGEST), docker=docker)
    workdir = tmp_path / "work"
    adapter.prepare(_ruleset(tmp_path, security=False), "minimal", workdir)
    conf = (workdir / "snort.lua").read_text(encoding="utf-8")
    assert "mbench.rules" not in conf


def test_rule_files_is_refused(tmp_path: Path) -> None:
    # rule_files selects .so files for the mmt-probe path; a snort3 def
    # using it is a user error — refuse it, never stage it silently.
    adapter = Snort3Adapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    ruleset = _ruleset(tmp_path)
    object.__setattr__(ruleset, "rule_files", ("a.so",))
    with pytest.raises(InvalidValue, match="rule_files"):
        adapter.prepare(ruleset, "recommended", tmp_path / "work")


def test_a_single_file_ruleset_stages_as_is(tmp_path: Path) -> None:
    one = tmp_path / "one.snort"
    one.write_text("alert tcp any any -> any any (sid:1;)\n", encoding="utf-8")
    docker = RecordingDocker()
    adapter = Snort3Adapter(ImageRef("img", DIGEST), docker=docker)
    workdir = tmp_path / "work"
    adapter.prepare(Ruleset("one", one), "recommended", workdir)
    assert (workdir / "rules" / "one.snort").read_text(encoding="utf-8") == one.read_text()
    assert "include rules/one.snort" in (workdir / "mbench.rules").read_text(encoding="utf-8")


def test_a_tag_resolved_image_runs_by_its_image_id(tmp_path: Path) -> None:
    # The record pins the resolved image id, so the run must target that
    # id — a retag between resolve and run would otherwise change what
    # ran.
    docker = RecordingDocker()
    adapter = Snort3Adapter("mmt-bench/snort3:local", docker=docker)
    workdir = tmp_path / "work"
    adapter.prepare(_ruleset(tmp_path), "recommended", workdir)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    adapter.run_offline(pcap, 1, [0])
    adapter.version()
    for argv in docker.spawned + [c for c in docker.calls if c[0] == "run"]:
        assert DIGEST in argv
        assert "mmt-bench/snort3:local" not in argv


def test_run_offline_runs_an_mbench_container_with_own_mounts_only(tmp_path: Path) -> None:
    adapter, docker, workdir = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    handle = adapter.run_offline(pcap, 4, [2, 3])
    assert handle.wait(timeout=10) == 0
    argv = docker.spawned[-1]
    # The container: --rm, a mbench- name, no network, the adapter's mounts only.
    assert "--rm" in argv
    name = argv[argv.index("--name") + 1]
    # The prefix is pinned literally: it is what keeps the bench containers
    # apart from the production ``mmt-*`` ones.
    assert name.startswith("mbench-")
    assert argv[argv.index("--network") : argv.index("--network") + 2] == ["--network", "none"]
    assert argv[argv.index("--cpuset-cpus") + 1] == "2-3"
    # The invoking uid writes the outputs — never a root-owned alert file.
    assert argv[argv.index("--user") + 1].count(":") == 1
    mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
    sources = [m.split(":")[0] for m in mounts]
    for source in sources:
        assert source == str(pcap.resolve()) or source == str(workdir.resolve())
    assert any(m == f"{pcap.resolve()}:/pcap/input.pcap:ro" for m in mounts)
    # The snort call: generated config, offline pcap, the log dir, -z.
    assert "snort" in argv
    assert argv[argv.index("-c") + 1] == "/data/snort.lua"
    assert argv[argv.index("-r") + 1] == "/pcap/input.pcap"
    assert argv[argv.index("-l") + 1] == "/data"
    assert argv[argv.index("-z") + 1] == "4"


def test_run_offline_maps_zero_threads_to_one_packet_thread(tmp_path: Path) -> None:
    # threads=0 is the mmt-probe "the capture thread does the work" cell;
    # snort's minimum is one packet thread, so the cell maps to -z 1.
    adapter, docker, _ = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    adapter.run_offline(pcap, 0, [0])
    argv = docker.spawned[-1]
    assert argv[argv.index("-z") + 1] == "1"


def test_run_offline_asks_docker_for_a_cidfile(tmp_path: Path) -> None:
    adapter, docker, workdir = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    adapter.run_offline(pcap, 1, [0])
    argv = docker.spawned[-1]
    assert argv[argv.index("--cidfile") + 1] == str(workdir / "container.id")


def test_the_container_id_comes_from_the_cidfile(tmp_path: Path) -> None:
    adapter, docker, workdir = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    handle = adapter.run_offline(pcap, 1, [0])
    assert isinstance(handle, snort3._Container)
    cid_path = workdir / "container.id"
    cid_path.write_text("ab" * 32 + "\n", encoding="utf-8")
    docker.calls.clear()
    assert handle._container_id() == "ab" * 32
    assert docker.calls == []  # no daemon round-trip was needed
    assert handle.cgroup == f"system.slice/docker-{'ab' * 32}.scope"


def test_the_container_id_falls_back_to_inspect(tmp_path: Path) -> None:
    class InspectId(RecordingDocker):
        def run(
            self, argv: Sequence[str], timeout: float | None = None
        ) -> subprocess.CompletedProcess[bytes]:
            self.calls.append(list(argv))
            if argv[:2] == ["inspect", "-f"]:
                return subprocess.CompletedProcess(list(argv), 0, ("cd" * 32).encode(), b"")
            return super().run(argv, timeout)

    adapter, _, _ = _prepared(tmp_path, InspectId())
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    handle = adapter.run_offline(pcap, 1, [0])
    assert isinstance(handle, snort3._Container)
    assert handle._container_id() == "cd" * 32


def test_an_unwritten_cidfile_keeps_retrying(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    handle = adapter.run_offline(pcap, 1, [0])
    assert isinstance(handle, snort3._Container)
    cid_path = workdir / "container.id"
    cid_path.write_text("partial", encoding="utf-8")
    assert handle._container_id() is None  # inspect refused too
    cid_path.write_text("ef" * 32, encoding="utf-8")
    assert handle._container_id() == "ef" * 32


def test_a_corrupt_cidfile_falls_back_and_retries(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    handle = adapter.run_offline(pcap, 1, [0])
    assert isinstance(handle, snort3._Container)
    cid_path = workdir / "container.id"
    cid_path.write_bytes(b"\xff\xfe garbled")
    assert handle._container_id() is None  # the fake daemon's inspect refuses
    cid_path.write_text("ef" * 32, encoding="utf-8")
    assert handle._container_id() == "ef" * 32


def test_a_missing_cgroup_dir_retries_like_a_missing_id(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    handle = adapter.run_offline(pcap, 1, [0])
    assert isinstance(handle, snort3._Container)
    cgroup_root = tmp_path / "cg"  # no system.slice dir: the cgroupfs layout
    cgroup_root.mkdir()
    handle._cgroup_root = cgroup_root
    cid_path = workdir / "container.id"
    cid_path.write_text("ab" * 32, encoding="utf-8")
    assert handle.cgroup is None  # the id resolved, the dir had not appeared
    (cgroup_root / "docker" / ("ab" * 32)).mkdir(parents=True)
    assert handle.cgroup == f"docker/{'ab' * 32}"
    assert handle._cgroup_looked  # and the resolved answer is now cached


def test_no_container_outside_the_mbench_prefix_is_touched(tmp_path: Path) -> None:
    adapter, docker, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    _fill_alerts(workdir)
    _fill_log(workdir)
    adapter.counters()
    adapter.alerts()
    adapter.rule_inventory(_ruleset(tmp_path))
    adapter.version()
    adapter.tools_record()
    handle = adapter.run_offline(tmp_path / "input.pcap", 1, [0])
    handle.kill()
    for argv in docker.calls + docker.spawned:
        if "--name" in argv:
            assert argv[argv.index("--name") + 1].startswith("mbench-"), argv
        if argv[0] in ("kill", "stop", "restart", "rm"):
            assert argv[1].startswith("mbench-"), argv
        for i, arg in enumerate(argv[:-1]):
            if arg == "-v":
                source = argv[i + 1].split(":")[0]
                # Only the test's dirs (workdir, pcap) may be mounted —
                # never another container's data.
                assert source.startswith(str(tmp_path)), argv


# --- counters, alerts, rules --------------------------------------------------------


def test_counters_read_the_exit_statistics(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    _fill_log(workdir)
    counters = adapter.counters()
    # The recorded run: 20000 packets, 1280000 bytes, no drop counter.
    assert counters.packets == 20000
    assert counters.bytes == 1280000
    assert counters.drops is None
    assert "no dropped counter" in counters.extra["drops_reason"]
    assert counters.extra["daq_received"] == 20000
    assert counters.extra["codec_total"] == 20000
    assert counters.extra["report_packets"] == 20000  # the B2 cross-check
    # perf_monitor's peg counts the 4 rebuilt tcp packets too: 20000 + 4.
    assert counters.extra["perf_monitor_packets"] == 20004
    assert counters.extra["detection_analyzed"] == 20000
    assert counters.extra["detection_alerts"] == 4
    assert counters.extra["ips_alert"] == 4
    assert counters.extra["stream_flows"] == 68
    assert counters.extra["pcaps"] == 1
    assert counters.extra["pkts_sec"] == 449388
    assert counters.extra["mbits_sec"] == 230
    assert counters.extra["exit_state"] == "clean"
    assert counters.extra["abnormal_exit"] is False
    assert counters.extra["processing_s"] == pytest.approx(0.044505)


def test_counters_discount_fragment_records_from_the_decode_total(tmp_path: Path) -> None:
    """``codec.total`` counts decode events — every wire frame plus every
    datagram the defragmenter injects back — so ``report_packets`` drops
    the wire fragments to match the corpus's declared accounting (#89):
    100 wire frames, 4 of them fragments forming 2 reassembled datagrams,
    report 98 = 96 non-fragments + 2 reassembled."""
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    text = (FIXTURES / "snort.log").read_text(encoding="utf-8")
    text = (
        text.replace(
            "codec\n                    total: 20000",
            "codec\n                    total: 102",
        )
        .replace(
            "analyzed: 20000",
            "analyzed: 100",
            1,
        )
        .replace(
            "stream_tcp\n",
            "stream_ip\n             total_frags: 4\n              reassembled: 2\nstream_tcp\n",
        )
    )
    (workdir / "snort.log").write_text(text, encoding="utf-8")
    counters = adapter.counters()
    assert counters.packets == 100
    assert counters.extra["codec_total"] == 102
    assert counters.extra["stream_ip_frags"] == 4
    assert counters.extra["stream_ip_reassembled"] == 2
    assert counters.extra["report_packets"] == 98


def test_counters_raise_when_snort_wrote_no_stats(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    with pytest.raises(RuntimeError, match="no daq analyzed"):
        adapter.counters()


def test_a_fatal_log_is_an_abnormal_exit(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    text = (FIXTURES / "snort.log").read_text(encoding="utf-8")
    # Cut the clean tail: a fatal error mid-run, no stats at all.
    (workdir / "snort.log").write_text(
        text[: text.index("ips policies")] + "Fatal Error, Quitting..\n",
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="no daq analyzed"):
        adapter.counters()


def test_stats_without_the_shutdown_banner_are_incomplete(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    text = (FIXTURES / "snort.log").read_text(encoding="utf-8")
    (workdir / "snort.log").write_text(text.replace("Snort exiting\n", ""), encoding="utf-8")
    counters = adapter.counters()
    assert counters.extra["exit_state"] == "incomplete"
    assert counters.extra["abnormal_exit"] is True


def test_a_fatal_marker_after_the_stats_is_abnormal(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    text = (FIXTURES / "snort.log").read_text(encoding="utf-8")
    (workdir / "snort.log").write_text(text + "Fatal Error, Quitting..\n", encoding="utf-8")
    counters = adapter.counters()
    assert counters.extra["exit_state"] == "abnormal"
    assert counters.extra["abnormal_exit"] is True
    assert "Fatal Error" in counters.extra["exit_detail"]


def test_alerts_normalise_the_alert_json_records(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    _fill_alerts(workdir)
    alerts = adapter.alerts()
    assert len(alerts) == 4
    first = alerts[0]
    assert first.rule_id == "1:1000001:1"
    assert first.category == "none"
    assert (first.src, first.dst, first.proto) == ("198.18.164.96", "198.19.209.20", "tcp")
    # seconds' epoch + timestamp's microsecond tail = the pcap timestamp.
    assert first.ts == pytest.approx(1767225600.0)
    assert alerts[3].ts == pytest.approx(1767225600.000003)


def test_alerts_proto_is_the_rules_protocol_not_the_packets(tmp_path: Path) -> None:
    """An `alert tcp ... service:http` rule's alerts report ``http`` — the
    protocol the rule operates on (#89's truth gate keys on it), even when
    the packet's own proto field says TCP."""
    rules = tmp_path / "set"
    rules.mkdir(parents=True, exist_ok=True)
    (rules / "web.rules").write_text(
        'alert tcp any any -> any any (msg:"web"; service:http; http_uri; sid:9100005;)\n',
        encoding="utf-8",
    )
    adapter = Snort3Adapter(f"img@example.test/snort3@{DIGEST}", docker=RecordingDocker())
    workdir = tmp_path / "work"
    adapter.prepare(Ruleset("web", rules), "recommended", workdir)
    _run(adapter, workdir, tmp_path)
    (workdir / "alert_json.txt").write_text(
        '{"seconds":1,"timestamp":"1/1-0:0:0.500000","rule":"1:9100005:1","class":"x",'
        '"src_addr":"1.2.3.4","dst_addr":"5.6.7.8","proto":"TCP"}\n'
        # a sid no inventory knows keeps the packet's proto
        '{"seconds":1,"timestamp":"1/1-0:0:0.500000","rule":"9:9:1","class":"x",'
        '"src_addr":"1.2.3.4","dst_addr":"5.6.7.8","proto":"ICMP"}\n',
        encoding="utf-8",
    )
    alerts = adapter.alerts()
    assert [a.proto for a in alerts] == ["http", "icmp"]


def test_the_inventory_reads_the_service_option(tmp_path: Path) -> None:
    adapter, _, _ = _prepared(tmp_path)
    rules = tmp_path / "svc"
    rules.mkdir(exist_ok=True)
    (rules / "web.rules").write_text(
        'alert tcp any any -> any any (msg:"web"; service:http; sid:1;)\n',
        encoding="utf-8",
    )
    (rule,) = adapter.rule_inventory(Ruleset("svc", rules))
    assert rule.protocols == ("tcp", "http")


def test_a_missing_alert_file_is_no_alerts(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    assert adapter.alerts() == []


def test_malformed_alert_records_are_skipped(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    (workdir / "alert_json.txt").write_text(
        '{"seconds":1,"timestamp":"1/1-0:0:0.500000","rule":"1:2:1","class":"x",'
        '"src_addr":"1.2.3.4","dst_addr":"5.6.7.8","proto":"tcp"}\n'
        '{"seconds":2,"timestamp":"1/1-0:0:0.500000","rule":"0:0:0","class":"x",'
        '"src_addr":"1.2.3.4","dst_addr":"5.6.7.8","proto":"tcp"}\n'
        "not json\n"
        '{"seconds":3}\n',
        encoding="utf-8",
    )
    alerts = adapter.alerts()
    assert [a.rule_id for a in alerts] == ["1:2:1"]
    assert alerts[0].ts == pytest.approx(1.5)


def test_rule_inventory_parses_the_staged_rules(tmp_path: Path) -> None:
    adapter, _, _ = _prepared(tmp_path)
    rules = {r.id: r for r in adapter.rule_inventory(_ruleset(tmp_path))}
    assert set(rules) == {"1:1000001:1", "1:1000002:2", "1:1000003:1", "1:1000004:1"}
    syn = rules["1:1000001:1"]
    assert syn.category == "misc-attack"
    assert syn.layer == "L4" and syn.protocols == ("tcp",)
    assert syn.rule_class == "single" and syn.stateful is False
    assert syn.description == "TCP SYN carrying payload"
    dns = rules["1:1000002:2"]
    assert dns.category == "none" and dns.protocols == ("udp",)
    # flowbits keeps cross-packet state: embedded-state, no temporal bound.
    assert rules["1:1000003:1"].rule_class == "embedded-state"
    assert rules["1:1000003:1"].stateful is True
    # a detection_filter's seconds are a temporal bound.
    assert rules["1:1000004:1"].rule_class == "temporal"
    assert rules["1:1000004:1"].delay_max == 60


def test_version_and_the_version_strings(tmp_path: Path) -> None:
    adapter, _, _ = _prepared(tmp_path)
    assert adapter.version() == "3.13.3.0"
    record = adapter.tools_record()
    strings = record["version_strings"]
    assert strings["snort3"] == "3.13.3.0"
    assert strings["pin-libdaq"] == "3.0.29"
    assert strings["pin-snort3_sha256"] == (
        "4fd9c7a7b5c9a705d6026c9819f18d51220ed9b72debb3e1dd6163c805b3c992"
    )
    assert strings["pin-libpcap0.8t64"] == "1.10.4-4.1ubuntu3.2"
    assert strings["daq_modules"] == "dump pcap"


def test_build_flags_list_the_daq_modules(tmp_path: Path) -> None:
    adapter, _, _ = _prepared(tmp_path)
    flags = adapter.tools_record()["build_flags"]
    assert all(key == key.strip() for key in flags), flags
    assert flags == {"daq_module_dump": True, "daq_module_pcap": True}


def test_a_version_less_image_gives_a_marker(tmp_path: Path) -> None:
    class NoVersions(RecordingDocker):
        def run(
            self, argv: Sequence[str], timeout: float | None = None
        ) -> subprocess.CompletedProcess[bytes]:
            self.calls.append(list(argv))
            if argv[0] == "run" and argv[-1] == "versions":
                return subprocess.CompletedProcess(list(argv), 1, b"", b"fail")
            return super().run(argv, timeout)

    adapter = Snort3Adapter(ImageRef("img", DIGEST), docker=NoVersions())
    marker = adapter.version()
    assert sut.is_unavailable(marker)


# --- the tools record --------------------------------------------------------------


def test_the_tools_record_validates(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    record = adapter.tools_record()
    assert tools_record_errors(record) == []
    assert record["name"] == "snort3"
    assert record["image"]["digest"] == DIGEST
    assert record["ruleset"]["id"] == "detect"
    assert record["ruleset"]["provenance"]["from_image"] is False
    assert "# mbench-config-file: snort.lua" in record["config"]["content"]
    assert "# mbench-config-file: snort_defaults.lua" in record["config"]["content"]
    assert "# mbench-config-file: mbench.rules" in record["config"]["content"]


def test_an_incomplete_tools_record_is_rejected(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, workdir, tmp_path)
    record = adapter.tools_record()
    del record["version_strings"]
    assert tools_record_errors(record)


# --- The fenced window: --cgroup-parent (#75) -------------------------------------


def test_run_offline_places_the_container_under_the_cgroup_parent(tmp_path: Path) -> None:
    adapter, docker, _ = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    adapter.run_offline(pcap, 1, [0], cgroup_parent="mbench.slice")
    argv = docker.spawned[-1]
    assert argv[argv.index("--cgroup-parent") + 1] == "mbench.slice"
    # No parent: no flag at all — today's docker run line is unchanged.
    docker.spawned.clear()
    adapter.run_offline(pcap, 1, [0])
    assert "--cgroup-parent" not in docker.spawned[-1]


def test_container_limits_takes_the_cgroup_parent_too(tmp_path: Path) -> None:
    adapter, docker, _ = _prepared(tmp_path)
    adapter.container_limits([0], cgroup_parent="mbench.slice")
    argv = docker.calls[-1]
    assert argv[argv.index("--cgroup-parent") + 1] == "mbench.slice"
    adapter.container_limits([0])
    assert "--cgroup-parent" not in docker.calls[-1]


def test_a_fenced_container_cgroup_resolves_under_its_slice(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    cid = "ab" * 32
    (workdir / "container.id").write_text(cid + "\n", encoding="utf-8")

    # cgroupfs-driver layout: <parent>/<id> exists once the daemon ran.
    handle = adapter.run_offline(pcap, 1, [0], cgroup_parent="mbench.slice")
    assert isinstance(handle, snort3._Container)
    cgroup_root = tmp_path / "cg"
    (cgroup_root / "mbench.slice" / cid).mkdir(parents=True)
    handle._cgroup_root = cgroup_root
    assert handle.cgroup == f"mbench.slice/{cid}"

    # systemd layout: the scope name is deterministic under the slice, so
    # like system.slice's it is accepted before the directory appears.
    handle = adapter.run_offline(pcap, 1, [0], cgroup_parent="mbench.slice")
    assert isinstance(handle, snort3._Container)
    cgroup_root2 = tmp_path / "cg2"  # a bare systemd host: system.slice only
    (cgroup_root2 / "system.slice").mkdir(parents=True)
    handle._cgroup_root = cgroup_root2
    assert handle.cgroup == f"mbench.slice/docker-{cid}.scope"


def test_a_non_slice_parent_never_guesses_system_slice(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    cid = "ab" * 32
    (workdir / "container.id").write_text(cid + "\n", encoding="utf-8")
    handle = adapter.run_offline(pcap, 1, [0], cgroup_parent="mbench")
    assert isinstance(handle, snort3._Container)
    cgroup_root = tmp_path / "cg"  # a systemd host: system.slice exists
    (cgroup_root / "system.slice").mkdir(parents=True)
    handle._cgroup_root = cgroup_root
    assert handle.cgroup is None  # not system.slice/docker-<id>.scope
    (cgroup_root / "mbench" / cid).mkdir(parents=True)
    assert handle.cgroup == f"mbench/{cid}"


def test_a_slice_parent_on_a_cgroupfs_host_waits_for_the_dir(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    cid = "ab" * 32
    (workdir / "container.id").write_text(cid + "\n", encoding="utf-8")
    handle = adapter.run_offline(pcap, 1, [0], cgroup_parent="mbench.slice")
    assert isinstance(handle, snort3._Container)
    cgroup_root = tmp_path / "cg"  # no system.slice dir: the cgroupfs layout
    cgroup_root.mkdir()
    handle._cgroup_root = cgroup_root
    assert handle.cgroup is None  # not mbench.slice/docker-<id>.scope
    (cgroup_root / "mbench.slice" / cid).mkdir(parents=True)
    assert handle.cgroup == f"mbench.slice/{cid}"


# --- the log tap (review B3) ----------------------------------------------------------


def test_the_log_tap_copies_and_timestamps_markers() -> None:
    import io

    stream = io.BytesIO(
        b"banner line\n"
        b"                 analyzed: 20000\n"
        b"                   seconds: 0.05196\n"
        b"Snort exiting\n"
    )
    out = io.BytesIO()
    times = iter([1000.0, 1001.0, 1002.0, 1003.0])
    tap = snort3._LogTap.start(stream, out, clock=lambda: next(times))
    tap.join(5)
    assert out.getvalue() == stream.getvalue()
    assert tap.events["stats"] == 1001.0
    assert tap.events["timing"] == 1002.0
    assert tap.events["clean_exit"] == 1003.0
    assert "fatal" not in tap.events
