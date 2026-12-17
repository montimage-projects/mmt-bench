"""The zeek adapter (#87), offline mode — unit tests, no Docker needed.

The fixtures under ``tests/fixtures/zeek/`` are recorded output of the
pinned image (``mmt-bench/zeek``, built from tools/docker/zeek): a
``notice.log`` of the smoke-test script's four ``Tcp_Syn_With_Payload``
notices on the generated smoke pcap, the prelude's one-row ``mbench.log``
counter, a ``stats.log`` (whose last row lags the tail packet — the reason
the counter comes from ``mbench.log``, not it), the docker client's
``zeek -Q`` capture (``zeek.log``) and the version probe's output
(``versions.txt``). They hold only the check captures' own test addresses —
no host identifier.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO

import pytest
from fakeadapter import FakeProcess

from mbench import sut
from mbench.adapters.base import (
    Adapter,
    ImageRef,
    InvalidValue,
    Ruleset,
    tools_record_errors,
)
from mbench.adapters.zeek import (
    BENCH_LOG,
    LOG_NAME,
    NOTICE_LOG,
    PRELUDE_NAME,
    STATS_LOG,
    ZeekAdapter,
    _Run,
    _script_inventory,
    read_zeek_log,
    render_prelude,
)

FIXTURES = Path(__file__).parent / "fixtures" / "zeek"
DIGEST = "sha256:" + "ab" * 32


class RecordingDocker:
    """A :class:`mmt_probe.Docker` that never touches a daemon.

    Records every argv; answers ``image inspect`` with a fixed digest, the
    version probe's ``sh -c`` with the fixture, ``inspect`` with rc 1 (the
    ``--rm`` container is gone) and ``spawn`` with an already-exited process.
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
            return subprocess.CompletedProcess(list(argv), 1, b"", b"")
        elif argv[0] == "run" and any("zeek --version" in arg for arg in argv):
            out = self.versions_text.encode()
        return subprocess.CompletedProcess(list(argv), 0, out, b"")

    def spawn(self, argv: Sequence[str], stdout: BinaryIO) -> subprocess.Popen[bytes]:
        self.spawned.append(list(argv))
        return FakeProcess()  # type: ignore[return-value]


def _ruleset(tmp_path: Path, scripts: Sequence[str] = ("syn.zeek",)) -> Ruleset:
    rules = tmp_path / "set" / "zeek"
    rules.mkdir(parents=True, exist_ok=True)
    for name in scripts:
        (rules / name).write_text(
            "module Mbench;\n"
            "export { redef enum Notice::Type += { Tcp_Syn_With_Payload }; }\n"
            "event tcp_packet(c: connection, is_orig: bool, flags: string,\n"
            "                 seq: count, ack: count, len: count, payload: string) {\n"
            '    if ( is_orig && flags == "S" && |payload| > 0 )\n'
            "        NOTICE([$note=Tcp_Syn_With_Payload, $conn=c]);\n"
            "}\n",
            encoding="utf-8",
        )
    return Ruleset("zeek-set", rules, from_image=False)


def _adapter(tmp_path: Path, image: str | ImageRef = "zeek-image:tag") -> ZeekAdapter:
    return ZeekAdapter(ImageRef("zeek-image:tag", DIGEST) if image == "zeek-image:tag" else image)


def _worked_run(adapter: ZeekAdapter, tmp_path: Path) -> Path:
    """A run state whose workdir holds the recorded fixtures."""
    workdir = tmp_path / "work"
    workdir.mkdir(exist_ok=True)
    for name in (BENCH_LOG, NOTICE_LOG, STATS_LOG, LOG_NAME):
        shutil.copy(FIXTURES / name, workdir / name)
    adapter._run = _Run(workdir, workdir / LOG_NAME, "mbench-zeek-run-test")
    return workdir


# --- the contract -------------------------------------------------------------


def test_the_adapter_implements_the_full_interface() -> None:
    adapter = _adapter(Path("/nonexistent"))
    assert isinstance(adapter, Adapter)
    assert adapter.name == "zeek"


def test_tag_only_image_ref_resolves_by_daemon(tmp_path: Path) -> None:
    adapter = ZeekAdapter("mmt-bench/zeek:local", docker=RecordingDocker())
    assert adapter.image == ImageRef("mmt-bench/zeek:local", DIGEST)


def test_tag_only_image_ref_needs_a_daemon_digest() -> None:
    """A bare tag the daemon cannot resolve to a sha256 image id is refused."""

    class NoImage(RecordingDocker):
        def run(self, argv, timeout=None):  # type: ignore[no-untyped-def]
            return subprocess.CompletedProcess(list(argv), 1, b"", b"no such image")

    with pytest.raises(InvalidValue, match="tag-only"):
        ZeekAdapter("mmt-bench/zeek:local", docker=NoImage())


def test_digest_pinned_ref_is_used_verbatim() -> None:
    ref = f"zeek/zeek:lts@{DIGEST}"
    adapter = ZeekAdapter(ref, docker=RecordingDocker())
    assert adapter.image == ImageRef(ref, DIGEST)


def test_provenance_is_never_from_image(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    assert adapter.check_ruleset_provenance(_ruleset(tmp_path)) == {"from_image": False}


def test_run_online_is_not_implemented(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    with pytest.raises(NotImplementedError):
        adapter.run_online("veth0", 0, ())


# --- the prelude and prepare ----------------------------------------------------


@pytest.mark.parametrize("profile", ("recommended", "minimal"))
def test_render_prelude_records_the_profile(profile: str) -> None:
    text = render_prelude(profile)
    assert f"({profile} profile)" in text
    assert "zeek_done" in text and "get_net_stats" in text


def test_render_prelude_rejects_an_unknown_profile() -> None:
    with pytest.raises(ValueError, match="unknown config profile"):
        render_prelude("ultra")


def test_render_prelude_rejects_another_tools_profile() -> None:
    # One scheme for all tools: ``tuned`` is mmt-probe's, not zeek's.
    with pytest.raises(ValueError, match="unknown config profile"):
        render_prelude("tuned")


def test_prepare_writes_the_prelude_and_stages_scripts(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    workdir = tmp_path / "work"
    files = adapter.prepare(_ruleset(tmp_path, ("a.zeek", "b.zeek")), "recommended", workdir)
    assert files[0] == workdir / PRELUDE_NAME
    assert [f.name for f in files[1:]] == ["a.zeek", "b.zeek"]
    assert "Mbench::LOG" in files[0].read_text(encoding="utf-8")


def test_prepare_security_off_stages_nothing(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    ruleset = _ruleset(tmp_path)
    object.__setattr__(ruleset, "security", False)
    workdir = tmp_path / "work"
    files = adapter.prepare(ruleset, "minimal", workdir)
    assert files == [workdir / PRELUDE_NAME]


def test_prepare_an_empty_set_needs_allow_empty(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(FileNotFoundError, match=r"no \.zeek script"):
        adapter.prepare(
            Ruleset("zeek-empty", empty, from_image=False), "recommended", tmp_path / "w1"
        )
    files = adapter.prepare(
        Ruleset("zeek-empty", empty, allow_empty=True, from_image=False),
        "recommended",
        tmp_path / "w2",
    )
    assert files == [tmp_path / "w2" / PRELUDE_NAME]


def test_prepare_rejects_a_non_script_file(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    not_a_rule = tmp_path / "x.txt"
    not_a_rule.write_text("nothing", encoding="utf-8")
    with pytest.raises(InvalidValue, match=r"not a \.zeek"):
        adapter.prepare(
            Ruleset("bad", not_a_rule, from_image=False), "recommended", tmp_path / "work"
        )


def test_prepare_rejects_rule_files(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    with pytest.raises(InvalidValue, match="rule_files"):
        adapter.prepare(
            Ruleset("sub", tmp_path / "set" / "zeek", from_image=False, rule_files=("a.so",)),
            "recommended",
            tmp_path / "work",
        )


# --- the Zeek ASCII log parser ---------------------------------------------------


def test_read_zeek_log_rows() -> None:
    fields, rows = read_zeek_log(FIXTURES / BENCH_LOG)
    assert fields == ["pkts_recvd", "pkts_dropped", "pkts_link", "bytes_recvd"]
    assert rows == [
        {"pkts_recvd": "20000", "pkts_dropped": "0", "pkts_link": "0", "bytes_recvd": "1280000"}
    ]


def test_read_zeek_log_unset_and_empty_fields() -> None:
    fields, rows = read_zeek_log(FIXTURES / NOTICE_LOG)
    assert "note" in fields and "src" in fields
    assert len(rows) == 4
    assert rows[0]["fuid"] is None  # the `-` unset field
    assert rows[0]["note"] == "Mbench::Tcp_Syn_With_Payload"


def test_read_zeek_log_rejects_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(InvalidValue, match="unreadable"):
        read_zeek_log(tmp_path / "none.log")


def test_read_zeek_log_rejects_a_non_log(tmp_path: Path) -> None:
    junk = tmp_path / "x.log"
    junk.write_text("not\n#fields\na log\n", encoding="utf-8")
    with pytest.raises(InvalidValue):
        read_zeek_log(junk)


# --- counters and alerts ----------------------------------------------------------


def test_counters_come_from_the_mbench_row(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    _worked_run(adapter, tmp_path)
    counters = adapter.counters()
    assert counters.packets == 20000
    assert counters.bytes == 1280000
    assert counters.drops == 0
    # stats.log's last row lags the tail packet: kept as evidence, not used.
    assert counters.extra["stats_pkts_proc"] == 19999
    assert counters.extra["exit_state"] == "clean"
    assert counters.extra["abnormal_exit"] is False
    # `zeek -Q`'s processing field is the tool's own interval.
    assert counters.extra["processing_s"] == pytest.approx(0.006626)


def test_counters_without_a_run_row_fails(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    workdir = tmp_path / "work"
    workdir.mkdir()
    adapter._run = _Run(workdir, workdir / LOG_NAME, "mbench-zeek-run-test")
    with pytest.raises(RuntimeError, match=r"no.*mbench"):
        adapter.counters()


def test_counters_need_a_run(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="run_offline"):
        _adapter(tmp_path).counters()


def test_alerts_normalise_notice_rows(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    _worked_run(adapter, tmp_path)
    alerts = adapter.alerts()
    assert len(alerts) == 4
    first = alerts[0]
    assert first.rule_id == "Mbench::Tcp_Syn_With_Payload"
    assert first.category == "Mbench::Tcp_Syn_With_Payload"
    assert first.src == "198.18.164.96"
    assert first.dst == "198.19.209.20"
    assert first.proto == "tcp"
    assert first.ts == pytest.approx(1767225600.0)
    for alert in alerts:
        assert alert.rule_id == "Mbench::Tcp_Syn_With_Payload"


def test_alerts_proto_is_the_rules_protocol_not_the_conns(tmp_path: Path) -> None:
    """A notice raised from ``new_packet`` is an ``ip`` detection — the rule's
    protocol (#89's truth gate keys on it), not the conn's transport."""
    rules = tmp_path / "set" / "zeek"
    rules.mkdir(parents=True)
    (rules / "ttl.zeek").write_text(
        "module Mbench;\n"
        "export { redef enum Notice::Type += { Low_Ttl }; }\n"
        "event new_packet(c: connection, p: pkt_hdr) {\n"
        "    NOTICE([$note=Low_Ttl, $conn=c]);\n"
        "}\n",
        encoding="utf-8",
    )
    adapter = _adapter(tmp_path)
    adapter.prepare(Ruleset("zeek-set", rules, from_image=False), "recommended", tmp_path / "work")
    workdir = _worked_run(adapter, tmp_path)
    text = (workdir / NOTICE_LOG).read_text(encoding="utf-8")
    (workdir / NOTICE_LOG).write_text(
        text.replace("Mbench::Tcp_Syn_With_Payload", "Mbench::Low_Ttl"), encoding="utf-8"
    )
    # The fixture rows' conn proto is tcp; the rule's is ip.
    assert {a.proto for a in adapter.alerts()} == {"ip"}


def test_alerts_are_empty_without_a_notice_log(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    workdir = tmp_path / "work"
    workdir.mkdir()
    adapter._run = _Run(workdir, workdir / LOG_NAME, "mbench-zeek-run-test")
    assert adapter.alerts() == []


def test_alerts_skip_a_notice_without_endpoints(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    workdir = _worked_run(adapter, tmp_path)
    rows = (workdir / NOTICE_LOG).read_text(encoding="utf-8")
    rows += (
        "1767225601.0\t-\t-\t-\t-\t-\t-\t-\t-\t-\tMbench::Something\ta notice\t-"
        "\t-\t-\t-\t-\t-\tNotice::ACTION_LOG\t(empty)\t3600.0\t-\t-\t-\t-\t-\n"
    )
    (workdir / NOTICE_LOG).write_text(rows, encoding="utf-8")
    alerts = adapter.alerts()
    assert len(alerts) == 4  # the unattributable notice is not an alert


# --- run_offline -------------------------------------------------------------------


def _spawned_run(tmp_path: Path, profile: str, threads: int = 0) -> RecordingDocker:
    docker = RecordingDocker()
    adapter = ZeekAdapter(ImageRef("zeek-image:tag", DIGEST), docker=docker)
    adapter.prepare(_ruleset(tmp_path), profile, tmp_path / "work")
    pcap = tmp_path / "x.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    handle = adapter.run_offline(pcap, threads, (0, 1))
    handle.wait(5)
    return docker


def test_run_offline_recommended_argv(tmp_path: Path) -> None:
    docker = _spawned_run(tmp_path, "recommended")
    argv = docker.spawned[0]
    assert argv[:2] == ["run", "--rm"]
    name = argv[argv.index("--name") + 1]
    assert name.startswith("mbench-zeek-run-")
    assert "--network" in argv and argv[argv.index("--network") + 1] == "none"
    assert "--cpuset-cpus" in argv and argv[argv.index("--cpuset-cpus") + 1] == "0-1"
    zeek = argv[argv.index("zeek") + 1 :]
    assert "-b" not in zeek
    assert zeek[:5] == ["-D", "-Q", "-r", "/pcap/x.pcap", "local"]
    assert f"/data/{PRELUDE_NAME}" in zeek
    assert "/data/zeek-scripts/syn.zeek" in zeek


def test_run_offline_minimal_is_bare(tmp_path: Path) -> None:
    docker = _spawned_run(tmp_path, "minimal")
    zeek = docker.spawned[0][docker.spawned[0].index("zeek") + 1 :]
    assert "-b" in zeek
    assert "local" not in zeek


def test_run_offline_security_off_loads_no_scripts(tmp_path: Path) -> None:
    docker = RecordingDocker()
    adapter = ZeekAdapter(ImageRef("zeek-image:tag", DIGEST), docker=docker)
    ruleset = _ruleset(tmp_path)
    object.__setattr__(ruleset, "security", False)
    adapter.prepare(ruleset, "recommended", tmp_path / "work")
    pcap = tmp_path / "x.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    adapter.run_offline(pcap, 0, ()).wait(5)
    assert not any("zeek-scripts" in arg for arg in docker.spawned[0])


def test_run_offline_refuses_threads_above_one(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    adapter.prepare(_ruleset(tmp_path), "recommended", tmp_path / "work")
    pcap = tmp_path / "x.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    with pytest.raises(NotImplementedError, match="t1"):
        adapter.run_offline(pcap, 4, ())


def test_run_offline_needs_prepare(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="prepare"):
        _adapter(tmp_path).run_offline(tmp_path / "x.pcap", 0, ())


def test_run_offline_needs_a_real_pcap(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path)
    adapter.prepare(_ruleset(tmp_path), "recommended", tmp_path / "work")
    with pytest.raises(FileNotFoundError, match="pcap"):
        adapter.run_offline(tmp_path / "x.pcap", 0, ())


def test_container_limits_reads_the_cgroup(tmp_path: Path) -> None:
    class LimitsDocker(RecordingDocker):
        def run(self, argv, timeout=None):  # type: ignore[no-untyped-def]
            self.calls.append(list(argv))
            return subprocess.CompletedProcess(list(argv), 0, b"max 100000\n4294967296\n0-3\n", b"")

    adapter = ZeekAdapter(ImageRef("zeek-image:tag", DIGEST), docker=LimitsDocker())
    limits = adapter.container_limits((0, 1, 2, 3))
    assert limits == {"cpu_max": "max 100000", "memory_max": "4294967296", "cpuset_cpus": "0-3"}


def test_container_limits_reports_a_failed_probe(tmp_path: Path) -> None:
    class Failing(RecordingDocker):
        def run(self, argv, timeout=None):  # type: ignore[no-untyped-def]
            return subprocess.CompletedProcess(list(argv), 1, b"", b"")

    adapter = ZeekAdapter(ImageRef("zeek-image:tag", DIGEST), docker=Failing())
    limits = adapter.container_limits(())
    assert sut.is_unavailable(limits["cpu_max"])


# --- rule inventory ----------------------------------------------------------------


def test_rule_inventory_lists_the_notice_types(tmp_path: Path) -> None:
    rules = _adapter(tmp_path).rule_inventory(_ruleset(tmp_path))
    assert len(rules) == 1
    rule = rules[0]
    assert rule.id == "Mbench::Tcp_Syn_With_Payload"
    assert rule.category == "notice"
    assert rule.protocols == ("tcp",)
    assert rule.layer == "L4"
    assert rule.stateful is None


def test_script_inventory_reads_modules_events_types() -> None:
    text = (
        "module Foo;\n"
        "export { redef enum Notice::Type += { One, Two }; }\n"
        "event dns_request(c: connection, msg: dns_msg, query: string) { }\n"
        "event zeek_done() { }\n"
    )
    rules = _script_inventory(text, "x.zeek")
    assert [r.id for r in rules] == ["Foo::One", "Foo::Two"]
    assert rules[0].protocols == ("dns",)
    assert rules[0].layer == "L7-web"


def test_script_inventory_a_packet_event_is_ip() -> None:
    text = "event new_packet(c: connection, p: pkt_desc) { }\nredef enum Notice::Type += { P };\n"
    rules = _script_inventory(text, "x.zeek")
    assert rules[0].protocols == ("ip",)


def test_script_inventory_no_types_is_no_rule() -> None:
    assert _script_inventory("event zeek_init() { }\n", "x.zeek") == []


# --- the tools record ----------------------------------------------------------------


def test_tools_record_passes_the_schema(tmp_path: Path) -> None:
    docker = RecordingDocker()
    adapter = ZeekAdapter(ImageRef("zeek-image:tag", DIGEST), docker=docker)
    adapter.prepare(_ruleset(tmp_path), "recommended", tmp_path / "work")
    record = adapter.tools_record()
    assert record["name"] == "zeek"
    assert record["version"] == "9.0.2"
    assert record["image"] == {"ref": "zeek-image:tag", "digest": DIGEST}
    assert record["ruleset"]["provenance"] == {"from_image": False}
    config = record["config"]
    assert PRELUDE_NAME in config["content"]
    assert "syn.zeek" in config["content"]
    assert tools_record_errors(record) == []


def test_version_comes_from_the_probe_output(tmp_path: Path) -> None:
    adapter = ZeekAdapter(ImageRef("zeek-image:tag", DIGEST), docker=RecordingDocker())
    assert adapter.version() == "9.0.2"


def test_build_flags_are_the_plugin_list(tmp_path: Path) -> None:
    docker = RecordingDocker()
    adapter = ZeekAdapter(ImageRef("zeek-image:tag", DIGEST), docker=docker)
    adapter.prepare(_ruleset(tmp_path), "recommended", tmp_path / "work")
    flags = adapter.tools_record()["build_flags"]
    assert isinstance(flags, dict)
    assert flags.get("Zeek::DNS") is True
    assert flags.get("Zeek::AF_Packet") is True


def test_version_probe_failure_is_a_marker(tmp_path: Path) -> None:
    class Failing(RecordingDocker):
        def run(self, argv, timeout=None):  # type: ignore[no-untyped-def]
            return subprocess.CompletedProcess(list(argv), 1, b"", b"")

    adapter = ZeekAdapter(ImageRef("zeek-image:tag", DIGEST), docker=Failing())
    assert sut.is_unavailable(adapter.version())
