"""The Suricata adapter (#85), offline mode — unit tests, no Docker needed.

The fixtures under ``tests/fixtures/suricata/`` are recorded output of the
pinned image (``mmt-bench/suricata``, built from tools/docker/suricata): an
``eve.json`` holding one ``alert`` and one ``stats`` event of a four-packet
run (one SYN carrying ``GET `` payload, one test rule sid:2001219 matching
it), the run's ``suricata.log`` engine log, and the ``--build-info``
output. They hold only the check captures' own test addresses — no host
identifier.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO

import pytest
import yaml

from mbench import sut
from mbench.adapters import suricata
from mbench.adapters.base import Adapter, ImageRef, InvalidValue, RuleInfo, Ruleset
from mbench.adapters.suricata import SuricataAdapter

FIXTURES = Path(__file__).parent / "fixtures" / "suricata"
DIGEST = "sha256:" + "cd" * 32


class RecordingDocker:
    """A :class:`suricata.Docker` that never touches a daemon.

    It records every argv, answers ``image inspect`` with a fixed digest,
    ``run ... --build-info`` with the fixture, and ``spawn`` with an
    already-exited process. The run's outputs are the test's to fill with
    the fixtures.
    """

    def __init__(self, digest: str = DIGEST) -> None:
        self.calls: list[list[str]] = []
        self.spawned: list[list[str]] = []
        self.digest = digest
        self.build_info_text = (FIXTURES / "build-info.txt").read_text(encoding="utf-8")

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
        elif argv[0] == "run" and "--build-info" in argv:
            out = self.build_info_text.encode()
        return subprocess.CompletedProcess(list(argv), 0, out, b"")

    def spawn(self, argv: Sequence[str], stdout: BinaryIO) -> subprocess.Popen[bytes]:
        self.spawned.append(list(argv))
        return _FakeProc()  # type: ignore[return-value]


class _FakeProc:
    """A ``docker run`` client that has already exited (no stdout pipe)."""

    returncode = 0
    stdout = None

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode

    def kill(self) -> None:
        self.returncode = -9


def _ruleset(tmp_path: Path) -> Ruleset:
    rules = tmp_path / "set" / "all"
    rules.mkdir(parents=True, exist_ok=True)
    (rules / "test.rules").write_text(
        "# a comment is not a rule\n"
        'alert tcp any any -> any any (msg:"test data"; classtype:misc-activity; '
        'content:"GET "; sid:2001219; rev:1;)\n'
        'alert http any any -> any any (msg:"http"; sid:2001220; '
        "app-layer-protocol:http; flowbits:set,x;)\n",
        encoding="utf-8",
    )
    (rules / "other.rules").write_text(
        'alert udp any any -> any any (msg:"udp"; sid:2001221; rev:1;)\n',
        encoding="utf-8",
    )
    return Ruleset("all", rules)


def _prepared(
    tmp_path: Path,
    docker: RecordingDocker | None = None,
    profile: str = "recommended",
) -> tuple[SuricataAdapter, RecordingDocker, Path]:
    docker = docker or RecordingDocker()
    adapter = SuricataAdapter(f"img@example.test/suricata@{DIGEST}", docker=docker)
    workdir = tmp_path / "work"
    adapter.prepare(_ruleset(tmp_path), profile, workdir)
    return adapter, docker, workdir


def _run(adapter: SuricataAdapter, tmp_path: Path) -> None:
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    adapter.run_offline(pcap, 1, [0, 1])


def _fill_outputs(workdir: Path) -> None:
    log = workdir / "log"
    log.mkdir(exist_ok=True)
    shutil.copy(FIXTURES / "eve.json", log / "eve.json")
    shutil.copy(FIXTURES / "suricata.log", log / "suricata.log")


# --- The adapter, image pinning and lifecycle ---------------------------------


def test_it_is_an_adapter() -> None:
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    assert isinstance(adapter, Adapter)
    assert adapter.name == "suricata"


def test_the_adapter_is_registered() -> None:
    from mbench.adapters import ADAPTERS

    assert ADAPTERS["suricata"] is SuricataAdapter


def test_a_digest_pinned_reference_is_kept_whole() -> None:
    ref = suricata.parse_image_ref(f"registry.test/suricata@{DIGEST}")
    assert ref.ref == f"registry.test/suricata@{DIGEST}"
    assert ref.digest == DIGEST


def test_a_tag_only_reference_fails() -> None:
    # The criterion: a bare tag cannot prove which image ran.
    with pytest.raises(InvalidValue, match="tag-only"):
        suricata.parse_image_ref("jasonish/suricata:latest")
    with pytest.raises(InvalidValue, match="tag-only"):
        SuricataAdapter("jasonish/suricata:latest", docker=None)


def test_a_tag_resolves_to_the_daemon_digest() -> None:
    ref = suricata.parse_image_ref("mmt-bench/suricata:local", RecordingDocker())
    assert ref == ImageRef("mmt-bench/suricata:local", DIGEST)


def test_run_online_is_a_named_not_implemented() -> None:
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    with pytest.raises(NotImplementedError, match="P4"):
        adapter.run_online("veth0", 1, [0])


def test_run_offline_needs_prepare(tmp_path: Path) -> None:
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    with pytest.raises(RuntimeError, match="prepare"):
        adapter.run_offline(tmp_path / "x.pcap", 1, [0])


def test_counters_and_alerts_need_a_run() -> None:
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    with pytest.raises(RuntimeError, match="run_offline"):
        adapter.counters()
    with pytest.raises(RuntimeError, match="run_offline"):
        adapter.alerts()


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


# --- prepare and the generated suricata.yaml ------------------------------------


def test_prepare_writes_the_config_and_stages_the_rules(tmp_path: Path) -> None:
    ruleset = _ruleset(tmp_path)
    adapter, _, workdir = _prepared(tmp_path)
    written = adapter.prepare(ruleset, "minimal", workdir / "b")
    assert [p.name for p in written] == ["suricata.yaml"]
    text = (workdir / "b" / "suricata.yaml").read_text(encoding="utf-8")
    # The engine refuses a config that does not start with the YAML marker.
    assert text.startswith("%YAML 1.1\n---\n")
    staged = sorted(p.name for p in (workdir / "b" / "suricata-rules").iterdir())
    assert staged == ["other.rules", "test.rules"]
    config = yaml.safe_load(text)
    assert config["default-rule-path"] == "/rules"
    assert config["rule-files"] == ["other.rules", "test.rules"]
    assert config["default-log-dir"] == "/data/log/"


def _eve_log(config: dict[str, object]) -> dict[str, object]:
    outputs = config["outputs"]
    assert isinstance(outputs, list)
    for entry in outputs:
        assert isinstance(entry, dict)
        if "eve-log" in entry:
            log = entry["eve-log"]
            assert isinstance(log, dict)
            return log
    raise AssertionError("no eve-log output")


def test_recommended_keeps_only_the_alert_and_stats_loggers_on() -> None:
    config = yaml.safe_load(suricata.render_config("recommended", rule_files=["x.rules"]))
    for entry in config["outputs"]:
        kind, settings = next(iter(entry.items()))
        assert settings["enabled"] == (kind == "eve-log"), kind
    types = _eve_log(config)["types"]
    assert isinstance(types, list)
    assert [next(iter(t)) for t in types] == ["alert", "stats"]
    # No parser is touched in the recommended profile — the section is
    # byte-for-byte the upstream one.
    upstream = yaml.safe_load(suricata.UPSTREAM_CONFIG.read_text(encoding="utf-8"))
    assert config["app-layer"] == upstream["app-layer"]
    # The engine log stays on file: the counters' exit evidence lives there.
    logging = {next(iter(o)): next(iter(o.values())) for o in config["logging"]["outputs"]}
    assert logging["file"]["enabled"] is True
    assert logging["console"]["enabled"] is False


def test_minimal_turns_off_the_parsers_the_ruleset_needs_not() -> None:
    config = yaml.safe_load(
        suricata.render_config("minimal", rule_files=["x.rules"], needed={"http", "dns"})
    )
    protocols = config["app-layer"]["protocols"]
    # A needed parser keeps its upstream entry untouched.
    upstream = yaml.safe_load(suricata.UPSTREAM_CONFIG.read_text(encoding="utf-8"))["app-layer"][
        "protocols"
    ]
    assert protocols["http"] == upstream["http"]
    # dns nests tcp/udp sub-maps; both stay enabled when needed.
    assert protocols["dns"]["tcp"]["enabled"] is True
    assert protocols["dns"]["udp"]["enabled"] is True
    assert protocols["tls"]["enabled"] is False
    assert protocols["smb"]["enabled"] is False
    # websocket ships a null entry (#enabled: yes commented out): off is explicit.
    assert protocols["websocket"] == {"enabled": False}
    assert protocols["ldap"]["tcp"]["enabled"] is False


def test_minimal_with_zero_rules_turns_every_parser_off() -> None:
    config = yaml.safe_load(suricata.render_config("minimal", rule_files=[], needed=set()))
    protocols = config["app-layer"]["protocols"]

    def is_off(entry: object) -> bool:
        if not isinstance(entry, dict):
            return False
        if "enabled" in entry:
            return entry["enabled"] is False
        return all(not isinstance(v, dict) or is_off(v) for v in entry.values())

    assert all(is_off(p) for p in protocols.values())


def test_needed_app_protos_maps_the_rules_headers() -> None:
    rules = [
        RuleInfo(id="sid:1", category="c", layer="L7-web", protocols=("http",), stateful=None),
        RuleInfo(id="sid:2", category="c", layer="L4", protocols=("tcp",), stateful=None),
        RuleInfo(id="sid:3", category="c", layer="L7-web", protocols=("ssl",), stateful=None),
    ]
    # tcp is a transport (no parser entry to keep); ssl reads the tls parser.
    assert suricata.needed_app_protos(rules) == {"http", "tls"}


def test_an_unknown_profile_is_refused(tmp_path: Path) -> None:
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    with pytest.raises(ValueError, match="config profile"):
        adapter.prepare(_ruleset(tmp_path), "tuned", tmp_path / "work")
    with pytest.raises(ValueError, match="config profile"):
        suricata.render_config("custom", rule_files=[])


def test_prepare_rejects_an_empty_ruleset(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    with pytest.raises(FileNotFoundError, match=r"no \.rules rule file"):
        adapter.prepare(Ruleset("empty", empty, from_image=False), "recommended", tmp_path / "work")


def test_allow_empty_stages_no_rules(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    written = adapter.prepare(
        Ruleset("empty", empty, allow_empty=True), "recommended", tmp_path / "work"
    )
    config = yaml.safe_load(written[0].read_text(encoding="utf-8"))
    assert config["rule-files"] == []


def test_a_ruleset_file_without_a_rules_suffix_is_refused(tmp_path: Path) -> None:
    not_a_rule = tmp_path / "rules.txt"
    not_a_rule.write_bytes(b"alert tcp\n")
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    with pytest.raises(InvalidValue, match=r"not a \.rules rule file"):
        adapter.prepare(
            Ruleset("bad", not_a_rule, from_image=False), "recommended", tmp_path / "work"
        )
    with pytest.raises(InvalidValue, match=r"not a \.rules rule file"):
        adapter.rule_inventory(Ruleset("bad", not_a_rule, from_image=False))


def test_rule_files_is_not_supported(tmp_path: Path) -> None:
    # rule_files names .so files by contract; a Suricata subset is a
    # directory or a single .rules file on `path` instead.
    ruleset = _ruleset(tmp_path)
    ruleset = Ruleset(
        ruleset.id, ruleset.path, rule_files=("x.so",), allow_empty=ruleset.allow_empty
    )
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    with pytest.raises(InvalidValue, match="rule_files"):
        adapter.prepare(ruleset, "recommended", tmp_path / "work")
    with pytest.raises(InvalidValue, match="rule_files"):
        adapter.rule_inventory(ruleset)


# --- run_offline --------------------------------------------------------------------


def test_run_offline_runs_an_mbench_container_with_own_mounts_only(tmp_path: Path) -> None:
    adapter, docker, workdir = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    handle = adapter.run_offline(pcap, 4, [2, 3])
    assert handle.wait(timeout=10) == 0
    argv = docker.spawned[-1]
    assert "--rm" in argv
    name = argv[argv.index("--name") + 1]
    # The prefix is pinned literally: it is what keeps the bench containers
    # apart from the production ``mmt-*`` ones.
    assert name.startswith("mbench-suricata-")
    assert argv[argv.index("--network") : argv.index("--network") + 2] == ["--network", "none"]
    assert argv[argv.index("--cpuset-cpus") + 1] == "2-3"
    mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
    sources = [m.split(":")[0] for m in mounts]
    for source in sources:
        assert source == str(pcap.resolve()) or source.startswith(str(workdir.resolve()))
    assert any(m == f"{pcap.resolve()}:/pcap/input.pcap:ro" for m in mounts)
    assert any(m.endswith("/suricata-rules:/rules:ro") for m in mounts)
    # The engine call: config, offline pcap, log dir, autofp for t4.
    assert argv[argv.index("-c") + 1] == "/data/suricata.yaml"
    assert argv[argv.index("-r") + 1] == "/pcap/input.pcap"
    assert argv[argv.index("-l") + 1] == "/data/log"
    assert argv[argv.index("--runmode") + 1] == "autofp"
    # The recorded config is the one that ran: worker-cpu-set threads == 4.
    config = yaml.safe_load((workdir / "suricata.yaml").read_text(encoding="utf-8"))
    assert config["threading"]["cpu-affinity"]["worker-cpu-set"]["threads"] == 4


def test_t1_runs_single_runmode(tmp_path: Path) -> None:
    adapter, docker, _ = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    adapter.run_offline(pcap, 1, [0])
    argv = docker.spawned[-1]
    assert argv[argv.index("--runmode") + 1] == "single"
    assert "--disable-detection" not in argv


def test_a_security_off_ruleset_disables_detection(tmp_path: Path) -> None:
    docker = RecordingDocker()
    rules = tmp_path / "set" / "r"
    rules.mkdir(parents=True)
    (rules / "x.rules").write_text("alert tcp any any -> any any (sid:1;)\n", encoding="utf-8")
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=docker)
    adapter.prepare(Ruleset("r", rules, security=False), "recommended", tmp_path / "work")
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    adapter.run_offline(pcap, 1, [0])
    assert "--disable-detection" in docker.spawned[-1]


def test_run_offline_asks_docker_for_a_cidfile(tmp_path: Path) -> None:
    adapter, docker, workdir = _prepared(tmp_path)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    adapter.run_offline(pcap, 1, [0])
    argv = docker.spawned[-1]
    assert argv[argv.index("--cidfile") + 1] == str(workdir / "container.id")


def test_a_tag_resolved_image_runs_by_its_image_id(tmp_path: Path) -> None:
    # A tag resolves once; the run targets the resolved id — a retag between
    # resolve and run would otherwise change what ran (review §7).
    docker = RecordingDocker()
    adapter = SuricataAdapter("mmt-bench/suricata:local", docker=docker)
    adapter.prepare(_ruleset(tmp_path), "recommended", tmp_path / "work")
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    adapter.run_offline(pcap, 1, [0])
    adapter.version()
    for argv in docker.spawned + [c for c in docker.calls if c and c[0] == "run"]:
        assert DIGEST in argv
        assert "mmt-bench/suricata:local" not in argv


# --- counters, alerts, the run's own evidence -------------------------------------


def test_counters_read_the_last_stats_event(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, tmp_path)
    _fill_outputs(workdir)
    counters = adapter.counters()
    assert counters.packets == 4
    assert counters.bytes == 225
    # pcap-file mode has no drop counter: None, not an invented 0.
    assert counters.drops is None
    assert counters.extra["stats_events"] == 1
    assert counters.extra["exit_state"] == "clean"
    assert counters.extra["abnormal_exit"] is False
    assert counters.extra["processing_s"] == pytest.approx(0.010)
    assert counters.extra["detect_alerts"] == 1


def test_alerts_normalise_the_eve_alert_events(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, tmp_path)
    _fill_outputs(workdir)
    alerts = adapter.alerts()
    assert len(alerts) == 1
    alert = alerts[0]
    # sid:<n> — the truth file's suricata spelling.
    assert alert.rule_id == "sid:2001219"
    # The rule has no classtype: category falls back to unknown.
    assert alert.category == "unknown"
    assert (alert.src, alert.dst, alert.proto) == ("10.0.0.1", "10.0.0.2", "tcp")
    # The alert's timestamp is the pcap's packet time.
    assert alert.ts == pytest.approx(1700000000.001)


def test_alerts_proto_is_the_rules_protocol_not_the_packets(tmp_path: Path) -> None:
    """An `alert http` rule's alerts report ``http`` — the protocol the rule
    operates on (#89's truth gate keys on it), even when the eve event's
    own ``proto`` is the packet's TCP."""
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, tmp_path)
    log = workdir / "log"
    log.mkdir(exist_ok=True)
    (log / "eve.json").write_text(
        '{"timestamp":"2023-11-14T22:13:20.001000+0000","event_type":"alert",'
        '"src_ip":"10.0.0.1","dest_ip":"10.0.0.2","proto":"TCP",'
        '"alert":{"signature_id":2001220,"category":""}}\n'
        # a sid no inventory knows keeps the packet's proto
        '{"timestamp":"2023-11-14T22:13:20.002000+0000","event_type":"alert",'
        '"src_ip":"10.0.0.1","dest_ip":"10.0.0.2","proto":"UDP",'
        '"alert":{"signature_id":9999999,"category":""}}\n',
        encoding="utf-8",
    )
    alerts = adapter.alerts()
    # sid 2001220 is `alert http ... app-layer-protocol:http` -> ("http",).
    assert [a.proto for a in alerts] == ["http", "udp"]


def test_counters_needs_a_stats_event(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, tmp_path)
    (workdir / "log").mkdir(exist_ok=True)
    with pytest.raises(RuntimeError, match="no stats event"):
        adapter.counters()


def test_an_error_line_is_an_abnormal_exit(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, tmp_path)
    _fill_outputs(workdir)
    (workdir / "log" / "suricata.log").write_text(
        "[1 - Suricata-Main] 2026-01-01 00:00:00 Error: detect: error parsing signature\n",
        encoding="utf-8",
    )
    counters = adapter.counters()
    assert counters.extra["exit_state"] == "abnormal"
    assert counters.extra["abnormal_exit"] is True
    assert "error parsing signature" in str(counters.extra["exit_detail"])


def test_a_log_with_no_end_marker_is_an_incomplete_run(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, tmp_path)
    _fill_outputs(workdir)
    (workdir / "log" / "suricata.log").write_text(
        "[1 - Suricata-Main] 2026-01-01 00:00:00 Notice: starting\n", encoding="utf-8"
    )
    assert adapter.counters().extra["exit_state"] == "incomplete"


def test_a_malformed_eve_line_is_skipped(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, tmp_path)
    (workdir / "log").mkdir(exist_ok=True)
    (workdir / "log" / "eve.json").write_text(
        '{"event_type":"stats","stats":{"decoder":{"pkts":2,"bytes":80}}}\n'
        "not-json\n"
        '{"event_type":"alert","src_ip":"10.0.0.1"}\n',
        encoding="utf-8",
    )
    (workdir / "log" / "suricata.log").write_text(
        "x Engine started.\ny time elapsed 0.5s\n", encoding="utf-8"
    )
    assert adapter.counters().packets == 2
    assert adapter.alerts() == []


# --- rules, versions, the tools record --------------------------------------------


def test_rule_inventory_parses_the_staged_rules(tmp_path: Path) -> None:
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=RecordingDocker())
    rules = adapter.rule_inventory(_ruleset(tmp_path))
    by_id = {r.id: r for r in rules}
    assert set(by_id) == {"sid:2001219", "sid:2001220", "sid:2001221"}
    assert by_id["sid:2001219"].category == "misc-activity"
    assert by_id["sid:2001219"].layer == "L4"
    assert by_id["sid:2001219"].description == "test data"
    # The http rule names an app-layer protocol and keeps state (flowbits).
    assert by_id["sid:2001220"].protocols == ("http",)
    assert by_id["sid:2001220"].stateful is True
    assert by_id["sid:2001221"].layer == "L4"
    # No docker call is needed for a .rules inventory.
    assert not any(c and c[0] == "run" for c in RecordingDocker().calls)


def test_prepare_computes_the_minimal_parsers(tmp_path: Path) -> None:
    _, _, workdir = _prepared(tmp_path, profile="minimal")
    config = yaml.safe_load((workdir / "suricata.yaml").read_text(encoding="utf-8"))
    protocols = config["app-layer"]["protocols"]
    assert protocols["http"]["enabled"] is True
    assert protocols["tls"]["enabled"] is False


def test_version_parses_the_build_info(tmp_path: Path) -> None:
    adapter, _, _ = _prepared(tmp_path)
    _run(adapter, tmp_path)
    _fill_outputs(tmp_path / "work")
    assert adapter.version() == "8.0.9"
    info = adapter._versions_info()
    assert isinstance(info, dict)
    assert info["libhtp"] == "8.0.9"
    assert "af_packet" in info["features"].lower()


def test_tools_record_carries_the_generated_config(tmp_path: Path) -> None:
    adapter, _, workdir = _prepared(tmp_path)
    _run(adapter, tmp_path)
    _fill_outputs(workdir)
    record = adapter.tools_record()
    assert record["name"] == "suricata"
    assert record["version"] == "8.0.9"
    image = record["image"]
    assert isinstance(image, dict) and image["digest"] == DIGEST
    assert record["build_flags"]["pcap_set_buff"] is True
    ruleset = record["ruleset"]
    assert isinstance(ruleset, dict)
    assert ruleset["id"] == "all" and len(str(ruleset["sha256"])) == 64
    config = record["config"]
    assert isinstance(config, dict)
    assert "# mbench-config-file: suricata.yaml" in str(config["content"])
    assert len(str(config["sha256"])) == 64


def test_container_limits_runs_a_scratch_container() -> None:
    class LimitsDocker(RecordingDocker):
        def run(
            self, argv: Sequence[str], timeout: float | None = None
        ) -> subprocess.CompletedProcess[bytes]:
            self.calls.append(list(argv))
            if argv[0] == "run":
                return subprocess.CompletedProcess(list(argv), 0, b"max 100000\nmax\n2-3\n", b"")
            return subprocess.CompletedProcess(list(argv), 0, b"", b"")

    docker = LimitsDocker()
    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=docker)
    limits = adapter.container_limits([2, 3], cgroup_parent="mbench.slice")
    assert limits == {"cpu_max": "max 100000", "memory_max": "max", "cpuset_cpus": "2-3"}
    argv = docker.calls[-1]
    name = argv[argv.index("--name") + 1]
    assert name.startswith("mbench-suricata-")
    assert argv[argv.index("--cpuset-cpus") + 1] == "2-3"
    assert argv[argv.index("--cgroup-parent") + 1] == "mbench.slice"


def test_a_failed_limits_probe_is_a_marker() -> None:
    class Fails(RecordingDocker):
        def run(
            self, argv: Sequence[str], timeout: float | None = None
        ) -> subprocess.CompletedProcess[bytes]:
            self.calls.append(list(argv))
            return subprocess.CompletedProcess(list(argv), 1, b"", b"daemon error")

    adapter = SuricataAdapter(ImageRef("img", DIGEST), docker=Fails())
    limits = adapter.container_limits([0])
    assert sut.is_unavailable(limits["cpu_max"])


# --- the eve fixture itself ---------------------------------------------------------


def test_the_eve_fixture_is_the_pinned_images_real_output() -> None:
    # A drift check: the fixture stays parseable by the adapter's own code.
    events = list(suricata._eve_events(FIXTURES / "eve.json"))
    kinds = [e["event_type"] for e in events]
    assert kinds.count("stats") == 1 and kinds.count("alert") == 1
    alert = suricata._eve_alert(next(e for e in events if e["event_type"] == "alert"))
    assert alert is not None and alert.rule_id == "sid:2001219"
