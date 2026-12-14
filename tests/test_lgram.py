"""The LGram move (#57): fork-main pins, P/E selectors, laptop SUT records,
the mmt-probe pause a measured window takes, and the x86 P1 campaigns.

The unit-level tests replay hand-built snapshots holding documentation
values only — the same answers a hybrid Intel laptop gives — so they run
anywhere. The committed campaign files load against an LGram topology.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from campaignfiles import campaign_doc, layout, manifest_entry, write_manifest
from fakeadapter import FakeAdapter
from lgramfixtures import GOLDEN as LGRAM_GOLDEN
from lgramfixtures import replay as lgram_replay
from modelsrc import quiet as quiet_source
from sutfixtures import replay

from mbench import adapters, cores, corpus, hostsrc, matrix, runner, sut, validate

ROOT = Path(__file__).resolve().parent.parent
CLOCK = datetime(2026, 1, 5, 12, 0, 0, tzinfo=UTC)

#: The pins issue #57 moves the image to (task 1).
PROBE_PIN = "5e6ca033febc535c9eecb2c3b7985dfa0b88b281"
SECURITY_PIN = "129ce57c356dc5a0f6f495051c1198e2257be0df"


def test_the_dockerfile_pins_the_fork_main_commits() -> None:
    text = (ROOT / "tools" / "docker" / "mmt-probe" / "Dockerfile").read_text(encoding="utf-8")
    probe = re.search(r"^ARG PROBE_COMMIT=([0-9a-f]{40})", text, re.MULTILINE)
    security = re.search(r"^ARG SECURITY_COMMIT=([0-9a-f]{40})", text, re.MULTILINE)
    assert probe is not None and security is not None
    assert probe.group(1) == PROBE_PIN
    assert security.group(1) == SECURITY_PIN


def test_the_versions_fixture_matches_the_pins() -> None:
    # tests/fixtures/mmt-probe/versions.txt is /opt/mmt/VERSIONS + probe -v
    # of the pinned image: it must name the same commits the Dockerfile pins.
    text = (ROOT / "tests" / "fixtures" / "mmt-probe" / "versions.txt").read_text(encoding="utf-8")
    assert f"security={SECURITY_PIN}" in text
    assert f"probe={PROBE_PIN}" in text


# --- a hand-built hybrid-Intel snapshot ---------------------------------------


def _mini_hybrid() -> dict[str, Any]:
    """A two-CPU hybrid host: cpu0 a P-core thread, cpu8 an E-core.

    Documentation values only; unrecorded paths answer ENOENT, the same as a
    file that does not exist on the host.
    """
    files: dict[str, list[Any]] = {}
    for n in (0, 8):
        d = f"/sys/devices/system/cpu/cpu{n}"
        for name, value in (
            ("cpufreq/cpuinfo_max_freq", "5000000"),
            ("cpufreq/cpuinfo_min_freq", "400000"),
            ("cpufreq/scaling_max_freq", "5000000"),
            ("cpufreq/scaling_min_freq", "400000"),
            ("cpufreq/scaling_driver", "intel_pstate"),
            ("cpufreq/scaling_governor", "powersave"),
            ("cpufreq/energy_performance_preference", "balance_performance"),
            (
                "cpufreq/energy_performance_available_preferences",
                "default performance balance_performance balance_power power",
            ),
            ("topology/physical_package_id", "0"),
        ):
            files[f"{d}/{name}"] = [value]
        files[f"{d}/cache"] = ["index0"]
        for name, value in (
            ("level", "1"),
            ("type", "Data"),
            ("size", "32K"),
            ("ways_of_associativity", "8"),
            ("coherency_line_size", "64"),
            ("shared_cpu_list", str(n)),
        ):
            files[f"{d}/cache/index0/{name}"] = [value]
    files.update(
        {
            "/proc/cpuinfo": [
                "processor\t: 0\nmodel name\t: 13th Gen Intel(R) Core(TM) i7-1360P\n\n"
                "processor\t: 8\nmodel name\t: 13th Gen Intel(R) Core(TM) i7-1360P\n"
            ],
            "/sys/devices/cpu_core/cpus": ["0-7"],
            "/sys/devices/cpu_atom/cpus": ["8-15"],
            "/sys/devices/system/cpu/smt/active": ["1"],
            "/sys/devices/system/cpu/smt/control": ["on"],
            "/sys/devices/system/cpu/isolated": [""],
            "/sys/devices/system/cpu/nohz_full": [""],
            "/sys/devices/system/cpu/intel_pstate/status": ["active"],
            "/sys/devices/system/cpu/intel_pstate/no_turbo": ["0"],
            "/sys/devices/system/cpu/intel_pstate/hwp_dynamic_boost": ["0"],
            "/sys/devices/system/cpu/intel_pstate/max_perf_pct": ["100"],
            "/sys/devices/system/cpu/intel_pstate/min_perf_pct": ["9"],
        }
    )
    return {
        "snapshot_version": 1,
        "constants": {"euid": 1000, "page_size": 4096, "clock_ticks": 100},
        "files": files,
        "dirs": {},
        "links": {},
        "commands": {
            '["lscpu", "-p=CPU,MODELNAME"]': [
                {
                    "returncode": 0,
                    "stdout": "0,13th Gen Intel(R) Core(TM) i7-1360P\n"
                    "8,13th Gen Intel(R) Core(TM) i7-1360P\n",
                    "stderr": "",
                }
            ]
        },
    }


def _collector(data: dict[str, Any]) -> sut.Collector:
    return sut.Collector(hostsrc.SnapshotSource(data), sut.Options())


def test_core_types_split_by_the_sysfs_kind() -> None:
    # The model name is identical on P and E cpus: the class comes from
    # /sys/devices/cpu_core/cpus and cpu_atom/cpus.
    cpu = _collector(_mini_hybrid()).cpu([0, 8])
    kinds = {(t.get("kind"), t["cpus"]) for t in cpu["core_types"]}
    assert kinds == {("p", "0"), ("e", "8")}


def test_intel_pstate_is_recorded() -> None:
    cpu = _collector(_mini_hybrid()).cpu([0, 8])
    assert cpu["intel_pstate"] == {
        "status": "active",
        "no_turbo": False,
        "hwp_dynamic_boost": False,
        "max_perf_pct": 100,
        "min_perf_pct": 9,
    }


def test_intel_pstate_absent_is_a_marker_not_a_value() -> None:
    data = _mini_hybrid()
    data["files"] = {p: v for p, v in data["files"].items() if "/intel_pstate/" not in p}
    cpu = _collector(data).cpu([0, 8])
    assert cpu["intel_pstate"]["unavailable"] == "not_supported"


def test_the_energy_performance_preference_is_recorded_per_core_type() -> None:
    cpu = _collector(_mini_hybrid()).cpu([0, 8])
    for core_type in cpu["core_types"]:
        assert core_type["energy_performance_preference"] == "balance_performance"
        assert core_type["energy_performance_available_preferences"] == [
            "default",
            "performance",
            "balance_performance",
            "balance_power",
            "power",
        ]


def test_epp_absent_is_a_marker_not_a_value() -> None:
    data = _mini_hybrid()
    data["files"] = {p: v for p, v in data["files"].items() if "energy_performance" not in p}
    cpu = _collector(data).cpu([0, 8])
    for core_type in cpu["core_types"]:
        assert core_type["energy_performance_preference"]["unavailable"] == "not_supported"


def _power_snapshot() -> dict[str, Any]:
    return {
        "snapshot_version": 1,
        "constants": {"euid": 1000, "page_size": 4096, "clock_ticks": 100},
        "files": {
            "/sys/class/power_supply/ADP0/type": ["Mains"],
            "/sys/class/power_supply/ADP0/online": ["1"],
            "/sys/class/power_supply/BAT0/type": ["Battery"],
            "/sys/class/power_supply/BAT0/status": ["Not charging"],
            "/sys/class/power_supply/BAT0/capacity": ["95"],
        },
        "dirs": {"/sys/class/power_supply": [["ADP0", "BAT0"]]},
        "links": {},
        "commands": {},
    }


def test_power_source_ac_and_the_supplies() -> None:
    power = _collector(_power_snapshot()).power()
    assert power["source"] == "ac"
    supplies = {s["name"]: s for s in power["supplies"]}
    assert supplies["ADP0"]["type"] == "Mains"
    assert supplies["ADP0"]["online"] is True
    assert supplies["BAT0"]["type"] == "Battery"
    assert supplies["BAT0"]["status"] == "Not charging"


def test_power_source_battery_when_unplugged() -> None:
    data = _power_snapshot()
    data["files"]["/sys/class/power_supply/ADP0/online"] = ["0"]
    assert _collector(data).power()["source"] == "battery"


def test_power_source_unreadable_is_a_marker() -> None:
    data = _power_snapshot()
    data["dirs"] = {}
    assert _collector(data).power()["unavailable"] == "not_supported"


def _throttle(core_types: list[dict[str, Any]], files: dict[str, list[Any]]) -> Any:
    data = {
        "snapshot_version": 1,
        "constants": {"euid": 1000, "page_size": 4096, "clock_ticks": 100},
        "files": files,
        "dirs": {},
        "links": {},
        "commands": {},
    }
    return _collector(data).thermal_throttle(core_types)


def test_thermal_throttle_counters_per_core_type() -> None:
    files: dict[str, list[Any]] = {}
    for n, count in ((0, "67244"), (1, "68000")):
        for name, value in (
            ("core_throttle_count", count),
            ("core_throttle_max_time_ms", "80"),
            ("core_throttle_total_time_ms", "281151"),
            ("package_throttle_count", "3228303"),
            ("package_throttle_max_time_ms", "181"),
            ("package_throttle_total_time_ms", "10364440"),
        ):
            files[f"/sys/devices/system/cpu/cpu{n}/thermal_throttle/{name}"] = [value]
    out = _throttle([{"model_name": "M", "cpus": "0-1"}], files)
    (entry,) = out
    assert entry["cpus"] == "0-1"
    assert entry["core_throttle_count"] == {"min": 67244, "max": 68000, "mean": 67622.0}
    assert entry["package_throttle_total_time_ms"]["min"] == 10364440


def test_thermal_throttle_missing_is_a_marker_not_zero() -> None:
    out = _throttle([{"model_name": "M", "cpus": "0"}], {})
    (entry,) = out
    assert entry["core_throttle_count"]["unavailable"] == "not_supported"
    assert entry["package_throttle_count"]["unavailable"] == "not_supported"


def test_the_running_containers_are_recorded() -> None:
    # a measured window records which background containers shared the host
    data = {
        "snapshot_version": 1,
        "constants": {"euid": 1000, "page_size": 4096, "clock_ticks": 100},
        "files": {"/proc/meminfo": ["MemTotal: 1 kB\nMemAvailable: 1 kB\n"]},
        "dirs": {},
        "links": {},
        "commands": {
            '["docker", "ps", "--format", "{{.Names}}"]': [
                {
                    "returncode": 0,
                    "stdout": "mmt-probe\nmmt-loki\nmmt-grafana\n",
                    "stderr": "",
                }
            ]
        },
    }
    noise = _collector(data).noise([{"model_name": "M", "cpus": "0"}], {}, {})
    assert noise["containers"] == {
        "names": ["mmt-grafana", "mmt-loki", "mmt-probe"],
        "others": 0,
    }


def test_only_the_bench_and_stack_container_names_are_recorded() -> None:
    # review decision 2: mbench-* and mmt-* names publish; every other
    # container is only counted, its name is not recorded.
    data = {
        "snapshot_version": 1,
        "constants": {"euid": 1000, "page_size": 4096, "clock_ticks": 100},
        "files": {"/proc/meminfo": ["MemTotal: 1 kB\nMemAvailable: 1 kB\n"]},
        "dirs": {},
        "links": {},
        "commands": {
            '["docker", "ps", "--format", "{{.Names}}"]': [
                {
                    "returncode": 0,
                    "stdout": "mmt-probe\nmbench-run-1\nollama\nother-app\nmbench-capture-1\n",
                    "stderr": "",
                }
            ]
        },
    }
    noise = _collector(data).noise([{"model_name": "M", "cpus": "0"}], {}, {})
    assert noise["containers"] == {
        "names": ["mbench-capture-1", "mbench-run-1", "mmt-probe"],
        "others": 2,
    }


def test_the_containers_list_without_docker_is_a_marker() -> None:
    data = {
        "snapshot_version": 1,
        "constants": {"euid": 1000, "page_size": 4096, "clock_ticks": 100},
        "files": {},
        "dirs": {},
        "links": {},
        "commands": {},
    }
    noise = _collector(data).noise([{"model_name": "M", "cpus": "0"}], {}, {})
    assert noise["containers"]["unavailable"] == "missing_tool"


# --- the run record's core-type label ------------------------------------------


def test_the_core_type_label_names_the_kind() -> None:
    record = replay()
    core_types = record["host"]["cpu"]["core_types"]
    core_types[0]["kind"] = "p"
    assert runner.core_type(record, [0]) == f"p ({core_types[0]['model_name']})"


# --- the mmt-probe pause of a measured window -----------------------------------


def _docker(calls: list[list[str]], running: bool = True) -> Any:
    def run(
        argv: Sequence[str], timeout: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        calls.append(list(argv))
        if argv[0] == "inspect":
            if not running:
                return subprocess.CompletedProcess(argv, 1, b"", b"No such container")
            return subprocess.CompletedProcess(argv, 0, b"true false\n", b"")
        return subprocess.CompletedProcess(argv, 0, argv[-1].encode() + b"\n", b"")

    return run


def _quiet_campaign(tmp_path: Path) -> matrix.Campaign:
    doc = campaign_doc([{"label": "x"}], quiet_host=True)
    parts = layout(tmp_path, doc)
    return matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])


def _run(campaign: matrix.Campaign, tmp_path: Path, **kwargs: Any) -> runner.CampaignOutcome:
    logs: list[str] = []
    outcome = runner.run_campaign(
        campaign,
        results_dir=tmp_path / "results",
        adapters={"fake": FakeAdapter},
        collect=kwargs.pop("collect", replay),
        model_source=kwargs.pop("model_source", quiet_source()),
        clock=lambda: CLOCK,
        monotonic=iter(range(10**6)).__next__,
        out=logs.append,
        err=logs.append,
        **kwargs,
    )
    outcome.logs = logs  # type: ignore[attr-defined]
    return outcome


def test_quiet_host_pauses_the_stack_probe_and_unpauses_in_the_finally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)
    calls: list[list[str]] = []
    outcome = _run(_quiet_campaign(tmp_path), tmp_path, docker_run=_docker(calls))
    argv0 = [c[0] for c in calls]
    assert argv0 == ["inspect", "pause", "unpause"]
    assert calls[0][-1] == "mmt-probe" and calls[1][-1] == "mmt-probe"
    assert outcome.valid == 1


def test_quiet_host_unpauses_when_the_campaign_is_interrupted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)
    calls: list[list[str]] = []

    def boom() -> dict[str, Any]:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        _run(
            _quiet_campaign(tmp_path),
            tmp_path,
            collect=boom,
            docker_run=_docker(calls),
        )
    assert [c[0] for c in calls] == ["inspect", "pause", "unpause"]


def test_quiet_host_without_the_stack_pauses_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)
    calls: list[list[str]] = []
    _run(_quiet_campaign(tmp_path), tmp_path, docker_run=_docker(calls, running=False))
    assert [c[0] for c in calls] == ["inspect"]


def test_a_non_quiet_campaign_never_calls_docker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)
    parts = layout(tmp_path, campaign_doc([{"label": "x"}]))
    campaign = matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])
    calls: list[list[str]] = []
    _run(campaign, tmp_path, docker_run=_docker(calls))
    assert calls == []


# --- the x86 P1 campaigns --------------------------------------------------------


def _lgram_topology() -> Any:
    """The LGram core topology: 4 P-cores x2 threads (0-7), 8 E-cores (8-15)."""
    return cores.Topology(
        models={"13th Gen Intel(R) Core(TM) i7-1360P": tuple(range(16))},
        kinds={"p": tuple(range(8)), "e": tuple(range(8, 16))},
        siblings={n: (n - n % 2, n - n % 2 + 1) if n < 8 else (n,) for n in range(16)},
    )


def test_the_x86_campaign_files_validate() -> None:
    manifest = ROOT / "corpus" / "manifest.yaml"
    for name in ("p1-headline-x86", "p1-synthetic-x86"):
        doc = yaml.safe_load((ROOT / "campaigns" / f"{name}.yaml").read_text(encoding="utf-8"))
        problems = validate.campaign_errors(doc, manifest_path=manifest)
        # c-benign is the pending label on a host that has not captured it —
        # the only problem the headline file may carry (as on dgx-spark).
        allowed = "corpus[0].label" if name == "p1-headline-x86" else None
        assert problems == [p for p in problems if p.startswith(allowed or "\0")], problems


def test_the_committed_p1_synthetic_x86_loads_on_lgram(tmp_path: Path) -> None:
    rules_dir = ROOT / "local" / "rulesets" / "mmt-security"
    stubs: list[Path] = []
    if not rules_dir.is_dir():
        rules_dir.mkdir(parents=True)
        stubs = [rules_dir / f"rule-{i}.so" for i in range(94)]
        for stub in stubs:
            stub.touch()
    data = tmp_path / "corpus" / "data"
    small = data / "c-small.pcap"
    large = data / "c-large.pcap"
    data.mkdir(parents=True)
    corpus.generate(corpus.SETS["c-small"], 0, 200, 8, small)
    corpus.generate(corpus.SETS["c-large"], 0, 50, 8, large)
    manifest = write_manifest(
        tmp_path / "corpus",
        [
            manifest_entry("c-small", small, tmp_path / "corpus"),
            manifest_entry("c-large", large, tmp_path / "corpus"),
        ],
    )
    try:
        campaign = matrix.load(
            ROOT / "campaigns" / "p1-synthetic-x86.yaml",
            manifest_path=manifest,
            topology=_lgram_topology(),
        )
    finally:
        for stub in stubs:
            stub.unlink(missing_ok=True)
        if stubs:
            rules_dir.rmdir()
    # r0/r0b at t0 + r-all at t1/t2 on each of 2 corpora and 2 series = 16
    assert len(campaign.cells) == 16
    assert {cell.cpuset for cell in campaign.cells if cell.threads == 1} == {(0,), (8,)}
    # t2 spreads one hardware thread per physical core on the P series.
    assert (0, 2, 4, 6) in {cell.cpuset for cell in campaign.cells if cell.threads == 2}
    assert (8, 9, 10, 11) in {cell.cpuset for cell in campaign.cells if cell.threads == 2}
    verdict = campaign.verdict_cell
    assert verdict == {
        "ruleset": "r-all",
        "corpus": "c-small",
        "threads": 1,
        "cpuset": "0",
    }


# --- the LGram fixture -----------------------------------------------------------


@pytest.fixture(scope="module")
def lgram_record() -> dict[str, Any]:
    return lgram_replay()


def test_the_lgram_fixture_replays_the_golden(lgram_record: dict[str, Any]) -> None:
    import json
    import os

    text = json.dumps(lgram_record, indent=2, ensure_ascii=False) + "\n"
    if os.environ.get("MBENCH_REGEN_FIXTURES") == "1":
        LGRAM_GOLDEN.write_text(text, encoding="utf-8")
    assert LGRAM_GOLDEN.read_text(encoding="utf-8") == text


def test_the_lgram_fixture_record_is_valid(lgram_record: dict[str, Any]) -> None:
    assert validate.sut_errors(lgram_record) == []


def test_the_lgram_fixture_records_the_intel_hybrid_fields(
    lgram_record: dict[str, Any],
) -> None:
    cpu = lgram_record["host"]["cpu"]
    kinds = {t["cpus"]: t["kind"] for t in cpu["core_types"]}
    assert kinds == {"0-7": "p", "8-15": "e"}
    for entry in cpu["core_types"]:
        assert entry["energy_performance_preference"] == "balance_performance"
        assert "performance" in entry["energy_performance_available_preferences"]
    pstate = cpu["intel_pstate"]
    assert pstate["status"] == "active" and pstate["no_turbo"] is False
    noise = lgram_record["noise"]
    names = {s["name"] for s in noise["power"]["supplies"]}
    assert "BAT0" in names and noise["power"]["source"] == "ac"
    # only the stack's names publish; every other container is counted.
    containers = noise["containers"]
    assert containers["names"] == sorted(containers["names"])
    assert "mmt-probe" in containers["names"]
    assert all(n.startswith(("mbench-", "mmt-")) for n in containers["names"])
    assert containers["others"] == 6
    for entry in noise["thermal_throttle"]:
        assert set(entry) >= {"cpus", "core_throttle_count"}
