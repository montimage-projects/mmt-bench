"""The collector on the replayed dgx-spark snapshot: sections, markers, sut_hash."""

from __future__ import annotations

import copy
import json
import os
import re
from typing import Any

import pytest
from modelsrc import ModelSource
from modelsrc import quiet as quiet_source
from sutfixtures import ALIAS, GOLDEN, SOURCES, replay, snapshot

from mbench import hostsrc, sut, validate

#: The §B4 sections a record must carry.
SECTIONS = ("host", "os", "nics", "container_runtime", "tools", "noise", "harness", "sut_hash")


@pytest.fixture(scope="module")
def record() -> dict[str, Any]:
    return replay()


def test_golden_record_matches_replay(record: dict[str, Any]) -> None:
    text = json.dumps(record, indent=2, ensure_ascii=False) + "\n"
    if os.environ.get("MBENCH_REGEN_FIXTURES") == "1":
        GOLDEN.write_text(text, encoding="utf-8")
    assert GOLDEN.read_text(encoding="utf-8") == text


def test_record_is_complete_and_valid(record: dict[str, Any]) -> None:
    for section in SECTIONS:
        assert section in record
    assert validate.sut_errors(record) == []


def test_heterogeneous_cpu_by_core_type(record: dict[str, Any]) -> None:
    cpu = record["host"]["cpu"]
    assert cpu["logical_cpus"] == 20
    types = {t["model_name"]: t for t in cpu["core_types"]}
    assert set(types) == {"Cortex-X925", "Cortex-A725"}
    x925, a725 = types["Cortex-X925"], types["Cortex-A725"]
    assert (x925["count"], x925["cpus"]) == (10, "5-9,15-19")
    assert (a725["count"], a725["cpus"]) == (10, "0-4,10-14")
    assert (x925["cpuinfo_max_mhz"], x925["cpuinfo_min_mhz"]) == (3900, 1378)
    assert (a725["cpuinfo_max_mhz"], a725["cpuinfo_min_mhz"]) == (2808, 338)
    assert x925["midr"].endswith("410fd851") and a725["midr"].endswith("410fd871")
    l2 = {name: next(c for c in t["caches"] if c["level"] == 2) for name, t in types.items()}
    assert l2["Cortex-X925"]["size_kib"] == 2048
    assert l2["Cortex-A725"]["size_kib"] == 512
    assert x925["governor"] == "performance"
    assert cpu["boost"] is False
    assert cpu["smt"] == {"control": "notsupported", "active": False}
    assert cpu["isolated"] == "" and cpu["nohz_full"] == ""


def test_l3_differs_per_cluster_and_is_listed(record: dict[str, Any]) -> None:
    # dgx-spark: the L3 is 8 MiB on CPUs 0-9 and 16 MiB on 10-19, within each type.
    x925 = next(t for t in record["host"]["cpu"]["core_types"] if t["model_name"] == "Cortex-X925")
    assert x925["nonuniform_fields"] == ["caches"]
    l3 = {
        v["cpus"]: next(c["size_kib"] for c in v["value"] if c["level"] == 3)
        for v in x925["variants"]["caches"]
    }
    assert l3 == {"5-9": 8192, "15-19": 16384}
    assert record["host"]["cpu"]["cache_totals"]["L3"] == {"instances": 2, "total_kib": 24576}


def test_host_memory_numa_dmi(record: dict[str, Any]) -> None:
    host = record["host"]
    assert host["architecture"] == "aarch64"
    assert host["dmi"]["product_name"] == "NVIDIA_DGX_Spark"
    assert host["dmi"]["sys_vendor"] == "NVIDIA"
    assert not any("serial" in key or "uuid" in key for key in host["dmi"])
    assert host["numa"]["nodes"] == [{"node": 0, "cpus": "0-19", "mem_total_kib": 125507832}]
    memory = host["memory"]
    assert memory["total_kib"] == 125507832
    assert memory["transparent_hugepage"] == {"enabled": "madvise", "defrag": "madvise"}
    assert memory["hugepages"]["default_size_kib"] == 2048
    assert {p["size_kib"] for p in memory["hugepages"]["pools"]} == {64, 2048, 32768, 1048576}
    assert memory["swap"]["total_kib"] == 16777212


def test_root_only_fields_are_markers_with_reasons(record: dict[str, Any]) -> None:
    missing = {path: (kind, reason) for path, kind, reason in sut.unavailable_fields(record)}
    for path in (
        "host.memory.speed",
        "host.memory.type",
        "os.sysctl_net_core.bpf_jit_harden",
        "noise.cpu_frequency[0].cpuinfo_cur_mhz",
    ):
        kind, reason = missing[path]
        assert kind == "needs_root"
        assert "root" in reason
    assert missing["os.sysctl_net_core.netdev_rss_key"][0] == "redacted"
    assert record["os"]["sysctl_net_core"]["netdev_max_backlog"] == "1000"
    assert record["os"]["sysctl_net_core"]["rmem_max"] == "212992"
    assert record["os"]["sysctl_net_core"]["busy_poll"] == "0"


def test_os_section(record: dict[str, Any]) -> None:
    os_ = record["os"]
    assert os_["distro"]["id"] == "ubuntu"
    assert os_["kernel"]["release"] == "6.17.0-1032-nvidia"
    assert "<uuid>" in os_["cmdline"]
    assert os_["mitigations"]["spectre_v2"] == "Mitigation: CSV2, BHB"


def test_nics(record: dict[str, Any]) -> None:
    nics = {n["name"]: n for n in record["nics"]}
    assert all(n["kind"] == "physical" for n in nics.values())
    realtek = nics["enP7s7"]
    assert realtek["driver"]["name"] == "r8127"
    assert realtek["driver"]["firmware"]["unavailable"] == "not_supported"
    assert realtek["link"]["speed_mbps"] == 1000
    assert realtek["pci"]["vendor_id"] == "0x10ec"
    assert realtek["offloads"]["gro"] is True and realtek["offloads"]["lro"] is False
    assert realtek["rss"]["unavailable"] == "not_supported"
    assert realtek["irqs"][0]["names"] == ["enP7s7-0"]
    assert realtek["irqs"][0]["affinity"] == "0-19"
    cx7 = nics["enp1s0f0np0"]
    assert "ConnectX-7" in cx7["pci"]["description"]
    assert cx7["link"]["speed_mbps"]["unavailable"] == "not_applicable"  # no cable
    assert cx7["queues"]["rx"] == 20
    assert cx7["rings"]["current"]["rx"] == 1024


def test_no_mac_or_ip_addresses_anywhere(record: dict[str, Any]) -> None:
    text = json.dumps(record) + json.dumps(snapshot())
    assert hostsrc._MAC.search(text.replace(hostsrc.DOC_MAC, "")) is None
    assert hostsrc._IPV4.search(text.replace(hostsrc.DOC_IPV4, "")) is None


def test_container_runtime(record: dict[str, Any]) -> None:
    runtime = record["container_runtime"]
    assert runtime["docker"]["server_version"] == "29.2.1"
    assert runtime["docker"]["cgroup_version"] == "2"
    assert runtime["cgroup"]["version"] == 2
    assert "cpuset" in runtime["cgroup"]["controllers"]
    assert runtime["limits"]["harness"]["memory_max"] == "max"
    assert runtime["limits"]["per_run"]["unavailable"] == "not_applicable"


def test_vllm_state_and_top_processes(record: dict[str, Any]) -> None:
    noise = record["noise"]
    services = {s["unit"]: s for s in noise["services"]}
    assert services["vllm-qwen.service"]["scope"] == "user"
    assert services["vllm-qwen.service"]["active_state"] == "active"
    assert services["vllm-health-watchdog.timer"]["active_state"] == "active"
    assert noise["vllm_stopped"] is False
    # #78: the model units are watched too — the snapshot predates the
    # llama.cpp/gemma commands, so they record the missing_tool marker
    # rather than a state, and model_stopped cannot claim "stopped".
    assert services["qwen4-llamacpp.service"]["active_state"]["unavailable"] == "missing_tool"
    assert services["vllm-gemma.service"]["active_state"]["unavailable"] == "missing_tool"
    assert noise["model_processes"] == []
    assert noise["model_stopped"]["unavailable"] == "error"
    assert noise["quiet_host"]["unavailable"] == "not_applicable"
    assert 1 <= len(noise["top_cpu"]) <= 10 and 1 <= len(noise["top_memory"]) <= 10
    cpu = [p["cpu_percent"] for p in noise["top_cpu"]]
    assert cpu == sorted(cpu, reverse=True)
    rss = [p["rss_kib"] for p in noise["top_memory"]]
    assert rss == sorted(rss, reverse=True)
    assert set(noise["load_average"]) == {"before", "after"}
    assert noise["thermal"]["zones"][0]["type"] == "acpitz"


def test_vllm_stopped_when_units_inactive() -> None:
    data = copy.deepcopy(snapshot())
    for key, answers in data["commands"].items():
        if "--user" in key and "show" in key:
            for answer in answers:
                answer["stdout"] = answer["stdout"].replace(
                    "ActiveState=active", "ActiveState=inactive"
                )
    record = sut.collect(hostsrc.SnapshotSource(data), _options())
    assert record["noise"]["vllm_stopped"] is True
    # model_stopped still fails closed: the llama.cpp unit's commands
    # predate this snapshot, so its state is unreadable — never "true".
    assert record["noise"]["model_stopped"]["unavailable"] == "error"


PROPS = "--property=Id,LoadState,ActiveState,SubState,UnitFileState"


def test_unit_not_found_anywhere_is_recorded() -> None:
    data = copy.deepcopy(snapshot())
    unit = "nonexistent.service"
    answer = {"returncode": 0, "stdout": f"Id={unit}\nLoadState=not-found\n", "stderr": ""}
    for scope in ([], ["--user"]):
        key = hostsrc.command_key(["systemctl", *scope, "show", unit, PROPS, "--no-pager"])
        data["commands"][key] = [answer]
    record = sut.collect(
        hostsrc.SnapshotSource(data), _options(watch_units=(unit,), model_units=())
    )
    (service,) = record["noise"]["services"]
    assert service["load_state"] == "not-found"
    assert service["scope"]["unavailable"] == "not_applicable"
    assert record["noise"]["vllm_stopped"]["unavailable"] == "not_applicable"
    # no listed unit and no model-server process: model_stopped can say it
    assert record["noise"]["model_stopped"] is True


def test_user_bus_unreachable_is_unknown_not_stopped() -> None:
    # cron, sudo or a service has no user bus: `systemctl --user` fails, the
    # system scope says not-found. vLLM must not be recorded as stopped.
    data = copy.deepcopy(snapshot())
    for key, answers in data["commands"].items():
        if '"--user"' in key:
            data["commands"][key] = [
                {
                    "returncode": 1,
                    "stdout": "",
                    "stderr": "Failed to connect to bus: No medium found",
                }
                for _ in answers
            ]
    record = sut.collect(hostsrc.SnapshotSource(data), _options())
    for service in record["noise"]["services"]:
        if service["unit"] in sut.VLLM_UNITS:
            assert service["active_state"]["unavailable"] == "error"
            assert "Failed to connect to bus" in service["active_state"]["reason"]
        else:
            # the llama.cpp/gemma units' commands predate the snapshot
            assert service["active_state"]["unavailable"] == "missing_tool"
    assert record["noise"]["vllm_stopped"]["unavailable"] == "error"
    assert record["noise"]["model_stopped"]["unavailable"] == "error"
    assert validate.sut_errors(record) == []


def test_unit_state_unreadable_without_systemctl() -> None:
    record = replay(watch_units=("other.service",))  # never recorded: systemctl "absent"
    (service,) = [s for s in record["noise"]["services"] if s["unit"] == "other.service"]
    assert service["active_state"]["unavailable"] == "missing_tool"


def _options(**kw: Any) -> sut.Options:
    from sutfixtures import replay_options

    return replay_options(**kw)


def test_anonymise_replaces_the_hostname() -> None:
    record = replay(alias="bench-host-1")
    assert record["host"]["hostname"] == "bench-host-1"
    assert record["host"]["hostname_anonymised"] is True
    plain = replay(alias=None)
    assert plain["host"]["hostname"] == ALIAS  # the snapshot holds the alias already
    assert plain["host"]["hostname_anonymised"] is False


def test_host_scope_markers(record: dict[str, Any]) -> None:
    assert record["scope"] == "host"
    assert record["tools"]["unavailable"] == "not_applicable"
    assert record["harness"]["run"]["unavailable"] == "not_applicable"
    assert record["harness"]["pcaps"]["unavailable"] == "not_applicable"
    assert record["harness"]["collection"] == {
        "start": "2026-11-20T22:00:00Z",
        "end": "2026-11-20T22:00:00Z",
    }


def test_unknown_extra_nic_is_an_error() -> None:
    with pytest.raises(ValueError, match="no such network interface: veth-missing"):
        replay(extra_nics=("veth-missing",))


def test_field_count_and_markers_counted_once(record: dict[str, Any]) -> None:
    assert sut.field_count(record) > 1000
    assert sut.field_count({"a": sut.unavailable("error", "x"), "b": [1, 2], "c": {"d": 1}}) == 3


def test_unknown_marker_kind_rejected() -> None:
    with pytest.raises(ValueError):
        sut.unavailable("broken", "x")


# --- sut_hash -------------------------------------------------------------------


def test_sut_hash_is_stable_on_replay(record: dict[str, Any]) -> None:
    assert record["sut_hash"] == sut.sut_hash(record)
    assert replay()["sut_hash"] == record["sut_hash"]


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["noise"]["load_average"].update(
            before={"load1": 99.0, "load5": 1, "load15": 1}
        ),
        lambda r: r.update(tools=[{"name": "mmt-probe"}]),
        lambda r: r["noise"]["top_cpu"].clear(),
        lambda r: r["host"].update(hostname="other", hostname_anonymised=True),
        lambda r: r["container_runtime"]["docker"].update(server_version="30.0.0"),
        lambda r: r["harness"].update(mbench_version="9.9.9"),
        lambda r: r["nics"][0]["irqs"][0].update(effective_affinity="7"),
        lambda r: r["nics"][0]["irqs"][0].update(affinity="3"),
        lambda r: r["nics"].append({"name": "veth0", "kind": "virtual"}),
        lambda r: r["nics"][5]["link"].update(operstate="up", duplex="full"),
        lambda r: r["host"]["cpu"]["core_types"][0].update(scaling_max_mhz=1500),
    ],
    ids=[
        "load-average",
        "tools",
        "top-processes",
        "hostname",
        "container-runtime",
        "harness",
        "irq-effective-affinity",
        "irq-affinity",
        "virtual-nic",
        "wifi-link-up",
        "scaling-max-lowered",
    ],
)
def test_sut_hash_ignores_noise_tools_and_harness(record: dict[str, Any], change: Any) -> None:
    changed = copy.deepcopy(record)
    change(changed)
    assert sut.sut_hash(changed) == record["sut_hash"]


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["os"]["kernel"].update(release="6.18.0-1-nvidia"),
        lambda r: r["os"]["sysctl_net_core"].update(netdev_max_backlog="250000"),
        lambda r: r["host"]["cpu"]["core_types"][0].update(governor="powersave"),
        lambda r: r["host"]["memory"].update(total_kib=1),
        lambda r: r["nics"][0]["offloads"].update(gro=False),
        lambda r: r["nics"][0]["link"].update(mtu=9000),
        lambda r: r["host"]["cpu"]["core_types"][0].update(cpuinfo_max_mhz=3000),
    ],
    ids=["kernel", "sysctl", "governor", "memory", "nic-offload", "nic-mtu", "cpuinfo-max"],
)
def test_sut_hash_changes_with_hardware_or_os(record: dict[str, Any], change: Any) -> None:
    changed = copy.deepcopy(record)
    change(changed)
    assert sut.sut_hash(changed) != record["sut_hash"]


WIFI = "wlP9s9"
CX7 = "enP2p1s0f0np0"


def _collect(data: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return sut.collect(hostsrc.SnapshotSource(data), _options(**kw))


def _with_files(**files: str) -> dict[str, Any]:
    data = copy.deepcopy(snapshot())
    for path, text in files.items():
        data["files"][path] = [text]
    return data


def test_sut_hash_unchanged_when_the_wifi_link_comes_up(record: dict[str, Any]) -> None:
    up = _collect(_with_files(**{f"/sys/class/net/{WIFI}/operstate": "up\n"}))
    (wifi,) = [n for n in up["nics"] if n["name"] == WIFI]
    assert wifi["link"]["operstate"] == "up"
    assert up["sut_hash"] == record["sut_hash"]
    assert validate.sut_errors(up) == []


def test_sut_hash_unchanged_when_an_unused_port_gets_a_cable(record: dict[str, Any]) -> None:
    net = f"/sys/class/net/{CX7}"
    data = _with_files(
        **{f"{net}/operstate": "up\n", f"{net}/speed": "200000\n", f"{net}/duplex": "full\n"}
    )
    assert _collect(data)["sut_hash"] == record["sut_hash"]


def test_link_state_is_hashed_for_the_nic_under_test() -> None:
    net = f"/sys/class/net/{CX7}"
    down = _collect(copy.deepcopy(snapshot()), extra_nics=(CX7,))
    up = _collect(
        _with_files(**{f"{net}/operstate": "up\n", f"{net}/speed": "200000\n"}),
        extra_nics=(CX7,),
    )
    (nic,) = [n for n in up["nics"] if n["name"] == CX7]
    assert nic["under_test"] is True and nic["link"]["speed_mbps"] == 200000
    assert up["sut_hash"] != down["sut_hash"]
    assert [n["name"] for n in up["nics"] if n["under_test"]] == [CX7]


def test_sut_hash_unchanged_when_irqbalance_moves_an_interrupt(record: dict[str, Any]) -> None:
    irq = record["nics"][0]["irqs"][1]["irq"]
    moved = _collect(_with_files(**{f"/proc/irq/{irq}/smp_affinity_list": "3\n"}))
    assert moved["nics"][0]["irqs"][1]["affinity"] == "3"
    assert moved["sut_hash"] == record["sut_hash"]


def test_sut_hash_uses_the_hardware_maximum_frequency(record: dict[str, Any]) -> None:
    cpufreq = "/sys/devices/system/cpu/cpu5/cpufreq"
    throttled = _collect(_with_files(**{f"{cpufreq}/scaling_max_freq": "1500000\n"}))
    x925 = throttled["host"]["cpu"]["core_types"][1]
    assert "scaling_max_mhz" in x925["nonuniform_fields"]  # recorded, not hashed
    assert throttled["sut_hash"] == record["sut_hash"]
    slower = _collect(_with_files(**{f"{cpufreq}/cpuinfo_max_freq": "1500000\n"}))
    assert slower["sut_hash"] != record["sut_hash"]


# --- No physical NIC -------------------------------------------------------------


def _without_physical_nics() -> dict[str, Any]:
    data = copy.deepcopy(snapshot())
    data["dirs"]["/sys/class/net"] = [["eth0", "lo"]]  # a container: a veth and lo
    data["links"] = {k: v for k, v in data["links"].items() if not k.startswith("/sys/class/net/")}
    return data


def test_no_physical_nic_is_a_marker_that_points_to_nic() -> None:
    record = _collect(_without_physical_nics())
    assert record["nics"]["unavailable"] == "not_supported"
    assert "--nic" in record["nics"]["reason"]
    assert validate.sut_errors(record) == []


def test_no_physical_nic_but_the_veth_under_test_is_recorded() -> None:
    record = _collect(_without_physical_nics(), extra_nics=("eth0",))
    (nic,) = record["nics"]
    assert (nic["name"], nic["kind"], nic["under_test"]) == ("eth0", "virtual", True)
    assert validate.sut_errors(record) == []


def test_unreadable_sys_class_net_is_a_marker_not_an_empty_list() -> None:
    data = copy.deepcopy(snapshot())
    data["dirs"]["/sys/class/net"] = [{"errno": 13, "error": "Permission denied"}]
    record = _collect(data)
    assert record["nics"]["unavailable"] == "needs_root"
    assert validate.sut_errors(record) == []
    with pytest.raises(ValueError, match="cannot find veth0"):
        _collect(data, extra_nics=("veth0",))


# --- Kernel command line -----------------------------------------------------------


def _netbooted(hostname: str) -> dict[str, Any]:
    data = copy.deepcopy(snapshot())
    data["files"]["/proc/sys/kernel/hostname"] = [f"{hostname}\n"]
    data["files"]["/proc/cmdline"] = [
        "BOOT_IMAGE=/vmlinuz ro ip=192.0.2.10::192.0.2.1:255.255.255.0:bench-host:eth0:off "
        f"BOOTIF=01-02-00-00-00-00-02 systemd.hostname={hostname} quiet\n"
    ]
    return data


def test_hostname_parameters_are_redacted_in_the_cmdline() -> None:
    # *hostname= values are redacted like ip=, anonymised or not, so the
    # recorded cmdline never carries the hostname (#21).
    record = _collect(_netbooted("bench-host"), alias="sut")
    assert record["os"]["cmdline"] == (
        "BOOT_IMAGE=/vmlinuz ro ip=<redacted> BOOTIF=<redacted> systemd.hostname=<redacted> quiet"
    )
    assert "bench-host" not in json.dumps(record)
    plain = _collect(_netbooted("bench-host"), alias=None)
    assert plain["os"]["cmdline"] == record["os"]["cmdline"]
    # The hostname is not hashed, inside the command line either.
    assert plain["sut_hash"] == record["sut_hash"]


def test_hosts_differing_only_in_hostname_get_the_same_sut_hash() -> None:
    # Two hosts with identical hardware, OS and cmdline, one named bench-host
    # and one other-host, report the same record (#21).
    bench = _collect(_netbooted("bench-host"), alias=None)
    other = _collect(_netbooted("other-host"), alias=None)
    assert bench["host"]["hostname"] != other["host"]["hostname"]
    assert bench["os"]["cmdline"] == other["os"]["cmdline"]
    assert bench["sut_hash"] == other["sut_hash"]


def _lvm_host(hostname: str) -> dict[str, Any]:
    # An Ubuntu LVM install names its volumes after the host: the hostname is
    # embedded in the root device path (the example of #21).
    data = copy.deepcopy(snapshot())
    data["files"]["/proc/sys/kernel/hostname"] = [f"{hostname}\n"]
    data["files"]["/proc/cmdline"] = [
        "BOOT_IMAGE=/vmlinuz-6.8.0-51-generic root=/dev/mapper/ubuntu--vg-ubuntu--lv "
        f"ro hostname={hostname} systemd.hostname={hostname} console=tty1 quiet splash\n"
    ]
    return data


def test_anonymise_keeps_a_hostname_shaped_device_path() -> None:
    # `ubuntu` in ubuntu--vg-ubuntu--lv is a volume name, not the hostname;
    # only the hostname= parameter values are redacted (#21).
    record = _collect(_lvm_host("ubuntu"), alias="sut")
    assert record["os"]["cmdline"] == (
        "BOOT_IMAGE=/vmlinuz-6.8.0-51-generic root=/dev/mapper/ubuntu--vg-ubuntu--lv "
        "ro hostname=<redacted> systemd.hostname=<redacted> console=tty1 quiet splash"
    )
    assert record["host"]["hostname"] == "sut"
    plain = _collect(_lvm_host("ubuntu"), alias=None)
    assert plain["os"]["cmdline"] == record["os"]["cmdline"]


def test_a_cloned_lvm_image_does_not_change_the_sut_hash() -> None:
    # A cloned disk keeps the ubuntu--vg volumes on a host named lab2: the
    # cmdline is identical, so the hash is too.
    ubuntu = _collect(_lvm_host("ubuntu"), alias=None)
    lab2 = _collect(_lvm_host("lab2"), alias=None)
    assert lab2["os"]["cmdline"].count("ubuntu--vg") == 1
    assert lab2["os"]["cmdline"] == ubuntu["os"]["cmdline"]
    assert lab2["sut_hash"] == ubuntu["sut_hash"]


# --- Recording and sanitising ---------------------------------------------------


def test_recording_a_replay_reproduces_the_snapshot() -> None:
    recorder = hostsrc.RecordingSource(hostsrc.SnapshotSource(snapshot()))
    first = sut.collect(recorder, _options())
    again = sut.collect(hostsrc.SnapshotSource(recorder.snapshot()), _options())
    assert again == first


def test_sanitise_text() -> None:
    # Synthetic inputs from the documentation ranges, unlike the outputs, so
    # the test shows each one is replaced. No real host value appears here.
    raw = (
        "host bench-host mac 02:00:00:00:00:02 ip 192.0.2.77 ip6 2001:db8::42 "
        "dash 02-00-00-00-00-03 bootif 01-02-00-00-00-00-04 "
        "full 2001:0db8:0000:0000:0000:0000:0000:0002 "
        "uuid 12345678-1234-5678-1234-567812345678 key 0a:0b:0c:0d:0e:0f:10:11:12"
        " version 6.17.0 fw 28.45.4028"
    )
    clean = hostsrc.sanitise_text(raw, "bench-host", "sut")
    assert clean == (
        f"host sut mac {hostsrc.DOC_MAC} ip {hostsrc.DOC_IPV4} ip6 {hostsrc.DOC_IPV6} "
        f"dash {hostsrc.DOC_DASH_MAC} bootif 00-00-00-00-00-00-00 "
        f"full {hostsrc.DOC_IPV6} uuid {hostsrc.ZERO_UUID} "
        "key 00:00:00:00:00:00:00:00:00 version 6.17.0 fw 28.45.4028"
    )


def test_sanitise_keeps_the_hostname_inside_paths_and_versions() -> None:
    # \bubuntu\b also matched ubuntu--vg and version suffixes; the hostname is
    # now rewritten as a whole label — a following dotted tail is swallowed
    # with it — never inside a dash- or word-token (#21).
    raw = (
        "root=/dev/mapper/ubuntu--vg-ubuntu--lv ro systemd.hostname=ubuntu "
        "BOOT_IMAGE=/boot/vmlinuz-6.8.0-ubuntu ip=:::::ubuntu:eth0:off "
        "opt=ubuntu-iso v=1.2.3-ubuntu1 host=ubuntu\n"
    )
    clean = hostsrc.sanitise_text(raw, "ubuntu", "sut")
    assert clean == (
        "root=/dev/mapper/ubuntu--vg-ubuntu--lv ro systemd.hostname=sut "
        "BOOT_IMAGE=/boot/vmlinuz-6.8.0-ubuntu ip=:::::sut:eth0:off "
        "opt=ubuntu-iso v=1.2.3-ubuntu1 host=sut\n"
    )
    # A dotted token loses its whole tail: the FQDN becomes the alias (the
    # domain is hidden too), and the hostname is rewritten as the last label
    # of a dotted name — while a dash- or word-joined occurrence is kept.
    raw = (
        "systemd.hostname=myhost.example.lan iqn=iqn.2003-01.org.myhost:disk1 "
        "id=myhost.example.lan.service a=node-myhost.internal b=myhost0\n"
    )
    assert hostsrc.sanitise_text(raw, "myhost", "sut") == (
        "systemd.hostname=sut iqn=iqn.2003-01.org.sut:disk1 "
        "id=sut a=node-myhost.internal b=myhost0\n"
    )
    # When the kernel hostname is an FQDN, its first label is rewritten too:
    # a bare `myhost` in ip= or a hostname= value does not survive.
    raw = "ip=::::myhost:eth0:off hostname=myhost fqdn=myhost.example.lan\n"
    assert hostsrc.sanitise_text(raw, "myhost.example.lan", "sut") == (
        "ip=::::sut:eth0:off hostname=sut fqdn=sut\n"
    )
    # A trailing dot is not part of the name and does not shield it: the
    # name is rewritten and the dot stays.
    raw = (
        "a=myhost. b=myhost.example.lan. c=myhost..lan "
        "ks=http://myhost.example.lan./ks.cfg route=myhost.example.lan./24\n"
    )
    assert hostsrc.sanitise_text(raw, "myhost", "sut") == (
        "a=sut. b=sut. c=sut..lan ks=http://sut./ks.cfg route=sut./24\n"
    )
    # The match is case-insensitive, as hostnames are (RFC 1123), in both
    # directions: a kernel `MyHost` rewrites every casing below, and a
    # kernel `myhost` rewrites `MyHost`.
    raw = "a=myhost b=MYHOST c=myhost.example.lan d=MyHost x=xmyhost y=myhost2\n"
    assert hostsrc.sanitise_text(raw, "MyHost", "sut") == (
        "a=sut b=sut c=sut d=sut x=xmyhost y=myhost2\n"
    )
    assert (
        hostsrc.sanitise_text("a=MyHost b=MYHOST.EXAMPLE.LAN\n", "myhost", "sut") == "a=sut b=sut\n"
    )
    # An IP-looking or all-digits first label is not derived: a bare `10`
    # next to `10.0.0.9`, or a `1234` next to `1234.lan`, is a number, not
    # the host — while the hostname itself is still rewritten.
    raw = "host=10.0.0.9 n=10 other=10.0.0.10\n"
    assert hostsrc.sanitise_text(raw, "10.0.0.9", "sut") == (
        f"host=sut n=10 other={hostsrc.DOC_IPV4}\n"
    )
    assert (
        hostsrc.sanitise_text("id=1234.lan n=1234 bare=1234\n", "1234.lan", "sut")
        == "id=sut n=1234 bare=1234\n"
    )
    assert hostsrc.sanitise_text("n=1234\n", "1234", "sut") == "n=sut\n"


def test_an_alias_with_a_backslash_is_inserted_literally() -> None:
    # The alias was re.sub's replacement string, where "\1" is a group
    # reference and a trailing "\" a bad escape — both crash. It now goes
    # through a lambda, so any alias is inserted as written (#30).
    raw = "a=myhost b=myhost.example.lan\n"
    assert hostsrc.sanitise_text(raw, "myhost", "lab\\1") == "a=lab\\1 b=lab\\1\n"
    assert hostsrc.sanitise_text(raw, "myhost", "lab\\") == "a=lab\\ b=lab\\\n"


@pytest.mark.parametrize(
    "text",
    [
        "0::/user.slice/user-1000.slice\n",  # cgroup v2 line
        "bus-info: 0000:01:00.0",  # PCI address
        "Wed Aug 19 17:40:46 UTC 2026",  # time of day
        "dmi:bvnAmericanMegatrendsInternational,LLC.:bvr5.36",
    ],
)
def test_sanitise_text_leaves_non_addresses_alone(text: str) -> None:
    assert hostsrc.sanitise_text(text, None, "sut") == text


def test_fixtures_are_already_sanitised() -> None:
    # Re-sanitising the committed fixtures changes nothing: no MAC, IP, UUID
    # or RSS key is left in them.
    for path in (GOLDEN, SOURCES):
        text = path.read_text(encoding="utf-8")
        assert hostsrc.sanitise_text(text, None, ALIAS) == text, path
        assert "/home/" not in text, path  # no home directory, so no username


def _hostname_recording() -> dict[str, Any]:
    """A synthetic recording carrying `myhost` and `myhost.example.lan` —
    lowercase, mixed-case and trailing-dot forms — in every carrier the
    collector can record (the review of PR #28, B1-B3)."""
    return {
        "snapshot_version": 1,
        "constants": {"euid": 1000, "page_size": 4096, "clock_ticks": 100},
        "files": {
            "/proc/cmdline": [
                "BOOT_IMAGE=/vmlinuz-6.8.0-myhost "
                "root=/dev/mapper/myhost--vg-myhost--lv ro "
                "hostname=myhost systemd.hostname=myhost.example.lan "
                "ip=::::myhost.example.lan:eth0:off ip=::::myhost:eth1:off "
                "nfsroot=10.0.0.1:/export/myhost.example.lan "
                "rd.iscsi.initiator=iqn.1991-05.com.example:myhost.example.lan "
                "netconsole=4444@10.0.0.1/eth0,9353@myhost.example.lan/02:00:00:00:00:09 "
                "ks=http://myhost.example.lan./ks.cfg "
                "route=myhost.example.lan./24 short=myhost. dbl=myhost..lan "
                "tag=MyHost caps=MYHOST "
                "iscsi_initiator=iqn.2003-01.org.myhost:disk1 "
                "rd.hostname=node-myhost.internal opt=myhost-iso\n"
            ],
            "/proc/swaps": [
                "Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n"
                "/dev/mapper/myhost--vg-swap_1 partition 1024 0 -2\n"
                "/dev/myhost0 partition 1024 0 -3\n"
            ],
            "/proc/self/cgroup": ["0::/machine.slice/machine-myhost.scope\n"],
            "/proc/sys/kernel/hostname": ["myhost.example.lan\n"],
            "/proc/sys/kernel/version": [
                "#1 SMP PREEMPT_DYNAMIC builder@MyHost.Example.Lan Wed Nov 18 10:00:00 UTC 2026\n"
            ],
            "/sys/class/dmi/id/product_version": ["myhost.example.lan\n"],
            "/sys/class/net/wan.myhost.example.lan/mtu": ["1500\n"],
            "/proc/7/stat": ["7 (MyHost-Agent) S 1 7 7 0 -1 4194304 100\n"],
        },
        "dirs": {
            "/proc": [["7", "cpuinfo", "self"]],
            "/sys/class/net": [["eth0", "lo", "wan.myhost.example.lan"]],
        },
        "links": {},
        "commands": {
            hostsrc.command_key(
                [
                    "systemctl",
                    "show",
                    "myhost.example.lan.service",
                    "--property=Id,LoadState,ActiveState",
                    "--no-pager",
                ]
            ): [
                {
                    "returncode": 0,
                    "stdout": "Id=myhost.example.lan.service\n",
                    "stderr": "",
                }
            ],
        },
    }


def test_sanitise_rewrites_the_hostname_in_every_carrier() -> None:
    # The recording is written to be committed to a public repo, so no
    # `myhost` may survive in a standalone or dotted position (B1), in any
    # casing (B3), and a trailing dot does not shield it (B2). A kernel
    # hostname that is itself the FQDN gives the same result: its first
    # label is rewritten too.
    for hostname in ("myhost", "MyHost", "myhost.example.lan", "MyHost.Example.Lan"):
        clean = hostsrc.sanitise_snapshot(
            _hostname_recording(),
            hostname,
            "sut",
            {7},
            {"eth0", "wan.myhost.example.lan"},
        )
        text = json.dumps(clean)
        assert "myhost.example.lan" not in text.lower()
        assert (
            re.search(r"(?<![\w-])myhost(?:\.[\w-]+)*(?![\w-])(?!\.[\w-])", text, re.IGNORECASE)
            is None
        )
        cmdline = clean["files"]["/proc/cmdline"][0]
        for rewritten in (
            "hostname=sut",
            "systemd.hostname=sut",
            "ip=::::sut:eth0:off",
            "ip=::::sut:eth1:off",
            f"nfsroot={hostsrc.DOC_IPV4}:/export/sut",
            "rd.iscsi.initiator=iqn.1991-05.com.example:sut",
            "9353@sut/",
            "ks=http://sut./ks.cfg",
            "route=sut./24",
            "short=sut.",
            "dbl=sut..lan",
            "tag=sut",
            "caps=sut",
            "iscsi_initiator=iqn.2003-01.org.sut:disk1",
        ):
            assert rewritten in cmdline, (hostname, rewritten)
        assert clean["files"]["/proc/sys/kernel/version"] == [
            "#1 SMP PREEMPT_DYNAMIC builder@sut Wed Nov 18 10:00:00 UTC 2026\n"
        ]
        assert clean["files"]["/sys/class/dmi/id/product_version"] == ["sut\n"]
        assert clean["files"]["/sys/class/net/wan.sut/mtu"] == ["1500\n"]
        assert clean["dirs"]["/sys/class/net"] == [["eth0", "wan.sut"]]
        (key,) = clean["commands"]
        assert '"sut"' in key
        assert clean["commands"][key][0]["stdout"] == "Id=sut\n"
        # The only survivors are `-`- or word-joined tokens, which cannot be
        # told from a device-mapper name or a version suffix.
        assert set(re.findall(r"[\w.-]*myhost[\w.-]*", text, re.IGNORECASE)) == {
            "myhost--vg-myhost--lv",
            "myhost--vg-swap_1",
            "vmlinuz-6.8.0-myhost",
            "myhost-iso",
            "myhost0",
            "machine-myhost.scope",
            "MyHost-Agent",
            "node-myhost.internal",
        }


def test_sanitise_snapshot_prunes_processes_and_interfaces() -> None:
    data = {
        "snapshot_version": 1,
        "constants": {"euid": 1000, "page_size": 4096, "clock_ticks": 100},
        "files": {
            "/proc/1/stat": ["1 (init) S"],
            "/proc/2/stat": ["2 (secret) S"],
            "/sys/class/net/eth0/mtu": ["1500"],
            "/sys/class/net/br-client/mtu": ["1500"],
            "/proc/sys/kernel/hostname": ["realname\n"],
        },
        "dirs": {"/proc": [["1", "2", "cpuinfo"]], "/sys/class/net": [["br-client", "eth0"]]},
        "links": {
            "/sys/class/net/br-client/device": {"errno": 2, "error": "x"},
            "/srv/checkout/src/mbench": "/srv/checkout/src/mbench",
        },
        "commands": {
            '["ethtool", "-i", "br-client"]': [{"returncode": 0, "stdout": "", "stderr": ""}],
            '["git", "--no-optional-locks", "-C", "/srv/checkout/src/mbench", "rev-parse"]': [
                {"returncode": 0, "stdout": "/srv/checkout\n", "stderr": ""}
            ],
            '["docker", "info", "--format", "{{json .}}"]': [
                {
                    "returncode": 0,
                    "stdout": '{"ID": "abc", "Name": "realname", "NCPU": 4}',
                    "stderr": "",
                }
            ],
        },
    }
    clean = hostsrc.sanitise_snapshot(data, "realname", "sut", {1}, {"eth0"})
    assert set(clean["files"]) == {
        "/proc/1/stat",
        "/sys/class/net/eth0/mtu",
        "/proc/sys/kernel/hostname",
    }
    assert clean["files"]["/proc/sys/kernel/hostname"] == ["sut\n"]
    assert clean["dirs"]["/proc"] == [["1", "cpuinfo"]]
    assert clean["dirs"]["/sys/class/net"] == [["eth0"]]
    assert clean["links"] == {}
    assert list(clean["commands"]) == ['["docker", "info", "--format", "{{json .}}"]']
    docker = json.loads(
        clean["commands"]['["docker", "info", "--format", "{{json .}}"]'][0]["stdout"]
    )
    assert docker == {"NCPU": 4}


def test_sanitised_root_recording_keeps_no_dimm_or_board_serial() -> None:
    from test_sut_parsers import DMIDECODE_AS_ROOT, DMIDECODE_SECRETS

    data = copy.deepcopy(snapshot())
    data["constants"]["euid"] = 0  # recorded as root: the SMBIOS table is readable
    data["files"]["/sys/firmware/dmi/tables/smbios_entry_point"] = ["_SM3_"]
    data["commands"][hostsrc.command_key(["dmidecode", "-t", "17"])] = [
        {"returncode": 0, "stdout": DMIDECODE_AS_ROOT, "stderr": ""}
    ]
    serial = "Serial\t\t: 00000000c0ffee01\n"
    data["files"]["/proc/cpuinfo"] = [data["files"]["/proc/cpuinfo"][0] + serial]
    recorder = hostsrc.RecordingSource(hostsrc.SnapshotSource(data))
    live = sut.collect(recorder, _options())
    assert live["host"]["memory"]["speed"] == ["8533 MT/s"]
    pids = {p["pid"] for key in ("top_cpu", "top_memory") for p in live["noise"][key]}
    clean = hostsrc.sanitise_snapshot(
        recorder.snapshot(), ALIAS, ALIAS, pids, {n["name"] for n in live["nics"]}
    )
    text = json.dumps(clean)
    for secret in (*DMIDECODE_SECRETS, "Serial Number", "Asset Tag", "Part Number", "c0ffee01"):
        assert secret not in text
    replayed = sut.collect(hostsrc.SnapshotSource(clean), _options())
    assert replayed["host"] == live["host"]
    assert replayed["sut_hash"] == live["sut_hash"]


def test_snapshot_source_errors_and_sequences() -> None:
    src = hostsrc.SnapshotSource(
        {
            "snapshot_version": 1,
            "constants": {"euid": 1000, "page_size": 4096, "clock_ticks": 100},
            "files": {
                "/a": ["one", "two"],
                "/root-only": [{"errno": 13, "error": "Permission denied"}],
            },
            "dirs": {},
            "links": {},
            "commands": {},
        }
    )
    assert [src.read("/a"), src.read("/a"), src.read("/a")] == ["one", "two", "two"]
    with pytest.raises(PermissionError):
        src.read("/root-only")
    with pytest.raises(FileNotFoundError):
        src.read("/missing")
    with pytest.raises(FileNotFoundError):
        src.run(["ethtool", "-i", "x"])
    with pytest.raises(ValueError):
        hostsrc.SnapshotSource({"snapshot_version": 99})


def test_permission_denied_as_root_is_an_error_not_needs_root() -> None:
    data = copy.deepcopy(snapshot())
    data["constants"]["euid"] = 0
    record = sut.collect(hostsrc.SnapshotSource(data), _options())
    kinds = {path: kind for path, kind, _ in sut.unavailable_fields(record)}
    assert kinds["os.sysctl_net_core.bpf_jit_harden"] == "error"


# --- The model gate's units and processes (#78) ---------------------------------


def _collector(source: ModelSource) -> sut.Collector:
    return sut.Collector(source, _options())


def _services(source: ModelSource) -> list[dict[str, Any]]:
    return _collector(source).services()


def test_services_cover_the_model_units_in_both_scopes() -> None:
    services = {
        s["unit"]: s
        for s in _services(
            ModelSource(
                units={
                    "qwen4-llamacpp.service": {
                        "scope": "system",
                        "active": "active",
                        "sub": "running",
                    },
                    "vllm-qwen.service": {
                        "scope": "user",
                        "active": "inactive",
                        "sub": "dead",
                    },
                    "vllm-gemma.service": None,
                    "vllm-health-watchdog.timer": {
                        "scope": "user",
                        "active": "active",
                        "sub": "waiting",
                    },
                }
            )
        )
    }
    assert services["qwen4-llamacpp.service"]["scope"] == "system"
    assert services["qwen4-llamacpp.service"]["active_state"] == "active"
    assert services["vllm-qwen.service"]["scope"] == "user"
    assert services["vllm-gemma.service"]["load_state"] == "not-found"
    assert services["vllm-health-watchdog.timer"]["active_state"] == "active"


def test_model_processes_match_by_comm_and_carry_gpu_memory() -> None:
    collector = _collector(
        ModelSource(
            processes={
                4242: {"comm": "llama-server", "ticks": 100, "rss_pages": 16},
                1001: {
                    "comm": "python3",
                    "cmdline": ["python3", "/opt/tabbyAPI/main.py", "--port", "5000"],
                    "rss_pages": 8,
                },
                7: {"comm": "kworker"},
            },
            gpu={4242: 5120},
        )
    )
    rows = {r["comm"]: r for r in collector.model_processes()}
    assert set(rows) == {"llama-server", "python3"}
    llama = rows["llama-server"]
    assert llama["pid"] == 4242 and llama["pattern"] == "llama-server"
    # name match + a GPU context it does not own: both patterns, one row
    assert llama["patterns"] == ["llama-server", "gpu-compute"]
    assert llama["rss_kib"] == 64  # 16 pages * 4 KiB
    assert llama["gpu_mib"] == 5120
    # a single sample cannot rate the CPU: the marker, never a guess
    assert llama["cpu_percent"]["unavailable"] == "not_applicable"
    tabby = rows["python3"]
    assert tabby["pattern"] == "tabbyAPI"  # matched a cmdline path component
    assert tabby["patterns"] == ["tabbyAPI"]
    assert tabby["gpu_mib"]["unavailable"] == "not_supported"


def test_model_processes_gpu_context_catches_a_server_the_names_miss() -> None:
    # The acemusic-worker case (review F1): comm/cmdline/exe/cwd name
    # nothing, but nvidia-smi lists a GPU context the bench does not own.
    collector = _collector(
        ModelSource(
            processes={
                982326: {
                    "comm": "python",
                    "cmdline": ["python", "-m", "acemusic.backend.pytorch.worker"],
                    "exe": "/usr/bin/python3.12",
                    "cwd": "/home/u/acemusic",
                },
            },
            gpu={982326: 6820},
        )
    )
    (row,) = collector.model_processes()
    assert row["pid"] == 982326
    assert row["pattern"] == "gpu-compute" and row["patterns"] == ["gpu-compute"]
    assert row["gpu_mib"] == 6820


def test_model_processes_gpu_pid_inside_a_bench_container_is_owned() -> None:
    # A pid whose /proc/<pid>/cgroup names a running mbench-* container is
    # the harness's own — the GPU-context rule does not flag it.
    cid = "a1b2c3d4e5f6" * 5
    collector = _collector(
        ModelSource(
            processes={
                77: {
                    "comm": "python",
                    "cgroup": f"0::/system.slice/docker-{cid}.scope",
                },
            },
            gpu={77: 2048},
            containers=[cid],
        )
    )
    assert collector.model_processes() == []


def test_model_processes_match_by_exe_and_cwd_paths() -> None:
    # The tabbyAPI case (review F1): comm is python, the cmdline names
    # nothing — only the cwd carries the server's directory name.
    collector = _collector(
        ModelSource(
            processes={
                982326: {
                    "comm": "python",
                    "cmdline": ["/opt/exl3-venv/bin/python", "main.py"],
                    "exe": "/opt/exl3-venv/bin/python",
                    "cwd": "/home/u/llm-serving/tabbyAPI",
                },
            },
            gpu={},
        )
    )
    (row,) = collector.model_processes()
    assert row["pattern"] == "tabbyAPI" and row["patterns"] == ["tabbyAPI"]


def test_model_processes_a_gpu_server_found_by_both_rules_is_listed_once() -> None:
    collector = _collector(
        ModelSource(
            processes={
                982326: {
                    "comm": "python",
                    "cmdline": ["/opt/exl3-venv/bin/python", "main.py"],
                    "cwd": "/home/u/llm-serving/tabbyAPI",
                },
            },
            gpu={982326: 21177},
        )
    )
    (row,) = collector.model_processes()
    assert row["patterns"] == ["tabbyAPI", "gpu-compute"]
    assert row["gpu_mib"] == 21177


def test_model_processes_unreadable_exe_and_cwd_degrade_quietly() -> None:
    # No exe/cwd entries (another user's process): comm/cmdline still match.
    collector = _collector(
        ModelSource(
            processes={4242: {"comm": "ollama", "cmdline": ["ollama", "serve"]}},
            gpu={},
        )
    )
    (row,) = collector.model_processes()
    assert row["patterns"] == ["ollama"]


def test_model_processes_without_nvidia_smi_record_the_marker() -> None:
    collector = _collector(ModelSource(processes={4242: {"comm": "llama-server"}}, gpu=None))
    (row,) = collector.model_processes()
    assert row["gpu_mib"]["unavailable"] == "missing_tool"


def test_model_processes_only_match_the_patterns() -> None:
    collector = _collector(ModelSource(processes={1: {"comm": "bash"}, 2: {"comm": "vim"}}))
    assert collector.model_processes() == []


def test_an_unreadable_process_list_is_a_marker() -> None:
    class NoProc(ModelSource):
        def listdir(self, path: str) -> list[str]:
            raise PermissionError(13, "denied", path)

    assert sut.is_unavailable(_collector(NoProc()).model_processes())


def test_noise_records_the_model_fields() -> None:
    collector = _collector(
        ModelSource(
            units={
                "qwen4-llamacpp.service": {"scope": "user", "active": "active"},
                "vllm-qwen.service": {"scope": "user", "active": "inactive", "sub": "dead"},
                "vllm-gemma.service": None,
                "vllm-health-watchdog.timer": None,
            },
            processes={4242: {"comm": "llama-server", "rss_pages": 16}},
            gpu={4242: 1024},
        )
    )
    first = collector.process_sample()
    second = collector.process_sample()
    noise = collector.noise([], first, second)
    assert noise["model_stopped"] is False
    (proc,) = noise["model_processes"]
    assert proc["comm"] == "llama-server" and proc["gpu_mib"] == 1024
    assert proc["cpu_percent"] == 0.0  # same window, no ticks spent
    # the deprecated field keeps its meaning: the two vLLM units are stopped
    assert noise["vllm_stopped"] is True
    assert noise["quiet_host"]["unavailable"] == "not_applicable"


def test_model_stopped_is_true_on_a_quiet_host() -> None:
    collector = _collector(quiet_source())
    first = collector.process_sample()
    second = collector.process_sample()
    noise = collector.noise([], first, second)
    assert noise["model_stopped"] is True
    assert noise["model_processes"] == []


# --- model_gate(): the pure findings the runner refuses on --------------------


def test_the_gate_passes_on_a_quiet_host_and_names_the_commands() -> None:
    gate = sut.model_gate(_services(quiet_source()), [], sut.MODEL_UNITS, ())
    assert gate.problems == ()
    units = "qwen4-llamacpp.service vllm-qwen.service vllm-gemma.service vllm-health-watchdog.timer"
    assert gate.stop_commands == (f"systemctl --user stop {units}",)
    assert gate.start_commands == (f"systemctl --user start {units}",)


def test_the_gate_refuses_an_active_or_unreadable_model_unit() -> None:
    services = _services(
        ModelSource(
            units={
                "qwen4-llamacpp.service": {"scope": "user", "active": "active"},
                "vllm-qwen.service": {"error": "Failed to connect to bus"},
            }
        )
    )
    gate = sut.model_gate(services, [], sut.MODEL_UNITS, ())
    assert any("qwen4-llamacpp.service is active" in p for p in gate.problems)
    assert any("vllm-qwen.service" in p and "could not be read" in p for p in gate.problems)


def test_the_gate_ignores_a_listed_unit_that_is_not_loaded() -> None:
    # No required tier: a listed unit that is not loaded on this host is
    # not running, so it names no problem — the default model_units work
    # on a host without the llama.cpp unit (F3).
    services = _services(ModelSource(units=dict.fromkeys(sut.MODEL_UNITS)))
    gate = sut.model_gate(services, [], sut.MODEL_UNITS, ())
    assert gate.problems == ()
    # not-found units are still recorded, just not refused
    assert all(s["load_state"] == "not-found" for s in services)


def test_the_gate_refuses_a_running_model_server_process() -> None:
    processes = [{"pid": 7, "comm": "ollama", "pattern": "ollama"}]
    gate = sut.model_gate(_services(quiet_source()), processes, sut.MODEL_UNITS, ())
    assert gate.problems
    assert "ollama" in gate.problems[0] and "pid 7" in gate.problems[0]


def test_the_gate_refuses_an_unreadable_process_list() -> None:
    marker = sut.unavailable("error", "/proc went away")
    gate = sut.model_gate(_services(quiet_source()), marker, sut.MODEL_UNITS, ())
    assert any("process list could not be read" in p for p in gate.problems)


def test_the_gate_excuses_allow_named_units_and_processes() -> None:
    services = _services(
        ModelSource(units={"qwen4-llamacpp.service": {"scope": "user", "active": "active"}})
    )
    processes = [{"pid": 7, "comm": "ollama", "pattern": "ollama"}]
    gate = sut.model_gate(
        services, processes, sut.MODEL_UNITS, ("qwen4-llamacpp.service", "ollama")
    )
    assert gate.problems == ()
    assert gate.excused_units == ("qwen4-llamacpp.service",)
    assert gate.excused_processes == (
        {"pid": 7, "comm": "ollama", "pattern": "ollama", "patterns": ["ollama"]},
    )
    assert len(gate.warnings) == 2
    assert "qwen4-llamacpp.service" not in " ".join(gate.stop_commands)


def test_the_gate_excuses_a_process_only_when_every_pattern_is_allowed() -> None:
    # A process matching several patterns is excused only if every one is
    # on the allow list — and a bare comm never excuses (F4).
    proc = {
        "pid": 9,
        "comm": "python",
        "pattern": "vllm",
        "patterns": ["vllm", "gpu-compute"],
    }
    partial = sut.model_gate(_services(quiet_source()), [proc], sut.MODEL_UNITS, ("vllm",))
    assert partial.problems and partial.excused_processes == ()
    # a generic comm like 'python' in the allow list changes nothing
    by_comm = sut.model_gate(_services(quiet_source()), [proc], sut.MODEL_UNITS, ("python",))
    assert by_comm.problems and by_comm.excused_processes == ()
    full = sut.model_gate(
        _services(quiet_source()), [proc], sut.MODEL_UNITS, ("vllm", "gpu-compute")
    )
    assert full.problems == ()
    assert full.excused_processes == (
        {"pid": 9, "comm": "python", "pattern": "vllm", "patterns": ["vllm", "gpu-compute"]},
    )


def test_the_gate_groups_the_commands_by_scope() -> None:
    services = _services(
        ModelSource(
            units={
                "qwen4-llamacpp.service": {
                    "scope": "system",
                    "active": "inactive",
                    "sub": "dead",
                },
                "vllm-qwen.service": {"scope": "user", "active": "inactive", "sub": "dead"},
            }
        )
    )
    gate = sut.model_gate(services, [], ("qwen4-llamacpp.service", "vllm-qwen.service"), ())
    assert gate.problems == ()
    assert gate.stop_commands == (
        "systemctl stop qwen4-llamacpp.service",
        "systemctl --user stop vllm-qwen.service",
    )
