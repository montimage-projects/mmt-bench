"""rulesets/p5-layers (#88): the layer→tools mapping, the rule files, and —
when docker and the images are present — the load and firing proofs.

The mapping and text checks always run. The docker tests are skipped cleanly
when docker is not usable or the images are absent:

- every expressible rule file is loaded in its pinned tool image —
  ``mmt-bench/snort3:local`` (``snort -c <shipped snort.lua> -R`` on a small
  generated pcap), ``mmt-bench/suricata:local`` (``suricata -T -S
  --init-errors-fatal``), ``mmt-bench/zeek:local`` (``zeek -a``) and
  ``mmt-bench/mmt-probe:f88`` (``compile_rule``) — so a rule that does not
  parse on the pinned toolchain fails here, not in a review;
- ``mmt-bench/mmt-probe:local`` additionally runs the compiled rules on a
  generated c-layers corpus — each must fire exactly the truth count on
  ``-match`` and zero on ``-nomatch``;
- the l7-http firing proof additionally runs on every tool (#89): c-layers
  sends the token GET on ports 80 and 8080, so firing the truth count
  requires the rule's declared port-agnosticism to hold on both ports.
"""

from __future__ import annotations

import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
import yaml
from test_mmt_probe_docker import _docker_usable

from mbench import corpus, validate
from mbench.adapters import snort3

ROOT = Path(__file__).resolve().parent.parent
P5 = ROOT / "rulesets" / "p5-layers"
MAPPING = P5 / "mapping.yaml"
COMPILE_IMAGE = "mmt-bench/mmt-probe:f88"
RUN_IMAGE = "mmt-bench/mmt-probe:local"
SURICATA_IMAGE = "mmt-bench/suricata:local"
SNORT_IMAGE = "mmt-bench/snort3:local"
ZEEK_IMAGE = "mmt-bench/zeek:local"
TOOLS = ("mmt-probe", "suricata", "snort3", "zeek")
NOT_EXPRESSIBLE = {
    ("l2-eth", "snort3"),
    ("l2-eth", "suricata"),
    ("l4-udp", "mmt-probe"),
}

needs_docker = pytest.mark.skipif(not _docker_usable(), reason="docker is not usable")
docker_test = pytest.mark.docker


def _image_present(image: str) -> bool:
    try:
        return (
            subprocess.run(
                ["docker", "image", "inspect", image], capture_output=True, timeout=20
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


needs_compile_image = pytest.mark.skipif(
    not _image_present(COMPILE_IMAGE),
    reason=(
        f"{COMPILE_IMAGE} is not built "
        "(docker build -f tools/docker/rule-compile/Dockerfile "
        f"--build-arg BASE={RUN_IMAGE} -t {COMPILE_IMAGE} .)"
    ),
)
needs_run_image = pytest.mark.skipif(
    not _image_present(RUN_IMAGE),
    reason=f"{RUN_IMAGE} is not built (docker build -t {RUN_IMAGE} tools/docker/mmt-probe)",
)
needs_suricata_image = pytest.mark.skipif(
    not _image_present(SURICATA_IMAGE),
    reason=f"{SURICATA_IMAGE} is not built "
    f"(docker build -t {SURICATA_IMAGE} tools/docker/suricata)",
)
needs_snort_image = pytest.mark.skipif(
    not _image_present(SNORT_IMAGE),
    reason=f"{SNORT_IMAGE} is not built (docker build -t {SNORT_IMAGE} tools/docker/snort3)",
)
needs_zeek_image = pytest.mark.skipif(
    not _image_present(ZEEK_IMAGE),
    reason=f"{ZEEK_IMAGE} is not built (docker build -t {ZEEK_IMAGE} tools/docker/zeek)",
)


@pytest.fixture()
def mapping() -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load(MAPPING.read_text())
    return loaded


# --- the mapping ------------------------------------------------------------


def test_mapping_is_valid() -> None:
    assert validate.layer_mapping_errors(yaml.safe_load(MAPPING.read_text()), P5) == []


def test_every_layer_maps_every_tool(mapping: dict[str, Any]) -> None:
    assert set(mapping["layers"]) == set(corpus.LAYER_NAMES)
    for layer in corpus.LAYER_NAMES:
        tools = mapping["layers"][layer]["tools"]
        assert set(tools) == set(TOOLS)
        for tool, cell in tools.items():
            if (layer, tool) in NOT_EXPRESSIBLE:
                assert isinstance(cell, dict), f"{layer}/{tool} should be not-expressible"
            else:
                assert isinstance(cell, str), f"{layer}/{tool} should be a rule file"
                assert (P5 / cell).is_file()


def test_not_expressible_cells_match_the_rule_id_gaps(mapping: dict[str, Any]) -> None:
    """A cell is not-expressible exactly where corpus.LAYER_RULE_IDS has no
    rule id for the tool — the truth rows carry no id a tool cannot emit."""
    for layer in corpus.LAYER_NAMES:
        for tool in TOOLS:
            cell = mapping["layers"][layer]["tools"][tool]
            has_ids = tool in corpus.LAYER_RULE_IDS[layer]
            assert has_ids == isinstance(cell, str), f"{layer}/{tool}"


# --- the rule files ----------------------------------------------------------


def _expressible(layer: str, tool: str) -> str:
    return (
        P5
        / layer
        / {
            "mmt-probe": "mmt.xml",
            "snort3": "snort.rules",
            "suricata": "suricata.rules",
            "zeek": "zeek.zeek",
        }[tool]
    ).read_text()


def test_mmt_xml_is_wellformed_with_the_mapped_property_id() -> None:
    for layer in corpus.LAYER_NAMES:
        root = ET.fromstring(_expressible(layer, "mmt-probe"))
        if layer == "l4-udp":
            assert root.findall("property") == []
            continue
        (prop,) = root.findall("property")
        expected = corpus.LAYER_RULE_IDS[layer]["mmt-probe"][0]
        assert prop.get("property_id") == expected
        assert len(prop.findall("event")) == 2
        for event in prop.findall("event"):
            assert event.get("boolean_expression")


def test_trigger_constants_are_single_sourced() -> None:
    """Each rule file names the trigger constants from mbench.corpus, so a
    constant change there shows up as a failing test here."""
    arp_texts = [_expressible("l2-eth", tool) for tool in ("mmt-probe", "zeek")]
    # the unloaded .9x file carries the same constants for the future 9.x pin
    arp_texts.append((P5 / "l2-eth" / "suricata.rules.9x").read_text())
    for text in arp_texts:
        for ip in corpus.LAYER_ARP_WATCHED:
            octets = ip.split(".")
            assert ip in text or f"{octets[0]}, {octets[1]}, {octets[2]}, {octets[3]}" in text
    assert f"ttl:{corpus.LAYER_TRIGGER_TTL}" in _expressible("l3-ip", "suricata")
    assert f"ttl:{corpus.LAYER_TRIGGER_TTL}" in _expressible("l3-ip", "snort3")
    assert f"proto_ttl == {corpus.LAYER_TRIGGER_TTL}" in _expressible("l3-ip", "mmt-probe")
    for tool in ("suricata", "snort3"):
        udp = _expressible("l4-udp", tool)
        assert str(corpus.LAYER_UDP_PORT) in udp
        assert corpus.LAYER_UDP_PREFIX.decode() in udp
    assert corpus.LAYER_HTTP_TOKEN in _expressible("l7-http", "mmt-probe")
    for tool in ("suricata", "snort3", "zeek"):
        assert corpus.LAYER_HTTP_TOKEN in _expressible("l7-http", tool)


def test_suricata_snort_sids_match_the_rule_ids() -> None:
    for layer in corpus.LAYER_NAMES:
        for tool, fname in (("suricata", "suricata.rules"), ("snort3", "snort.rules")):
            ids = corpus.LAYER_RULE_IDS[layer].get(tool)
            if ids is None:
                continue
            cell = (P5 / layer / fname).read_text()
            # Spellings differ: suricata "sid:<n>", snort3 "gid:sid:rev".
            sid = ids[0].split(":")[1]
            assert f"sid:{sid};" in cell, f"{layer}/{tool} missing sid:{sid}"


def test_the_9x_suricata_rule_is_never_the_loaded_file() -> None:
    """The l2-eth suricata rule text lives in `suricata.rules.9x` — a name no
    `*.rules` stage picks up — and the loaded name stays comment-only."""
    rule_lines = (P5 / "l2-eth" / "suricata.rules.9x").read_text()
    assert "alert arp" in rule_lines
    assert not [
        line
        for line in (P5 / "l2-eth" / "suricata.rules").read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]


def test_zeek_notice_names_match_the_rule_ids() -> None:
    for layer in corpus.LAYER_NAMES:
        zeek = _expressible(layer, "zeek")
        notice = corpus.LAYER_RULE_IDS[layer]["zeek"][0]
        # The notice's full name is module-qualified; the script declares the
        # bare enum member inside its ``module`` block.
        assert notice.split("::")[-1] in zeek, f"{layer}: zeek script missing {notice}"


# --- the corpus's two HTTP ports ----------------------------------------------


def _http_gets(path: Path) -> dict[int, list[bytes]]:
    """``{dport: [payloads]}`` of every HTTP GET in a generated c-layers pcap."""
    import struct
    from collections.abc import Iterator

    def frames() -> Iterator[bytes]:
        data = path.read_bytes()
        off = 24
        while off < len(data):
            incl = struct.unpack_from("<I", data, off + 8)[0]
            off += 16
            yield data[off : off + incl]
            off += incl

    gets: dict[int, list[bytes]] = {}
    for frame in frames():
        if len(frame) < 54 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        if ip[9] != 6:
            continue
        tcp = ip[(ip[0] & 0xF) * 4 :]
        dport = struct.unpack(">H", tcp[2:4])[0]
        payload = tcp[(tcp[12] >> 4) * 4 :]
        if payload.startswith(b"GET /search"):
            gets.setdefault(dport, []).append(payload)
    return gets


def test_http_units_use_both_ports_with_the_same_trigger(tmp_path: Path) -> None:
    """The l7-http rules are declared port-agnostic, so the corpus sends the
    GET on two ports — a rule that only fires on port 80 fails the count."""
    for variant, match in (("match", True), ("nomatch", False)):
        out = tmp_path / f"{variant}.pcap"
        corpus.generate_layers(0, 500, 8, out, match=match)
        gets = _http_gets(out)
        assert sorted(gets) == sorted([corpus.LAYER_HTTP_DPORT, corpus.LAYER_HTTP_DPORT_ALT])
        assert len(gets[corpus.LAYER_HTTP_DPORT]) == 3
        assert len(gets[corpus.LAYER_HTTP_DPORT_ALT]) == 2
        token = corpus.LAYER_HTTP_TOKEN.encode()
        for payloads in gets.values():
            for payload in payloads:
                assert (token in payload) is match, f"{variant}: {payload[:60]!r}"


# --- docker: compile and fire ------------------------------------------------


def _compile(layer: str, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{P5 / layer}:/in:ro",
            "-v",
            f"{out_dir}:/out",
            "-w",
            "/out",
            COMPILE_IMAGE,
            "/opt/mmt/security/bin/compile_rule",
            f"/out/{layer}.so",
            "/in/mmt.xml",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return out_dir / f"{layer}.so"


def _alert_count(rules_dir: Path, pcap_dir: Path, pcap_name: str) -> int:
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{rules_dir}:/opt/mmt/security/rules:ro",
            "-v",
            f"{pcap_dir}:/data:ro",
            RUN_IMAGE,
            "mmt_sec_standalone",
            "-t",
            f"/data/{pcap_name}",
        ],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    found = re.search(r"(\d+) alerts generated", proc.stdout + proc.stderr)
    assert found, proc.stdout + proc.stderr
    return int(found.group(1))


@docker_test
@needs_docker
@needs_compile_image
def test_compile_script_produces_a_so_per_expressible_layer() -> None:
    """compile-layer-rules.sh compiles every expressible layer's mmt.xml and
    skips the not-expressible one."""
    script = ROOT / "tools/docker/rule-compile/compile-layer-rules.sh"
    proc = subprocess.run(
        ["bash", str(script)],
        capture_output=True,
        text=True,
        timeout=600,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    out = ROOT / "local" / "p5-layers" / "mmt"
    for layer in corpus.LAYER_NAMES:
        so = out / f"{layer}.so"
        if layer == "l4-udp":
            assert not so.exists() and "skipped" in proc.stdout
        else:
            assert so.is_file() and f"{layer}: compiling" in proc.stdout
    assert "compiled=4 skipped=1" in proc.stdout


# --- docker: every expressible rule file loads in its pinned image ------------
#
# The regression guard: a rule file that does not parse on the pinned
# toolchain must fail here, not in a review. Not-expressible cells carry no
# loadable file, so they are never run.


def _small_pcap(out_dir: Path) -> Path:
    """A small generated c-layers pcap for the tools that need one on ``-r``."""
    out = out_dir / "load.pcap"
    corpus.generate_layers(0, 100, 8, out, match=True)
    return out


@pytest.fixture(scope="module")
def snort_conf(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The image's shipped ``snort.lua`` — the ``recommended`` profile the
    l7-http rule documents (``wizard = default_wizard`` plus the
    ``service = 'http'`` binder entry) — fetched out of the image."""
    conf = tmp_path_factory.mktemp("snort-conf")
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{conf}:/out",
            SNORT_IMAGE,
            "sh",
            "-c",
            "cp /opt/snort3/etc/snort/snort.lua"
            " /opt/snort3/etc/snort/snort_defaults.lua"
            " /opt/snort3/etc/snort/file_magic.rules /out/",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return conf


_SNORT_LAYERS = [layer for layer in corpus.LAYER_NAMES if (layer, "snort3") not in NOT_EXPRESSIBLE]


@docker_test
@needs_docker
@needs_snort_image
@pytest.mark.parametrize("layer", _SNORT_LAYERS)
def test_snort_rule_loads_in_the_pinned_image(layer: str, snort_conf: Path, tmp_path: Path) -> None:
    """``snort -c <shipped snort.lua> -R <rule> -r <pcap>`` exits cleanly — a
    rule-keyword error is a FATAL exit (review FAIL 1)."""
    pcap = _small_pcap(tmp_path)
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{snort_conf}:/conf:ro",
            "-v",
            f"{P5 / layer}:/rules:ro",
            "-v",
            f"{pcap.parent}:/data:ro",
            SNORT_IMAGE,
            "snort",
            "-c",
            "/conf/snort.lua",
            "-R",
            "/rules/snort.rules",
            "-r",
            f"/data/{pcap.name}",
            "-A",
            "alert_fast",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "unknown rule keyword" not in proc.stdout + proc.stderr


@docker_test
@needs_docker
@needs_suricata_image
@pytest.mark.parametrize(
    "layer",
    [layer for layer in corpus.LAYER_NAMES if (layer, "suricata") not in NOT_EXPRESSIBLE],
)
def test_suricata_rule_loads_in_the_pinned_image(layer: str, tmp_path: Path) -> None:
    """``suricata -T -S <rule> --init-errors-fatal`` exits cleanly — a rule
    parse error is fatal in test mode (review FAIL 2)."""
    log_dir = tmp_path / "suricata-log"
    log_dir.mkdir()
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "suricata",
            "-v",
            f"{P5 / layer}:/rules:ro",
            "-v",
            f"{log_dir}:/work",
            SURICATA_IMAGE,
            "-T",
            "-S",
            "/rules/suricata.rules",
            "-l",
            "/work",
            "--init-errors-fatal",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


@docker_test
@needs_docker
@needs_zeek_image
@pytest.mark.parametrize("layer", list(corpus.LAYER_NAMES))
def test_zeek_script_parses_in_the_pinned_image(layer: str) -> None:
    """``zeek -a <script>`` parses the script (and its @load base) cleanly."""
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{P5 / layer}:/z:ro",
            ZEEK_IMAGE,
            "zeek",
            "-a",
            "/z/zeek.zeek",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


@docker_test
@needs_docker
@needs_compile_image
@pytest.mark.parametrize(
    "layer",
    [layer for layer in corpus.LAYER_NAMES if (layer, "mmt-probe") not in NOT_EXPRESSIBLE],
)
def test_mmt_xml_compiles_in_the_pinned_image(layer: str, tmp_path: Path) -> None:
    """``compile_rule`` on the layer's mmt.xml — the compile is the load
    check: an XML the engine rejects fails here."""
    assert _compile(layer, tmp_path / "rules" / layer).is_file()


@docker_test
@needs_docker
@needs_compile_image
@needs_run_image
@pytest.mark.parametrize("layer", ["l2-eth", "l3-ip", "l4-tcp", "l7-http"])
def test_compiled_rule_fires_the_truth_count(layer: str, tmp_path: Path) -> None:
    """The compiled mmt rule fires exactly the recorded trigger count on
    c-layers-match and zero on c-layers-nomatch — the #88 acceptance."""
    rules_dir = tmp_path / "rules" / layer
    _compile(layer, rules_dir)
    data = tmp_path / "data"
    data.mkdir()
    per_layer = 5
    for variant, match in (("match", True), ("nomatch", False)):
        out = data / f"{variant}.pcap"
        corpus.generate_layers(0, 500, 8, out, match=match)
    match_alerts = _alert_count(rules_dir, data, "match.pcap")
    nomatch_alerts = _alert_count(rules_dir, data, "nomatch.pcap")
    assert match_alerts == per_layer, f"{layer}: {match_alerts} != {per_layer} on match"
    assert nomatch_alerts == 0, f"{layer}: {nomatch_alerts} != 0 on nomatch"


# --- docker: l7-http fires on every tool, on both ports ------------------------
#
# Issue #89: the l7-http rules are declared port-agnostic, and c-layers sends
# the token GET on ports 80 and 8080 (three units and two of the five here).
# Firing the truth count therefore requires firing on BOTH ports — a tool
# that misses the non-80 units reports 3 of 5, never the expected 5.


@pytest.fixture(scope="module")
def layers_pcaps(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The match/nomatch corpus the per-tool l7-http firing proofs share —
    per_layer = 5, so the token GET runs on port 80 three times and 8080
    twice (see test_http_units_use_both_ports_with_the_same_trigger)."""
    data = tmp_path_factory.mktemp("layers-data")
    for variant, match in (("match", True), ("nomatch", False)):
        corpus.generate_layers(0, 500, 8, data / f"{variant}.pcap", match=match)
    return data


_L7_PER_LAYER = 5


@pytest.fixture(scope="module")
def snort_run_conf(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The ``recommended`` conf the adapter would write for the l7-http
    ruleset: the image's shipped ``snort.lua`` + ``snort_defaults.lua``,
    with the adapter's bench block (``alert_json`` + the staged ``include``)
    appended — the profile the rule documents."""
    conf = tmp_path_factory.mktemp("snort-run-conf")
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{conf}:/out",
            SNORT_IMAGE,
            "sh",
            "-c",
            "cp /opt/snort3/etc/snort/snort.lua"
            " /opt/snort3/etc/snort/snort_defaults.lua /out/ && chmod -R a+rw /out/",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    snort_lua = conf / "snort.lua"
    snort_lua.write_text(
        snort_lua.read_text() + snort3._bench_block("/rules/snort.rules"),
        encoding="utf-8",
    )
    return conf


def _count(path: Path, needle: str | None = None) -> int:
    if not path.is_file():
        return 0
    lines = [x for x in path.read_text().splitlines() if x.strip()]
    if needle is None:
        return len(lines)
    return sum(1 for x in lines if needle in x)


@docker_test
@needs_docker
@needs_suricata_image
def test_suricata_l7_http_fires_the_truth_count_on_both_ports(
    layers_pcaps: Path, tmp_path: Path
) -> None:
    """``suricata -r`` with only the l7-http rule: its ``alert http`` rule is
    port-agnostic, so the count covers the 8080 units too."""
    counts = {}
    for variant in ("match", "nomatch"):
        log_dir = tmp_path / f"suri-{variant}"
        log_dir.mkdir()
        proc = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--entrypoint",
                "suricata",
                "-v",
                f"{P5 / 'l7-http'}:/rules:ro",
                "-v",
                f"{layers_pcaps}:/data:ro",
                "-v",
                f"{log_dir}:/work",
                SURICATA_IMAGE,
                "-r",
                f"/data/{variant}.pcap",
                "-S",
                "/rules/suricata.rules",
                "-l",
                "/work",
                "--init-errors-fatal",
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        counts[variant] = _count(log_dir / "fast.log") or _count(
            log_dir / "eve.json", '"event_type": ?"alert"'
        )
    assert counts["match"] == _L7_PER_LAYER, f"suricata: {counts['match']} != {_L7_PER_LAYER}"
    assert counts["nomatch"] == 0, f"suricata: {counts['nomatch']} != 0 on nomatch"


@docker_test
@needs_docker
@needs_snort_image
def test_snort3_l7_http_fires_the_truth_count_on_both_ports(
    layers_pcaps: Path, snort_run_conf: Path, tmp_path: Path
) -> None:
    """``snort -c <recommended conf>`` — the profile the rule documents: the
    wizard classifies both ports' flows as ``http`` and ``alert_json`` counts
    them."""
    counts = {}
    for variant in ("match", "nomatch"):
        log_dir = tmp_path / f"snort-{variant}"
        log_dir.mkdir()
        proc = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                # as the invoking uid the outputs stay host-readable (the
                # adapter's convention; a root snort writes 0600).
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "-w",
                "/",
                "-v",
                f"{snort_run_conf}:/conf:ro",
                "-v",
                f"{P5 / 'l7-http'}:/rules:ro",
                "-v",
                f"{layers_pcaps}:/data:ro",
                "-v",
                f"{log_dir}:/log",
                SNORT_IMAGE,
                "snort",
                "-c",
                "/conf/snort.lua",
                "-r",
                f"/data/{variant}.pcap",
                "-l",
                "/log",
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        counts[variant] = _count(log_dir / "alert_json.txt")
    assert counts["match"] == _L7_PER_LAYER, f"snort3: {counts['match']} != {_L7_PER_LAYER}"
    assert counts["nomatch"] == 0, f"snort3: {counts['nomatch']} != 0 on nomatch"


@docker_test
@needs_docker
@needs_zeek_image
def test_zeek_l7_http_fires_the_truth_count_on_both_ports(
    layers_pcaps: Path, tmp_path: Path
) -> None:
    """``zeek -r`` on the l7-http script: ``http_request`` is port-agnostic
    (DPD), so the notice count covers the 8080 units too."""
    counts = {}
    for variant in ("match", "nomatch"):
        log_dir = tmp_path / f"zeek-{variant}"
        log_dir.mkdir()
        proc = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{P5 / 'l7-http'}:/z:ro",
                "-v",
                f"{layers_pcaps}:/data:ro",
                "-v",
                f"{log_dir}:/log",
                "-w",
                "/log",
                ZEEK_IMAGE,
                "zeek",
                "-r",
                f"/data/{variant}.pcap",
                "/z/zeek.zeek",
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        counts[variant] = _count(log_dir / "notice.log", "P5_L7_HTTP_URI_TOKEN")
    assert counts["match"] == _L7_PER_LAYER, f"zeek: {counts['match']} != {_L7_PER_LAYER}"
    assert counts["nomatch"] == 0, f"zeek: {counts['nomatch']} != 0 on nomatch"
