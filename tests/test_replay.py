"""Corpus replay (#53): a campaign item's ``replay: N`` loops its capture
per pass so every measured pass lasts ~2 s.

The looped capture is built once per batch on the staging tmpfs — N
identical loops, timestamps shifted monotonic with a gap past every tool's
flow/session timeout — and the corpus's declared counts and ground truth
are scaled by N. The fake adapter's default counters read the staged file,
so a replayed corpus's scaled expectation is exercised end to end.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from campaignfiles import campaign_doc, layout, make_pcap, manifest_entry, write_manifest
from fakeadapter import FakeAdapter
from test_runner import _campaign, _load_run, _run

from mbench import adapters, matrix, pcap, truth, validate
from mbench.adapters.base import Alert
from mbench.modes import offline


@pytest.fixture
def fake_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)


def _frames(n: int = 8) -> list[pcap.Packet]:
    return [
        pcap.Packet(1_000_000 + i * 1_000, 60 + i, bytes([i % 256]) * (60 + i)) for i in range(n)
    ]


def _write(path: Path, frames: list[pcap.Packet] | None = None) -> Path:
    pcap.write_packets(path, _frames() if frames is None else frames)
    return path


# --- pcap.loop: the looped capture ----------------------------------------


def test_the_looped_capture_is_n_identical_loops(tmp_path: Path) -> None:
    src = _write(tmp_path / "base.pcap")
    out_path = tmp_path / "looped.pcap"
    res = pcap.loop(src, out_path, 3)

    linktype, out = pcap.read_packets(out_path)
    assert res.loops == 3 and res.path == out_path
    assert len(out) == 24
    assert linktype == pcap.LINKTYPE_ETHERNET
    # Timestamps stay monotonic; every loop's frames are byte-identical
    # — addresses, ports and payloads are never touched (#53).
    assert [p.ts_us for p in out] == sorted(p.ts_us for p in out)
    base = _frames()
    for k in range(3):
        loop = out[k * 8 : (k + 1) * 8]
        assert [p.data for p in loop] == [p.data for p in base]
        assert [p.wire_len for p in loop] == [p.wire_len for p in base]


def test_the_gap_between_loops_clears_every_tools_flow_timeout(tmp_path: Path) -> None:
    # A TCP-SYN-with-payload trigger on one 5-tuple: if a tool's flow state
    # carried across loops the same "first payload of the flow" packet could
    # not fire again — the per-loop gap is what makes each loop a new flow.
    src = tmp_path / "flow.pcap"
    pcap.write_packets(
        src,
        [
            pcap.Packet(1_000_000, 78, b"\x00" * 14 + b"\x45" + b"\x00" * 77),  # IPv4 header start
            pcap.Packet(1_000_500, 64, b"\x01" * 64),
        ],
    )
    res = pcap.loop(src, tmp_path / "x3.pcap", 3)
    _, out = pcap.read_packets(res.path)
    ts = [p.ts_us for p in out]
    # loop k starts k * (span + LOOP_GAP) after the base's first packet
    assert res.shifts_us == (0, 500 + pcap.LOOP_GAP_US, 2 * (500 + pcap.LOOP_GAP_US))
    # the same flow reappears only once its previous loop's state expired —
    # the gap is longer than every tool's timeout (mmt-probe's generated
    # config sets long-session-timeout = 6000 s, the largest of the four).
    assert pcap.LOOP_GAP_US > 6_000_000_000
    for k in range(2):
        boundary = (k + 1) * 2
        assert ts[boundary] - ts[boundary - 1] >= pcap.LOOP_GAP_US


def test_a_carried_over_stream_changes_the_truth_the_gap_protects(tmp_path: Path) -> None:
    """The flow-state leak the per-loop gap exists to prevent (#53).

    A rule "payload on a newly established TCP connection" — a Suricata
    flowbits / Zeek connection-state kind of trigger — owes one alert per
    loop. A matcher whose connection table survives the boundary sees the
    next loop's SYN — byte-identical, same 5-tuple, same seq — as a
    retransmission on the still-open flow: its payload is mid-stream, not
    a fresh connection, and the alert never comes. On the scaled truth
    that reads as false negatives, so a leak cannot hide.
    """

    def flow_alerts(pkts: list[pcap.Packet], timeout_us: float) -> list[Alert]:
        """A stateful 'payload on a new connection' matcher over the capture.

        A SYN opens (and arms) the flow only while its 5-tuple is dead —
        its last packet more than ``timeout_us`` old; a SYN on a live flow
        is a retransmission and re-arms nothing. The payload alerts once
        per armed flow. Frames are tagged: 0x02 SYN, 0x10 payload,
        0x13 FIN.
        """
        flow_until, armed = -1.0, False
        out: list[Alert] = []
        for p in pkts:
            kind = p.data[0]
            if kind == 0x02 and p.ts_us > flow_until:
                armed = True  # a fresh connection
            elif kind == 0x10 and armed:
                out.append(
                    Alert(
                        ts=p.ts_us / 1e6,
                        rule_id="payload-on-new-conn",
                        category="test",
                        src="10.0.0.1",
                        dst="10.0.0.2",
                        proto="tcp",
                    )
                )
                armed = False
            flow_until = max(flow_until, p.ts_us + timeout_us)
        return out

    src = tmp_path / "flow.pcap"
    pcap.write_packets(
        src,
        [
            pcap.Packet(1_000_000, 60, b"\x02" * 60),  # SYN
            pcap.Packet(1_000_500, 60, b"\x10" * 60),  # payload — the attack
            pcap.Packet(1_000_800, 60, b"\x11" * 60),  # ACK
            pcap.Packet(1_001_500, 60, b"\x13" * 60),  # FIN
        ],
    )
    attack = truth.Attack(
        "payload-0", 1.0004, 1.0006, truth._endpoint("10.0.0.1"), truth._endpoint("10.0.0.2"), "tcp"
    )
    gt = truth.GroundTruth("a" * 64, (attack,))
    # mmt-probe's 6000-s long-session timeout — the largest of the four.
    timeout_us = 6_000_000_000.0

    res = pcap.loop(src, tmp_path / "x3.pcap", 3)
    _, pkts = pcap.read_packets(res.path)
    scaled = truth.repeat(gt, [s / 1e6 for s in res.shifts_us], res.sha256)
    alerts = flow_alerts(pkts, timeout_us)
    # the flow died in the gap, so each loop's SYN re-arms — 3 alerts, all TP
    fresh = truth.score(alerts, scaled, tool="fake")
    assert len(alerts) == 3
    assert fresh.tp == 3 and fresh.fn == 0 and fresh.fp == 0

    # the same loops without the gap keep the flow alive: loops 1-2 SYNs
    # read as retransmissions and the payloads never alert — TP drops 3→1.
    leaky = pcap.loop(src, tmp_path / "x3-leaky.pcap", 3, gap_us=1)
    _, leaked_pkts = pcap.read_packets(leaky.path)
    leaked = truth.score(flow_alerts(leaked_pkts, timeout_us), scaled, tool="fake")
    assert leaked.tp == 1 and leaked.fn == 2 and leaked.detection_rate == 1 / 3


def test_the_loop_stats_and_sha_are_recorded(tmp_path: Path) -> None:
    src = _write(tmp_path / "base.pcap")
    res = pcap.loop(src, tmp_path / "x2.pcap", 2)
    assert res.packets == 8
    assert res.first_ts_us == 1_000_000
    assert res.span_us == 7_000
    assert res.sha256 == pcap.sha256_file(res.path)
    # deterministic: the same build twice writes the same bytes
    res2 = pcap.loop(src, tmp_path / "x2b.pcap", 2)
    assert res2.sha256 == res.sha256


def test_an_empty_or_pcapng_corpus_cannot_be_looped(tmp_path: Path) -> None:
    empty = _write(tmp_path / "empty.pcap", [])
    with pytest.raises(pcap.CaptureError, match="no packets"):
        pcap.loop(empty, tmp_path / "x2.pcap", 2)
    ng = tmp_path / "ng.pcap"
    ng.write_bytes(pcap.MAGICS[-1] + b"\x00" * 24)
    with pytest.raises(pcap.CaptureError, match="pcapng"):
        pcap.loop(ng, tmp_path / "x2b.pcap", 2)
    assert not pcap.is_classic(ng)
    assert pcap.is_classic(empty)


# --- offline.stage_replay: staged once per batch ---------------------------


def test_stage_replay_builds_once_and_reuses(tmp_path: Path) -> None:
    src = _write(tmp_path / "base.pcap")
    stage = tmp_path / "stage"
    sha = "a" * 64
    first = offline.stage_replay(src, sha, 4, stage)
    assert first.path.name == f"{sha}.x4.pcap"
    assert first.loops == 4 and first.packets == 8
    mtime = first.path.stat().st_mtime_ns
    # a second cell over the corpus mounts the same file: no rebuild —
    # the sidecar record carries the sha and the loop shifts.
    again = offline.stage_replay(src, sha, 4, stage)
    assert again.path.stat().st_mtime_ns == mtime
    assert again.sha256 == first.sha256 == pcap.sha256_file(first.path)
    assert again.shifts_s == first.shifts_s
    sidecar = json.loads((stage / f"{sha}.x4.json").read_text(encoding="utf-8"))
    assert sidecar["base_sha256"] == sha and sidecar["loops"] == 4
    # a lost sidecar rebuilds the pcap — a partial cache is never trusted.
    (stage / f"{sha}.x4.json").unlink()
    rebuilt = offline.stage_replay(src, sha, 4, stage)
    assert rebuilt.sha256 == first.sha256
    assert rebuilt.path.stat().st_mtime_ns != mtime


# --- truth.repeat: the scaled ground truth ---------------------------------


def _gt() -> truth.GroundTruth:
    return truth.GroundTruth(
        "a" * 64,
        (
            truth.Attack(
                "l4-tcp-0",
                1.0,
                1.5,
                truth._endpoint("10.0.0.1"),
                truth._endpoint("10.0.0.2"),
                "tcp",
            ),
        ),
    )


def test_truth_repeats_once_per_loop_shifted() -> None:
    gt = _gt()
    scaled = truth.repeat(gt, (0.0, 6_601.0, 13_202.0), "b" * 64)
    assert [a.id for a in scaled.attacks] == ["l4-tcp-0#r0", "l4-tcp-0#r1", "l4-tcp-0#r2"]
    assert [a.start for a in scaled.attacks] == [1.0, 6_602.0, 13_203.0]
    assert scaled.pcap_sha256 == "b" * 64  # the looped capture's sha
    # the #r<k> suffix keeps the report's <layer>- scoping prefix
    assert all(a.id.startswith("l4-tcp-") for a in scaled.attacks)
    assert truth.repeat(gt, (0.0,), "b" * 64) is gt


# --- matrix: replay resolves through the manifest and schema ---------------


def test_replay_resolves_and_defaults_to_one(tmp_path: Path, fake_tool: None) -> None:
    parts = layout(tmp_path, campaign_doc([{"label": "x", "replay": 3}, {"label": "y"}]))
    campaign = matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])
    replays = {c.corpus.label: c.corpus.replay for c in campaign.cells}
    assert replays == {"x": 3, "y": 1}


def test_replay_is_an_integer_at_least_one(tmp_path: Path, fake_tool: None) -> None:
    for bad in (0, -2, "3", 1.5):
        doc = campaign_doc([{"label": "x", "replay": bad}])
        layout(tmp_path, doc)
        with pytest.raises(matrix.CampaignError):
            matrix.load(
                tmp_path / "root" / "campaigns" / "test.yaml",
                manifest_path=tmp_path / "root" / "corpus" / "manifest.yaml",
            )


def test_replay_on_a_path_pinned_corpus(tmp_path: Path, fake_tool: None) -> None:
    path = _write(tmp_path / "cap.pcap")
    sha = pcap.stats(path).sha256
    doc = campaign_doc([{"path": str(path), "sha256": sha, "replay": 2}])
    layout(tmp_path, doc)
    campaign = matrix.load(
        tmp_path / "root" / "campaigns" / "test.yaml",
        manifest_path=tmp_path / "root" / "corpus" / "manifest.yaml",
    )
    assert campaign.cells[0].corpus.replay == 2


def test_replay_refuses_a_pcapng_corpus(tmp_path: Path, fake_tool: None) -> None:
    ng = tmp_path / "ng.pcap"
    ng.write_bytes(pcap.MAGICS[-1] + b"\x00" * 60)
    doc = campaign_doc([{"path": str(ng), "sha256": "0" * 64, "replay": 2}])
    # The pin check fails before the format one — the sha256 line keeps
    # pcapng coverage honest without needing a real file; a real classic
    # pin is covered by the path-pinned test above.
    layout(tmp_path, doc)
    with pytest.raises(matrix.CampaignError):
        matrix.load(
            tmp_path / "root" / "campaigns" / "test.yaml",
            manifest_path=tmp_path / "root" / "corpus" / "manifest.yaml",
        )


# --- runner: a replayed corpus end to end -----------------------------------


def _truth_layout(
    tmp_path: Path, doc: dict[str, Any], attacks: list[dict[str, Any]]
) -> matrix.Campaign:
    """A campaign over a corpus whose manifest entry carries a truth file."""
    root = tmp_path / "root"
    for d in ("campaigns", "rulesets", "corpus/data"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "rulesets" / "rs.so").write_bytes(b"rules")
    capture = make_pcap(root / "corpus" / "data", "x.pcap")
    sha = pcap.stats(capture).sha256
    (root / "corpus" / "x.truth.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "pcap_sha256": sha,
                "tolerance_s": 1.0,
                "attacks": attacks,
            }
        ),
        encoding="utf-8",
    )
    entry = manifest_entry("x", capture, root / "corpus") | {"ground_truth": "x.truth.json"}
    manifest = write_manifest(root / "corpus", [entry])
    (root / "campaigns" / "c.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    return matrix.load(root / "campaigns" / "c.yaml", manifest_path=manifest)


def test_a_replayed_corpus_scales_expected_counts_and_truth(
    tmp_path: Path, fake_tool: None
) -> None:
    attack = {
        "id": "a1",
        "start": 0.0,
        "end": 10.0,
        "src": "192.0.2.1",
        "dst": "198.51.100.1",
        "proto": "udp",
    }
    doc = campaign_doc([{"label": "x", "replay": 3}])
    campaign = _truth_layout(tmp_path, doc, [attack])
    base_packets = campaign.cells[0].corpus.packets
    assert base_packets == 200

    # The fake's counters read the staged pcap — the looped file counts
    # 3x the base. Alerts at the three loop offsets detect every loop;
    # loop k's packets carry addresses shifted by k * LOOP_TUPLE_SHIFT, so
    # the alert names the shifted endpoints like a real tool's would (#103).
    alerts = [
        Alert(
            ts=1.0 + s,
            rule_id="r1",
            category="c",
            src=f"192.{16 * k}.2.1",
            dst=f"198.{51 + 16 * k}.100.1",
            proto="udp",
        )
        for k, s in enumerate((0.0, 6_600.0, 13_200.0))
    ]
    adapter = FakeAdapter(run_alerts=alerts)
    outcome = _run(campaign, tmp_path, adapter=adapter)
    record = _load_run(outcome)

    assert record["status"] == "ok"
    assert record["cell"]["corpus"]["replay"] == 3
    assert record["cell"]["corpus"]["sha256"] == pcap.stats(campaign.cells[0].corpus.path).sha256
    looped_sha = record["cell"]["corpus"]["looped_sha256"]
    assert record["mode"]["pcap_staged"].endswith(".x3.pcap")
    # the pcap the passes read, identified by the looped sha + the base's
    entry = record["sut"]["harness"]["pcaps"][0]
    assert entry["sha256"] == looped_sha
    assert entry["replay"] == 3
    assert entry["base_sha256"] == record["cell"]["corpus"]["sha256"]
    # every pass counted the replayed packets and scored the scaled truth
    for p in record["passes"]:
        assert p["expected_packets"] == 3 * base_packets
        assert p["packets"] == 3 * base_packets
        det = p["detection"]
        assert det["tp"] == 3 and det["detection_rate"] == 1.0 and det["fp"] == 0
        assert sorted(det["alerts_per_attack"]) == ["a1#r0", "a1#r1", "a1#r2"]
    # the run's own record still validates
    assert not validate.sut_errors(record["sut"])


def test_cells_over_one_replayed_corpus_share_the_loop(tmp_path: Path, fake_tool: None) -> None:
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x", "replay": 2}], threads=[0, 1]))
    adapter = FakeAdapter()
    _run(campaign, tmp_path, adapter=adapter)
    targets = {c.target for c in adapter.calls}
    assert len(targets) == 1 and next(iter(targets)).endswith(".x2.pcap")


def test_an_unreplayed_corpus_stages_as_before(tmp_path: Path, fake_tool: None) -> None:
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    outcome = _run(campaign, tmp_path)
    record = _load_run(outcome)
    assert record["cell"]["corpus"]["replay"] == 1
    assert "looped_sha256" not in record["cell"]["corpus"]
    assert record["sut"]["harness"]["pcaps"][0] == {
        "name": "x",
        "sha256": record["cell"]["corpus"]["sha256"],
    }
    assert record["mode"]["pcap_staged"].endswith(".pcap")
    assert not record["mode"]["pcap_staged"].endswith(".x1.pcap")


# --- the report: N per cell and the <2 s flag ------------------------------


def test_the_report_shows_replay_and_flags_short_passes(tmp_path: Path, fake_tool: None) -> None:
    doc = campaign_doc([{"label": "x", "replay": 3}, {"label": "y"}])
    campaign = _campaign(tmp_path, doc)
    outcome = _run(campaign, tmp_path)
    report = outcome.report_file.read_text(encoding="utf-8")  # type: ignore[union-attr]
    # the replay column and the <2 s flag (the fake's passes run ~1 s)
    assert "| replay |" in report and "| pass s |" in report
    assert "⚠ <2s" in report
    assert "median measured pass under ~2 s" in report
    # the replayed cell's row names N
    row = next(line for line in report.splitlines() if "x3" in line or "| 3 |" in line)
    assert row.startswith("| x | 3 |")
    y_row = next(line for line in report.splitlines() if line.startswith("| y |"))
    assert y_row.startswith("| y | 1 |")
