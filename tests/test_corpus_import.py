"""``mbench corpus import`` and ``mbench corpus mix`` (#82)."""

from __future__ import annotations

import os
import struct
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
import yaml

from mbench import corpus, expect, gitsrc, pcap, rewire, truth, validate

# --- fixture frames -----------------------------------------------------------


def _ipv4_frame(
    src: bytes = b"\x0a\x00\x00\x01",
    dst: bytes = b"\x0a\x00\x00\x02",
    proto: int = 17,
    payload: bytes = b"payload-bytes-here",
) -> bytes:
    """A minimal Ethernet/IPv4/UDP-or-TCP frame with a dummy checksum."""
    if proto == 17:
        seg = struct.pack(">HHHH", 12345, 80, 8 + len(payload), 0x1111)
    else:
        seg = struct.pack(">HHIIBBHHHBB", 12345, 80, 1, 0, 20, 0x18, 8192, 0, 0, 0, 0)
    total = 20 + len(seg) + len(payload)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, proto, 0, src, dst)
    ip = ip[:10] + struct.pack(">H", _checksum(ip)) + ip[12:]
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + b"\x08\x00"
    return eth + ip + seg + payload


def _arp_frame(sha: bytes = b"\x0a\x00\x00\x01", tha: bytes = b"\x0a\x00\x00\x02") -> bytes:
    arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
    arp += b"\x11\x22\x33\x44\x55\x66" + sha + b"\x00" * 6 + tha
    return b"\xff" * 6 + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", 0x0806) + arp


def _sum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    return sum(struct.unpack(f">{len(data) // 2}H", data))


def _fold(total: int) -> int:
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _checksum(data: bytes) -> int:
    return (~_fold(_sum16(data))) & 0xFFFF


def _pcap_bytes(tmp_path: Path, name: str, packets: int = 20, seed: int = 0) -> bytes:
    out = tmp_path / name
    corpus.generate(corpus.SETS["c-small"], seed, packets, min(4, packets), out)
    return out.read_bytes()


def _packets(raw: bytes, n: int = 5) -> list[pcap.Packet]:
    _, packets = pcap.read_packets_bytes(raw)
    return packets[:n]


# --- a pinned-commit fixture repo --------------------------------------------


def _repo(tmp_path: Path, files: dict[str, bytes]) -> tuple[Path, str]:
    repo = tmp_path / "src-repo"
    for name, data in files.items():
        dest = repo / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="t",
        GIT_AUTHOR_EMAIL="t@t",
        GIT_COMMITTER_NAME="t",
        GIT_COMMITTER_EMAIL="t@t",
    )
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run(["git", "-C", str(repo), *args], check=True, env=env)
    commit = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return repo, commit


EXPECT_ROW = (
    '10,0,"",1700000001,13,"detected","attack","the description",'
    '{"event_1":{"timestamp":1700000001.5,"counter":2,'
    '"attributes":[["ip.src","10.0.0.1"],["ip.dst","10.0.0.2"]]}}'
)
EXPECT_ROW_NO_IP = (
    '10,0,"",1700000001,9,"respected","attack","no endpoints",'
    '{"event_1":{"timestamp":1700000001.5,"counter":3,"attributes":[["ip.tot_len",64]]}}'
)
CLASSIFICATION = {
    "schema_version": 1,
    "kind": "rule-classification",
    "rules": [
        {"id": 13, "protocols": ["ip", "tcp"]},
        {"id": 9, "protocols": ["ip"]},
    ],
}


def _classification(tmp_path: Path) -> Path:
    path = tmp_path / "classification.yaml"
    path.write_text(yaml.safe_dump(CLASSIFICATION), encoding="utf-8")
    return path


# --- gitsrc -------------------------------------------------------------------


def test_parse_accepts_and_refuses_specs(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path, {"dir/sub/f": b"x"})
    s = gitsrc.parse(f"{repo}@{commit}:dir/sub")
    assert s.repo == repo.resolve() and s.commit == commit and s.path == "dir/sub"
    assert s.name == repo.name
    with pytest.raises(gitsrc.SourceError, match="no such directory"):
        gitsrc.parse(f"{repo}@{commit}:none")
    with pytest.raises(gitsrc.SourceError, match="no such directory"):
        gitsrc.parse("/no/such/repo@" + "a" * 40 + ":dir")
    with pytest.raises(gitsrc.SourceError, match=r"not a commit|git"):
        gitsrc.parse(f"{repo}@" + "f" * 40 + ":dir")
    with pytest.raises(gitsrc.SourceError, match="40-hex"):
        gitsrc.parse("/repo@notasha:dir")
    with pytest.raises(gitsrc.SourceError, match="commit"):
        gitsrc.parse("/repo:dir")


def test_gitsrc_reads_the_commit_never_the_working_tree(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path, {"check/pcap/a.pcap": b"first", "check/expect/a.csv": b"r"})
    src = gitsrc.Source(repo, commit, "check/pcap")
    assert gitsrc.ls_files(src, (".pcap",)) == ["a.pcap"]
    (repo / "check/pcap/a.pcap").write_bytes(b"modified in the working tree")
    assert gitsrc.read(src, "a.pcap") == b"first"
    assert gitsrc.exists(src, "a.pcap") and not gitsrc.exists(src, "b.pcap")
    with pytest.raises(gitsrc.SourceError):
        gitsrc.read(gitsrc.Source(repo, "f" * 40, "check/pcap"), "a.pcap")
    with pytest.raises(gitsrc.SourceError):
        gitsrc.read(src, "b.pcap")
    # A missing path lists nothing (parse refuses it before import runs).
    assert gitsrc.ls_files(gitsrc.Source(repo, commit, "none"), (".pcap",)) == []


# --- pcap packet io -----------------------------------------------------------


def test_packets_roundtrip(tmp_path: Path) -> None:
    raw = _pcap_bytes(tmp_path, "x.pcap")
    link, packets = pcap.read_packets_bytes(raw, "x")
    assert link == pcap.LINKTYPE_ETHERNET and len(packets) == 20
    assert packets[0].ts_us < packets[-1].ts_us and packets[0].wire_len >= len(packets[0].data)
    out = tmp_path / "rt.pcap"
    pcap.write_packets(out, packets)
    link2, again = pcap.read_packets(out)
    assert link2 == link and [(p.ts_us, p.wire_len, p.data) for p in again] == [
        (p.ts_us, p.wire_len, p.data) for p in packets
    ]
    with pytest.raises(pcap.CaptureError, match="pcapng"):
        pcap.read_packets_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40, "y")


# --- rewire -------------------------------------------------------------------


def test_rewire_is_deterministic_per_unit_and_disjoint() -> None:
    frame = _ipv4_frame()
    a = rewire.rewrite_frame(frame, rewire.UnitSpace(0, 0))
    b = rewire.rewrite_frame(frame, rewire.UnitSpace(0, 0))
    c = rewire.rewrite_frame(frame, rewire.UnitSpace(1, 0))
    assert a == b and a != c and len(a) == len(frame)
    # IPv4 addresses land in the unit's /16 inside 240.0.0.0/12.
    assert a[26:30] != frame[26:30] and a[30:34] != frame[30:34]
    assert a[26] == 240 and a[27] == 0
    assert c[26] == 240 and c[27] == 1
    # The IPv4 header checksum verifies after the rewrite.
    ihl = (a[14] & 0x0F) * 4
    assert _checksum(a[14 : 14 + ihl]) == 0
    # The UDP checksum covers the pseudo-header: verify it over the wire
    # bytes as captured (the stored checksum included folds to 0xFFFF).
    l3 = 14
    udp = l3 + ihl
    seg = a[udp:]
    pseudo = a[l3 + 12 : l3 + 20] + bytes([0, 17]) + struct.pack(">H", len(seg))
    assert _fold(_sum16(pseudo) + _sum16(seg)) == 0xFFFF
    assert seg[6:8] != b"\x11\x11"  # the dummy checksum was recomputed


def test_rewire_arp_and_passthrough() -> None:
    frame = _arp_frame()
    space = rewire.UnitSpace(3, 0)
    out = rewire.rewrite_frame(frame, space)
    assert out != frame and out[28:32] != frame[28:32]
    # A non-IP/ARP ethertype passes through untouched.
    other = b"\x00" * 12 + b"\x88\xb5" + b"\x00" * 20
    assert rewire.rewrite_frame(other, rewire.UnitSpace(0, 0)) == other
    assert space.map_addr("10.0.0.1") == space.map_addr("10.0.0.1")
    assert space.map_addr("10.0.0.1").startswith("240.")
    # endpoints of a rewritten frame match map_addr of the original ones on
    # the same space (first-seen allocation is stable)
    endpoints = rewire.l3_endpoints(frame)
    rewritten = rewire.l3_endpoints(out)
    assert endpoints is not None and rewritten is not None
    src, dst = endpoints
    rsrc, rdst = rewritten
    assert rsrc == space.map_addr(src) and rdst == space.map_addr(dst)


def test_rewire_unit_space_bounds() -> None:
    with pytest.raises(rewire.RewireError):
        rewire.UnitSpace(rewire.MAX_UNITS, 0)


def _ipv4_frag_frame(off: int, mf: bool, l4bytes: bytes, proto: int = 6) -> bytes:
    """An IPv4/TCP-or-UDP fragment record: ``off`` is the fragment offset in
    8-byte units, ``mf`` the more-fragments flag; ``l4bytes`` is whatever the
    fragment carries past its IP header."""
    src, dst = b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02"
    flags_frag = (0x2000 if mf else 0) | off
    total = 20 + len(l4bytes)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 7, flags_frag, 64, proto, 0, src, dst)
    ip = ip[:10] + struct.pack(">H", _checksum(ip)) + ip[12:]
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + b"\x08\x00"
    return eth + ip + l4bytes


def test_rewire_ipv4_nonfirst_fragment_keeps_its_payload() -> None:
    # Payload that happens to sit where a TCP checksum would be — the
    # rewriter must not mistake it for a header field.
    l4 = bytes(range(40))
    frame = _ipv4_frag_frame(1480 // 8, False, l4)
    out = rewire.rewrite_frame(frame, rewire.UnitSpace(0, 0))
    assert out[26:30] != frame[26:30]  # the addresses moved
    assert _checksum(out[14:34]) == 0  # the header checksum verifies
    assert out[34:] == l4  # the fragment payload is byte-identical


def test_rewire_ipv4_first_fragment_deltas_the_transport_checksum() -> None:
    # A first fragment holds the TCP header but not the full segment: the
    # checksum field is adjusted by the address delta, not recomputed.
    seg = struct.pack(">HHIIBBHHHBB", 12345, 80, 1, 0, 20, 0x18, 8192, 0xBEEF, 0, 0, 0)
    frame = _ipv4_frag_frame(0, True, seg + b"partial-payload")
    space = rewire.UnitSpace(0, 0)
    out = rewire.rewrite_frame(frame, space)
    old = b"\x0a\x00\x00\x01" + b"\x0a\x00\x00\x02"
    new = out[26:34]
    expected = rewire._delta_csum(old, new, 0xBEEF)
    assert out[14 + 20 + 16 : 14 + 20 + 18] == struct.pack(">H", expected or 0xFFFF)
    assert out[14 + 20 + 16 : 14 + 20 + 18] != b"\xbe\xef"
    # And the delta lands where a full recompute could not be verified.
    assert out[34 + 20 :] == seg[20:] + b"partial-payload"


def _gre_frame(
    outer_src: bytes = b"\x0a\x01\x00\x01",
    outer_dst: bytes = b"\x0a\x01\x00\x02",
    inner_src: bytes = b"\xc0\xa8\x0a\x01",
    inner_dst: bytes = b"\xc0\xa8\x0a\x02",
) -> bytes:
    """An Ethernet/IPv4/GRE frame carrying an inner IPv4 packet (18.gre_v2's shape)."""
    inner_ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 28, 1, 0, 64, 6, 0, inner_src, inner_dst)
    gre = struct.pack(">HH", 0x0000, 0x0800)  # flags+version, protocol
    total = 20 + len(gre) + len(inner_ip) + 8
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 47, 0, outer_src, outer_dst)
    ip = ip[:10] + struct.pack(">H", _checksum(ip)) + ip[12:]
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + b"\x08\x00"
    return eth + ip + gre + inner_ip + b"\x00" * 8


def test_shift_frame_addresses_moves_outer_and_keeps_checksums() -> None:
    frame = _ipv4_frame()
    assert rewire.shift_frame_addresses(frame, 0) == frame
    out = rewire.shift_frame_addresses(frame, 0x100000)
    assert out[26:30] == b"\x0a\x10\x00\x01" and out[30:34] == b"\x0a\x10\x00\x02"
    ihl = (out[14] & 0x0F) * 4
    assert _checksum(out[14 : 14 + ihl]) == 0
    udp = 14 + ihl
    seg = out[udp:]
    pseudo = out[26:34] + bytes([0, 17]) + struct.pack(">H", len(seg))
    assert _fold(_sum16(pseudo) + _sum16(seg)) == 0xFFFF
    # ports, MACs and payload untouched; a non-IP frame passes through.
    assert out[14 + ihl : 14 + ihl + 4] == frame[14 + ihl : 14 + ihl + 4]
    assert out[:14] == frame[:14]
    assert out[14 + ihl + 8 :] == frame[14 + ihl + 8 :]
    other = b"\x00" * 12 + b"\x88\xb5" + b"\x00" * 20
    assert rewire.shift_frame_addresses(other, 0x100000) == other


def test_shift_frame_addresses_arp_and_gre_inner() -> None:
    # ARP protocol addresses move like L3 endpoints; a GRE packet's inner
    # header does not (the shift touches only the outer header).
    arp = _arp_frame()
    out = rewire.shift_frame_addresses(arp, 0x100000)
    assert out[28:32] == b"\x0a\x10\x00\x01" and out[38:42] == b"\x0a\x10\x00\x02"
    gre = _gre_frame()
    shifted = rewire.shift_frame_addresses(gre, 0x100000)
    assert shifted[26:30] == b"\x0a\x11\x00\x01"
    inner = rewire.inner_l3_endpoints(shifted)
    assert inner == rewire.inner_l3_endpoints(gre) == ("192.168.10.1", "192.168.10.2")
    assert rewire.l3_endpoints(shifted) == ("10.17.0.1", "10.17.0.2")
    assert rewire.inner_l3_endpoints(_ipv4_frame()) is None


# --- expect -------------------------------------------------------------------


def test_expect_parse_and_to_attacks(tmp_path: Path) -> None:
    raw = _pcap_bytes(tmp_path, "x.pcap")
    packets = _packets(raw)
    rows = expect.parse(EXPECT_ROW + "\n" + EXPECT_ROW_NO_IP + "\n")
    assert len(rows) == 2 and rows[0].rule_id == "13" and rows[1].verdict == "respected"
    protocol_of: dict[str, Sequence[str]] = {"13": ["ip", "tcp"], "9": ["ip"]}
    attacks = expect.to_attacks(rows, unit="u", packets=packets, protocol_of=protocol_of)
    assert attacks[0]["rule_id"] == "13" and attacks[0]["proto"] == "tcp"
    assert attacks[0]["src"] == "10.0.0.1" and attacks[0]["dst"] == "10.0.0.2"
    assert attacks[0]["start_us"] == 1700000001500000
    assert attacks[1]["description"].startswith("[respected] ")
    # The second row has no endpoint attributes: counter=3 resolves them
    # from the third packet's bytes.
    endpoints = rewire.l3_endpoints(packets[2].data)
    assert endpoints is not None
    src, dst = endpoints
    assert attacks[1]["src"] == src and attacks[1]["dst"] == dst
    with pytest.raises(expect.ExpectError, match="rule 13"):
        expect.to_attacks(rows, unit="u", packets=packets, protocol_of={"9": ["ip"]})
    with pytest.raises(expect.ExpectError, match="line 1"):
        expect.parse('10,0,"",1,13,"detected","attack","d",{not json}\n')
    with pytest.raises(expect.ExpectError, match="packet 999"):
        expect.to_attacks(
            expect.parse(EXPECT_ROW_NO_IP.replace('"counter":3', '"counter":999')),
            unit="u",
            packets=packets,
            protocol_of={"9": ["ip"]},
        )


def test_to_attacks_and_place_on_a_tunnelled_packet(tmp_path: Path) -> None:
    # The expect trace names the packet's OUTER addresses, but the engine's
    # alert on a tunnelled packet carries the inner session — the truth
    # keeps the inner pair verbatim, marked fixed for the replay shift
    # (#103).
    gre = _gre_frame()
    packets = [pcap.Packet(1700000001500000, len(gre), gre)]
    row = (
        '10,0,"",1700000001,18,"detected","attack","Invalid GRE version detected",'
        '{"event_1":{"timestamp":1700000001.5,"counter":1,'
        '"attributes":[["ip.src","10.1.0.1"],["ip.dst","10.1.0.2"]]}}'
    )
    attacks = expect.to_attacks(
        expect.parse(row), unit="u", packets=packets, protocol_of={"18": ["ip", "gre"]}
    )
    (a,) = attacks
    assert (a["src"], a["dst"]) == ("192.168.10.1", "192.168.10.2")
    assert a["map_src"] is False and a["map_dst"] is False
    unit = corpus._Unit("u", "u.pcap", "ab" * 32, tuple(packets), tuple(attacks))
    placed, rows = corpus._place(unit, 0, packets[0].ts_us, "u", 0)
    (r,) = rows
    assert (r["src"], r["dst"]) == ("192.168.10.1", "192.168.10.2")
    assert r["src_fixed"] is True and r["dst_fixed"] is True
    # The corpus packet's outer header moved into the unit space; its
    # inner GRE header did not.
    outer = rewire.l3_endpoints(placed[0].data)
    assert outer is not None and outer[0].startswith("240.")
    assert rewire.inner_l3_endpoints(placed[0].data) == ("192.168.10.1", "192.168.10.2")


def test_to_attacks_marks_outer_trace_endpoints_for_remapping(tmp_path: Path) -> None:
    # The same trace on a plain packet: its addresses are the outer
    # header's, so the import remaps them (map_src/map_dst stay true).
    frame = _ipv4_frame(src=b"\x0a\x00\x00\x01", dst=b"\x0a\x00\x00\x02")
    packets = [pcap.Packet(1700000001500000, len(frame), frame)]
    attacks = expect.to_attacks(
        expect.parse(EXPECT_ROW.replace('"counter":2', '"counter":1')),
        unit="u",
        packets=packets,
        protocol_of={"13": ["ip", "tcp"]},
    )
    (a,) = attacks
    assert a["map_src"] is True and a["map_dst"] is True
    unit = corpus._Unit("u", "u.pcap", "ab" * 32, tuple(packets), tuple(attacks))
    _, rows = corpus._place(unit, 0, packets[0].ts_us, "u", 0)
    assert rows[0]["src"].startswith("240.") and "src_fixed" not in rows[0]


def test_expect_quoted_fields(tmp_path: Path) -> None:
    line = (
        '10,0,"",1,13,"detected","attack","a, b ""c"" d",'
        '{"e":{"timestamp":1.0,"counter":1,"attributes":[]}}'
    )
    (row,) = expect.parse(line)
    assert row.description == 'a, b "c" d'
    assert row.rule_id == "13"


# --- corpus import ------------------------------------------------------------


def _import_files(tmp_path: Path) -> dict[str, bytes]:
    return {
        "check/pcap/alpha.pcap": _pcap_bytes(tmp_path, "alpha.pcap", 20),
        "check/pcap/beta.pcap": _pcap_bytes(tmp_path, "beta.pcap", 7, seed=3),
        "check/pcap/gamma.cap": _pcap_bytes(tmp_path, "gamma.cap", 3, seed=5),
        "check/pcap/alpha.opt": b"-R\n",
        "check/pcap/delta.pcapng": b"\x0a\x0d\x0d\x0a" + b"\x00" * 40,
        "check/expect/alpha.csv": (EXPECT_ROW + "\n").encode(),
        "check/expect/beta.csv": (EXPECT_ROW_NO_IP + "\n").encode(),
        "check/expect/gamma.csv": b"",
    }


def test_import_assembles_units_and_truth(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path, _import_files(tmp_path))
    src = gitsrc.Source(repo, commit, "check/pcap")
    mpath = tmp_path / "corpus" / "manifest.yaml"
    mpath.parent.mkdir()
    m = corpus.load(mpath)
    e, outcome = corpus.import_entry(
        mpath,
        "atk",
        [src],
        m,
        seed=0,
        expect_dir="check/expect",
        classification=_classification(tmp_path),
        licence="Apache-2.0",
    )
    assert outcome == "generated"
    assert e["packets"] == 7 + 3  # alpha is excluded by its .opt sidecar
    gen = e["generator"]
    assert gen["kind"] == "import" and gen["repeat"] == 1
    assert [u["name"] for u in gen["units"]] == ["beta", "gamma"]
    excluded = {x["capture"]: x["reason"] for x in gen["excluded"]}
    assert "-R" in excluded["alpha.pcap"]
    assert "pcapng" in excluded["delta.pcapng"]
    assert not validate.manifest_errors(corpus.load(mpath))
    # The truth names units and rules; endpoints are in the remap space.
    gt = truth.load(mpath.parent / "data" / "atk.truth.json")
    assert len(gt.attacks) == 1
    assert gt.attacks[0].id == "beta:9:1" and str(gt.attacks[0].proto) == "ip"
    assert str(gt.attacks[0].src.network_address).startswith("240.")
    assert gt.pcap_sha256 == e["sha256"]
    # Idempotent.
    m = corpus.load(mpath)
    e2, outcome = corpus.import_entry(
        mpath,
        "atk",
        [src],
        m,
        seed=0,
        expect_dir="check/expect",
        classification=_classification(tmp_path),
        licence="Apache-2.0",
    )
    assert outcome == "unchanged" and e2 == e


def test_import_repeat_places_each_pass_in_new_spaces(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path, _import_files(tmp_path))
    src = gitsrc.Source(repo, commit, "check/pcap")
    mpath = tmp_path / "corpus" / "manifest.yaml"
    mpath.parent.mkdir()
    e, _ = corpus.import_entry(
        mpath,
        "atk",
        [src],
        corpus.load(mpath),
        seed=0,
        repeat=2,
        expect_dir="check/expect",
        classification=_classification(tmp_path),
        licence="Apache-2.0",
    )
    assert e["packets"] == 20
    assert [u["name"] for u in e["generator"]["units"]] == [
        "beta#r0",
        "gamma#r0",
        "beta#r1",
        "gamma#r1",
    ]
    gt = truth.load(mpath.parent / "data" / "atk.truth.json")
    assert len(gt.attacks) == 2
    ids = [a.id for a in gt.attacks]
    assert "beta#r0:9:1" in ids and "beta#r1:9:1" in ids
    # The two passes' packets occupy different addresses.
    _, packets = pcap.read_packets(mpath.parent / "data" / "atk.pcap")
    first, second = rewire.l3_endpoints(packets[0].data), rewire.l3_endpoints(packets[10].data)
    assert first != second


def test_import_skip_and_refusals(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path, _import_files(tmp_path))
    src = gitsrc.Source(repo, commit, "check/pcap")
    mpath = tmp_path / "corpus" / "manifest.yaml"
    mpath.parent.mkdir()
    with pytest.raises(ValueError, match="--skip"):
        corpus.import_entry(
            mpath,
            "atk",
            [src],
            corpus.load(mpath),
            skip=["(bad"],
            licence="Apache-2.0",
        )
    e, _ = corpus.import_entry(
        mpath,
        "atk",
        [src],
        corpus.load(mpath),
        skip=["beta"],
        licence="Apache-2.0",
    )
    caps = {u["capture"] for u in e["generator"]["units"]}
    assert "beta.pcap" not in caps
    assert any(x["capture"] == "beta.pcap" for x in e["generator"]["excluded"])
    # A label owned by a different writer is refused.
    with pytest.raises(ValueError, match="corpus mix"):
        corpus.mix_entry(mpath, "atk", "atk", "atk", 0.01, corpus.load(mpath))
    with pytest.raises(ValueError, match="repeat"):
        corpus.import_entry(mpath, "atk2", [src], corpus.load(mpath), repeat=0, licence="x")


def test_import_missing_expect_is_an_exclusion(tmp_path: Path) -> None:
    files = _import_files(tmp_path)
    del files["check/expect/beta.csv"]
    repo, commit = _repo(tmp_path, files)
    src = gitsrc.Source(repo, commit, "check/pcap")
    mpath = tmp_path / "corpus" / "manifest.yaml"
    mpath.parent.mkdir()
    e, _ = corpus.import_entry(
        mpath,
        "atk",
        [src],
        corpus.load(mpath),
        expect_dir="check/expect",
        classification=_classification(tmp_path),
        licence="Apache-2.0",
    )
    reasons = {x["capture"]: x["reason"] for x in e["generator"]["excluded"]}
    assert "no check/expect file" in reasons["beta.pcap"]


def test_import_refuses_a_label_it_does_not_own(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path, _import_files(tmp_path))
    src = gitsrc.Source(repo, commit, "check/pcap")
    mpath = tmp_path / "corpus" / "manifest.yaml"
    mpath.parent.mkdir()
    m = corpus.load(mpath)
    corpus.gen_entry(mpath, corpus.SETS["c-small"], 0, 20, 4, "genlabel", m)
    with pytest.raises(ValueError, match="not written by corpus import"):
        corpus.import_entry(mpath, "genlabel", [src], corpus.load(mpath), licence="x")


def _frag_capture(tmp_path: Path, name: str) -> bytes:
    """A two-record capture of one IPv4 fragment that never reassembles:
    two copies of the same mf=1 head fragment."""
    frame = _ipv4_frag_frame(0, True, b"\x00" * 16)
    out = tmp_path / name
    pcap.write_packets(out, [pcap.Packet(1_000_000 + i, len(frame), frame) for i in range(2)])
    return out.read_bytes()


def test_import_declares_the_derived_unreported_gap(tmp_path: Path) -> None:
    # W5: the importer computes from the capture bytes how many records
    # mmt-probe's reports will not carry, and records it — never guessed.
    files = _import_files(tmp_path)
    files["check/pcap/frag.pcap"] = _frag_capture(tmp_path, "frag.pcap")
    files["check/expect/frag.csv"] = (EXPECT_ROW + "\n").encode()
    repo, commit = _repo(tmp_path, files)
    src = gitsrc.Source(repo, commit, "check/pcap")
    mpath = tmp_path / "corpus" / "manifest.yaml"
    mpath.parent.mkdir()
    e, _ = corpus.import_entry(
        mpath,
        "atk",
        [src],
        corpus.load(mpath),
        expect_dir="check/expect",
        classification=_classification(tmp_path),
        licence="Apache-2.0",
    )
    gen = e["generator"]
    assert gen["unreported_packets"] == 2
    assert gen["unreported_reasons"] == {"ip-fragment-non-initial": 2}
    assert not validate.manifest_errors(corpus.load(mpath))


def test_import_declares_a_zero_gap_without_reasons(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path, _import_files(tmp_path))
    src = gitsrc.Source(repo, commit, "check/pcap")
    mpath = tmp_path / "corpus" / "manifest.yaml"
    mpath.parent.mkdir()
    e, _ = corpus.import_entry(mpath, "atk", [src], corpus.load(mpath), licence="x")
    assert e["generator"]["unreported_packets"] == 0
    assert "unreported_reasons" not in e["generator"]
    assert not validate.manifest_errors(corpus.load(mpath))


def test_import_keeps_the_existing_description_on_rebuild(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path, _import_files(tmp_path))
    src = gitsrc.Source(repo, commit, "check/pcap")
    mpath = tmp_path / "corpus" / "manifest.yaml"
    mpath.parent.mkdir()
    e, _ = corpus.import_entry(
        mpath, "atk", [src], corpus.load(mpath), licence="x", description="first"
    )
    assert e["description"] == "first"
    e2, outcome = corpus.import_entry(mpath, "atk", [src], corpus.load(mpath), licence="x")
    assert outcome == "unchanged" and e2["description"] == "first"
    e3, _ = corpus.import_entry(
        mpath, "atk", [src], corpus.load(mpath), licence="x", description="new"
    )
    assert e3["description"] == "new"


# --- corpus mix ---------------------------------------------------------------


def _mix_fixture(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    """A manifest with a c-large base and an imported attacks entry."""
    mpath = tmp_path / "corpus" / "manifest.yaml"
    mpath.parent.mkdir()
    m = corpus.load(mpath)
    corpus.gen_entry(mpath, corpus.SETS["c-large"], 0, 400, 4, "base", m)
    repo, commit = _repo(tmp_path, _import_files(tmp_path))
    src = gitsrc.Source(repo, commit, "check/pcap")
    m = corpus.load(mpath)
    corpus.import_entry(
        mpath,
        "atk",
        [src],
        m,
        expect_dir="check/expect",
        classification=_classification(tmp_path),
        licence="Apache-2.0",
    )
    return mpath, corpus.load(mpath)


def test_mix_injects_units_and_unions_truth(tmp_path: Path) -> None:
    mpath, m = _mix_fixture(tmp_path)
    e, outcome = corpus.mix_entry(mpath, "mix", "base", "atk", 0.05, m)
    assert outcome == "generated"
    gen = e["generator"]
    assert gen["kind"] == "mix" and gen["base"]["label"] == "base"
    assert e["packets"] == 400 + gen["attack_packets"]
    assert gen["attack_packets"] == sum(u["packets"] for u in gen["units"])
    assert gen["attack_packets"] >= round(0.05 * 400 / 0.95)
    assert not validate.manifest_errors(corpus.load(mpath))
    gt = truth.load(mpath.parent / "data" / "mix.truth.json")
    assert gt.pcap_sha256 == e["sha256"] and len(gt.attacks) >= 2
    # Deterministic: identical rerun.
    m = corpus.load(mpath)
    e2, outcome = corpus.mix_entry(mpath, "mix", "base", "atk", 0.05, m)
    assert outcome == "unchanged" and e2 == e


def test_mix_injects_every_unit_once_in_seeded_order(tmp_path: Path) -> None:
    mpath, m = _mix_fixture(tmp_path)
    # 2.5 % on 400 base packets targets 10 attack packets: exactly one pass.
    e, _ = corpus.mix_entry(mpath, "mix", "base", "atk", 0.025, m)
    names = [u["unit"] for u in e["generator"]["units"]]
    assert sorted(names) == ["beta", "gamma"]
    assert all(u["pass"] == 0 for u in e["generator"]["units"])


def test_mix_skip_drops_the_unit_and_its_truth_rows(tmp_path: Path) -> None:
    # A unit whose detection domain is the whole stream — not its own
    # flow — cannot carry a per-copy expectation under interleaving: the
    # mix skips it and drops its rows (#103).
    mpath, m = _mix_fixture(tmp_path)
    with pytest.raises(ValueError, match="--skip"):
        corpus.mix_entry(mpath, "mix", "base", "atk", 0.05, m, skip=["(bad"])
    with pytest.raises(ValueError, match="nothing to mix"):
        corpus.mix_entry(mpath, "mix", "base", "atk", 0.05, m, skip=["."])
    e, _ = corpus.mix_entry(mpath, "mix", "base", "atk", 0.05, m, skip=["beta"])
    gen = e["generator"]
    assert gen["skip"] == ["beta"]
    assert all(u["unit"] == "gamma" for u in gen["units"])
    assert gen["excluded"] == [{"unit": "beta", "reason": "skipped: matches --skip 'beta'"}]
    # beta carried the only truth row: the mixed truth is empty.
    gt = truth.load(mpath.parent / "data" / "mix.truth.json")
    assert list(gt.attacks) == []
    assert not validate.manifest_errors(corpus.load(mpath))


def test_mix_refusals(tmp_path: Path) -> None:
    mpath, m = _mix_fixture(tmp_path)
    with pytest.raises(ValueError, match="rate"):
        corpus.mix_entry(mpath, "mix", "base", "atk", 0.5, m)
    with pytest.raises(ValueError, match="--base"):
        corpus.mix_entry(mpath, "mix", "none", "atk", 0.05, m)
    with pytest.raises(ValueError, match=r"no ground truth|has no ground truth"):
        corpus.mix_entry(mpath, "mix", "atk", "base", 0.05, m)
    # A base already in 240.0.0.0/4 is refused: the imported capture is
    # remapped there.
    with pytest.raises(ValueError, match=r"240\.0\.0\.0/4"):
        corpus.mix_entry(mpath, "mix", "atk", "atk", 0.05, m)


def test_mix_duplicate_ids_get_suffixes(tmp_path: Path) -> None:
    mpath, m = _mix_fixture(tmp_path)
    # A 49 % rate on a 400-packet base injects ~380 attack packets: thirteen
    # passes over the three units, so the same alert ids recur with #k.
    corpus.mix_entry(mpath, "mix", "base", "atk", 0.49, m)
    gt = truth.load(mpath.parent / "data" / "mix.truth.json")
    ids = [a.id for a in gt.attacks]
    assert len(ids) == len(set(ids))
    assert any("#" in i for i in ids)


def test_mix_label_owned_by_import_is_refused(tmp_path: Path) -> None:
    mpath, m = _mix_fixture(tmp_path)
    with pytest.raises(ValueError, match="corpus mix"):
        corpus.mix_entry(mpath, "atk", "base", "atk", 0.05, m)


def _mix_fixture_with_frag(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    """Like :func:`_mix_fixture` but the attack import carries a fragment
    unit, so its merged capture leaves a positive declared gap."""
    mpath = tmp_path / "corpus" / "manifest.yaml"
    mpath.parent.mkdir()
    m = corpus.load(mpath)
    corpus.gen_entry(mpath, corpus.SETS["c-large"], 0, 400, 4, "base", m)
    files = _import_files(tmp_path)
    files["check/pcap/frag.pcap"] = _frag_capture(tmp_path, "frag.pcap")
    files["check/expect/frag.csv"] = (EXPECT_ROW + "\n").encode()
    repo, commit = _repo(tmp_path, files)
    src = gitsrc.Source(repo, commit, "check/pcap")
    m = corpus.load(mpath)
    corpus.import_entry(
        mpath,
        "atk",
        [src],
        m,
        expect_dir="check/expect",
        classification=_classification(tmp_path),
        licence="Apache-2.0",
    )
    return mpath, corpus.load(mpath)


def test_mix_declares_the_merged_unreported_gap(tmp_path: Path) -> None:
    # The declared gap is recomputed on the merged capture, so it follows
    # the attack units actually injected (once each at this rate).
    mpath, m = _mix_fixture_with_frag(tmp_path)
    e, _ = corpus.mix_entry(mpath, "mix", "base", "atk", 0.025, m)
    gen = e["generator"]
    assert gen["unreported_packets"] == 2
    assert gen["unreported_reasons"] == {"ip-fragment-non-initial": 2}
    assert not validate.manifest_errors(corpus.load(mpath))


def test_mix_keeps_the_existing_description_on_rebuild(tmp_path: Path) -> None:
    mpath, m = _mix_fixture(tmp_path)
    e, _ = corpus.mix_entry(mpath, "mix", "base", "atk", 0.05, m, description="first")
    assert e["description"] == "first"
    e2, outcome = corpus.mix_entry(mpath, "mix", "base", "atk", 0.05, corpus.load(mpath))
    assert outcome == "unchanged" and e2["description"] == "first"
