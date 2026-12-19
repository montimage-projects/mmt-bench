"""The pcap corpus: ``corpus/manifest.yaml`` and the synthetic sets (#7).

The manifest lists every capture by sha256, with its source, licence, size,
packet count, average packet size and ground-truth file (plan §B6). Its schema
is committed as ``src/mbench/schemas/corpus-manifest.schema.json`` and checked
by ``mbench validate corpus/manifest.yaml``.

Captures are never committed: an entry's ``path`` is relative to the
manifest's directory and always under its ``data/`` directory, which git
ignores. An entry marked ``local_only`` (the anonymised dgx-spark capture) is
shown everywhere else, in results and reports included, only by its label and
sha256: :func:`result_ref` is the one place that decides what may be shown.

``mbench corpus gen`` writes C-small (64 B frames) and C-large (1500 B frames)
in pure Python (:mod:`mbench.pcap`). The bytes depend only on the set, the
seed, the packet count and the flow count, never on the host, the time or the
Python version: the pseudo-random bytes come from SHA-256 in counter mode, not
from :mod:`random`, whose streams Python does not promise to keep.

``--data-in-syn N`` makes the first N packets TCP SYNs carrying payload — the
mmt-security rule-13 trigger — each on its own 5-tuple, and writes a
``data/<label>.truth.json`` listing one attack per such packet, so a run's
``detection`` is scored against ground truth the generator itself guarantees
(review of #9).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from mbench import attribution, gitsrc, pcap, rewire

#: The manifest, relative to the repository root.
DEFAULT_MANIFEST = Path("corpus/manifest.yaml")
#: Where captures live, relative to the manifest's directory (git-ignored).
DATA_DIR = "data"
SCHEMA_VERSION = 1

#: Bumped whenever the bytes :func:`generate` writes change for the same
#: parameters, so an old manifest entry is never matched to new bytes.
GENERATOR_VERSION = 1
#: The licence recorded for generated sets: synthetic bytes with no
#: third-party content.
GENERATED_LICENCE = "CC0-1.0"

#: The schema's ``label`` pattern, checked before a file is ever written.
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

#: Bumped whenever the bytes an import or a mix writes change for the same
#: inputs (the rewriter, the layout, the gap between units).
IMPORT_VERSION = 1
MIX_VERSION = 1
#: The gap between assembled units inside an imported capture.
IMPORT_GAP_US = 1_000_000
#: Suffixes an import source directory's captures may have.
IMPORT_SUFFIXES = (".pcap", ".cap")
#: The committed rule classification that gives each expect row its proto:
#: the same protocols the adapter's alerts pick from.
DEFAULT_CLASSIFICATION = Path("rulesets/mmt-security.classification.yaml")

#: Field order of a manifest entry, as it is written.
ENTRY_FIELDS = (
    "label",
    "path",
    "sha256",
    "size_bytes",
    "packets",
    "avg_packet_bytes",
    "source",
    "licence",
    "ground_truth",
    "local_only",
    "description",
    "generator",
)

MANIFEST_HEADER = """\
# The pcap corpus (plan §B6), checked by `mbench validate corpus/manifest.yaml`
# against src/mbench/schemas/corpus-manifest.schema.json.
#
# Captures are never committed: each `path` is under corpus/data/, which git
# ignores. `mbench corpus gen` regenerates the synthetic sets byte for byte,
# `mbench corpus add` registers a local capture, and `mbench corpus check`
# compares every file present with its sha256. A `local_only` entry is shown
# in results and reports only by label and sha256.
#
# `mbench corpus gen` and `mbench corpus add` rewrite this file: comments other
# than this header are not kept.
"""

# --- synthetic sets ----------------------------------------------------------

#: Ethernet II + IPv4 (no options) + UDP.
HEADER_BYTES = 14 + 20 + 8
#: Ethernet II + IPv4 (no options) + TCP (no options): a --data-in-syn frame.
TCP_HEADER_BYTES = 14 + 20 + 20
#: The payload starts with the packet's 8-byte sequence number.
MIN_FRAME_BYTES = HEADER_BYTES + 8
#: The first timestamp, 2026-01-01T00:00:00Z, and the gap between packets.
BASE_TIME = 1_767_225_600
GAP_USEC = 1
#: The first packet time of an assembled import or mix capture (the
#: generated sets' own base — a corpus timeline always starts there).
ASSEMBLED_BASE_US = BASE_TIME * 1_000_000
#: UDP discard (RFC 863): no DPI engine parses its payload as an L7 protocol.
DST_PORT = 9
#: The destination port of --data-in-syn packets: the port mmt-security's own
#: check capture 13.data_in_SYN.pcap uses.
SYN_DPORT = 6363
#: At most this much memory for the flow table: one flow holds about
#: ``frame_bytes`` of precomputed bytes, so the cap scales with the frame size.
FLOW_BUDGET_BYTES = 256 << 20


@dataclass(frozen=True)
class SetSpec:
    """A synthetic set ``mbench corpus gen`` can write."""

    name: str
    frame_bytes: int
    packets: int
    flows: int
    description: str


SETS: dict[str, SetSpec] = {
    s.name: s
    for s in (
        SetSpec(
            "c-small",
            64,
            1_000_000,
            1024,
            "synthetic 64 B Ethernet/IPv4/UDP frames (packet-rate bound)",
        ),
        SetSpec(
            "c-large",
            1500,
            100_000,
            1024,
            "synthetic 1500 B Ethernet/IPv4/UDP frames (byte-rate bound)",
        ),
    )
}


class _Stream:
    """Deterministic pseudo-random bytes: SHA-256 of a key and a counter."""

    def __init__(self, key: bytes) -> None:
        self._key = key
        self._counter = 0
        self._buf = b""

    def take(self, n: int) -> bytes:
        parts = [self._buf]
        have = len(self._buf)
        while have < n:
            block = hashlib.sha256(self._key + self._counter.to_bytes(8, "big")).digest()
            self._counter += 1
            parts.append(block)
            have += len(block)
        data = b"".join(parts)
        self._buf = data[n:]
        return data[:n]

    def uint(self, nbytes: int) -> int:
        return int.from_bytes(self.take(nbytes), "big")


def _sum16(data: bytes) -> int:
    """The 16-bit one's-complement sum of ``data``, not folded."""
    if len(data) % 2:
        data += b"\0"
    return sum(struct.unpack(f">{len(data) // 2}H", data))


def _fold(total: int) -> int:
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


@dataclass(frozen=True)
class _Flow:
    prefix: bytes  # IPv4 + UDP ports and length (the Ethernet header is the plan's)
    filler: bytes  # the payload after the sequence number
    partial: int  # checksum sum of the pseudo-header, UDP header and filler


@dataclass(frozen=True)
class _SynFlow:
    """One ``--data-in-syn`` packet's 5-tuple and per-flow bytes.

    Each such packet is its own TCP flow, so the mmt-security rule-13 alert
    it raises belongs to that flow alone — and to that attack alone in the
    generated ground truth.
    """

    src_ip: int
    dst_ip: int
    sport: int
    seq: int
    filler: bytes  # the payload after the sequence number


@dataclass(frozen=True)
class _Plan:
    """What :func:`generate` writes: the MACs, the UDP flows, the SYN flows."""

    src_mac: bytes
    dst_mac: bytes
    udp_flows: list[_Flow]
    syn_flows: list[_SynFlow]


def _udp_flows(
    stream: _Stream, spec: SetSpec, flows: int
) -> tuple[list[_Flow], set[tuple[int, int, int]]]:
    """The ``flows`` distinct UDP 5-tuples and their drawn ``seen`` set."""
    ip_len = spec.frame_bytes - 14
    udp_len = ip_len - 20
    filler_len = udp_len - 16
    seen: set[tuple[int, int, int]] = set()
    out: list[_Flow] = []
    while len(out) < flows:
        src_ip = 0xC6120000 | stream.uint(2)  # 198.18.0.0/16
        dst_ip = 0xC6130000 | stream.uint(2)  # 198.19.0.0/16
        sport = 49152 + (stream.uint(2) & 0x3FFF)  # the dynamic port range
        key = (src_ip, dst_ip, sport)
        if key in seen:
            continue
        seen.add(key)
        ip = struct.pack(">BBHHHBBHII", 0x45, 0, ip_len, 0, 0x4000, 64, 17, 0, src_ip, dst_ip)
        ip = ip[:10] + struct.pack(">H", 0xFFFF - _fold(_sum16(ip))) + ip[12:]
        udp = struct.pack(">HHH", sport, DST_PORT, udp_len)
        filler = stream.take(filler_len)
        pseudo = struct.pack(">IIBBH", src_ip, dst_ip, 0, 17, udp_len)
        partial = _sum16(pseudo) + _sum16(udp) + _sum16(filler)
        out.append(_Flow(ip + udp, filler, partial))
    return out, seen


def _syn_flows(
    stream: _Stream, spec: SetSpec, count: int, seen: set[tuple[int, int, int]]
) -> list[_SynFlow]:
    """``count`` TCP 5-tuples for the SYN+payload packets, drawn last."""
    out: list[_SynFlow] = []
    filler_len = max(0, spec.frame_bytes - TCP_HEADER_BYTES - 8)
    while len(out) < count:
        src_ip = 0xC6120000 | stream.uint(2)
        dst_ip = 0xC6130000 | stream.uint(2)
        sport = 49152 + (stream.uint(2) & 0x3FFF)
        key = (src_ip, dst_ip, sport)
        if key in seen:
            continue
        seen.add(key)
        out.append(_SynFlow(src_ip, dst_ip, sport, stream.uint(4), stream.take(filler_len)))
    return out


def max_flows(spec: SetSpec, packets: int) -> int:
    """The largest flow count allowed, bounded by packets and the flow budget."""
    return min(packets, 1 << 20, max(1, FLOW_BUDGET_BYTES // spec.frame_bytes))


def _check_params(spec: SetSpec, seed: int, packets: int, flows: int, data_in_syn: int = 0) -> None:
    """The bounds :func:`generate` enforces, raised before any file is written."""
    if seed < 0:
        raise ValueError("the seed must be >= 0")
    if packets < 1:
        raise ValueError("the packet count must be >= 1")
    if not 1 <= flows <= max_flows(spec, packets):
        raise ValueError(f"the flow count must be between 1 and {max_flows(spec, packets)}")
    if spec.frame_bytes < MIN_FRAME_BYTES:  # pragma: no cover - the sets are fixed
        raise ValueError(f"frames must be at least {MIN_FRAME_BYTES} B")
    if data_in_syn < 0:
        raise ValueError("the data-in-SYN packet count must be >= 0")
    if data_in_syn > packets:
        raise ValueError("the data-in-SYN packet count must be <= the packet count")
    if data_in_syn and spec.frame_bytes < TCP_HEADER_BYTES + 1:
        raise ValueError(
            f"frames must be at least {TCP_HEADER_BYTES + 1} B for a TCP SYN packet with payload"
        )


def _checked_plan(spec: SetSpec, seed: int, packets: int, flows: int, data_in_syn: int) -> _Plan:
    """Check the parameters and build the plan; see :func:`generate`."""
    _check_params(spec, seed, packets, flows, data_in_syn)
    stream = _Stream(f"mbench corpus gen v{GENERATOR_VERSION} {spec.name} {seed}".encode())
    # Locally administered unicast MACs, and addresses from 198.18.0.0/15, the
    # range RFC 2544 reserves for benchmarks.
    src_mac = bytes([0x02]) + stream.take(5)
    dst_mac = bytes([0x02]) + stream.take(5)
    if dst_mac == src_mac:  # pragma: no cover - a 2^-40 chance
        dst_mac = bytes([0x02]) + bytes(5)
    udp_flows, seen = _udp_flows(stream, spec, flows)
    syn_flows = _syn_flows(stream, spec, data_in_syn, seen)
    return _Plan(src_mac, dst_mac, udp_flows, syn_flows)


def _syn_frame(plan: _Plan, flow: _SynFlow, n: int, spec: SetSpec) -> bytes:
    """The ``n``\\ th packet: Ethernet/IPv4/TCP SYN carrying a payload."""
    payload = (struct.pack(">Q", n) + flow.filler)[: spec.frame_bytes - TCP_HEADER_BYTES]
    ip_len = spec.frame_bytes - 14
    ip = struct.pack(">BBHHHBBHII", 0x45, 0, ip_len, 0, 0x4000, 64, 6, 0, flow.src_ip, flow.dst_ip)
    ip = ip[:10] + struct.pack(">H", 0xFFFF - _fold(_sum16(ip))) + ip[12:]
    tcp = struct.pack(">HHIIBBHHH", flow.sport, SYN_DPORT, flow.seq, 0, 5 << 4, 0x02, 65535, 0, 0)
    pseudo = struct.pack(">IIBBH", flow.src_ip, flow.dst_ip, 0, 6, 20 + len(payload))
    checksum = 0xFFFF - _fold(_sum16(pseudo) + _sum16(tcp) + _sum16(payload))
    return (
        plan.dst_mac
        + plan.src_mac
        + b"\x08\x00"
        + ip
        + tcp[:16]
        + struct.pack(">H", checksum or 0xFFFF)
        + tcp[18:]
        + payload
    )


def generate(
    spec: SetSpec, seed: int, packets: int, flows: int, out: Path, *, data_in_syn: int = 0
) -> list[_SynFlow]:
    """Write ``packets`` frames of ``spec.frame_bytes`` bytes to ``out``.

    Each frame is Ethernet II, IPv4 and UDP to the discard port, with valid
    checksums. The packets go round-robin over ``flows`` distinct 5-tuples, and
    each payload starts with the packet's sequence number. The first
    ``data_in_syn`` packets are instead TCP SYNs carrying payload — the
    mmt-security rule-13 trigger — each on its own 5-tuple; their flows are
    returned so the caller can write the matching ground truth. Timestamps
    start at :data:`BASE_TIME` and are :data:`GAP_USEC` apart. The file is
    written next to ``out`` first and renamed, so a failed run never leaves a
    partial file under the final name.
    """
    plan = _checked_plan(spec, seed, packets, flows, data_in_syn)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(f".{out.name}.tmp")
    record = struct.Struct("<IIII")
    seq = struct.Struct(">Q")
    words = struct.Struct(">HHHH")
    length = spec.frame_bytes
    udp_flows = plan.udp_flows
    syn_flows = plan.syn_flows
    nflows = len(udp_flows)
    eth = plan.dst_mac + plan.src_mac + b"\x08\x00"
    try:
        with open(tmp, "wb") as f:
            pcap.Writer(f)
            for i in range(packets):
                usec = i * GAP_USEC
                header = record.pack(
                    BASE_TIME + usec // 1_000_000, usec % 1_000_000, length, length
                )
                if i < len(syn_flows):
                    f.write(header + _syn_frame(plan, syn_flows[i], i, spec))
                    continue
                flow = udp_flows[i % nflows]
                seq_bytes = seq.pack(i)
                checksum = 0xFFFF - _fold(flow.partial + sum(words.unpack(seq_bytes)))
                f.write(
                    header
                    + eth
                    + flow.prefix
                    + struct.pack(">H", checksum or 0xFFFF)
                    + seq_bytes
                    + flow.filler
                )
        os.replace(tmp, out)
    finally:
        tmp.unlink(missing_ok=True)
    return syn_flows


# --- layered set (c-layers, #88) -----------------------------------------------
#
# `mbench corpus gen c-layers` writes BOTH variants in one run:
# `c-layers-match` (~1% trigger units per layer) and `c-layers-nomatch`
# (same traffic shape, zero triggers). The trigger parameters are constants so
# the rule files in rulesets/p5-layers/ and the unit tests read the same values.

#: The set name accepted by ``mbench corpus gen``; writes ``<prefix>-match``
#: and ``<prefix>-nomatch`` (prefix = set name or --label).
LAYERS_SET = "c-layers"
#: Bumped whenever the c-layers bytes change for the same parameters.
LAYERS_GENERATOR_VERSION = 2
LAYERS_DEFAULT_PACKETS = 10_000
LAYERS_DEFAULT_FLOWS = 64

#: Trigger parameters shared with rulesets/p5-layers/*.
LAYER_TRIGGER_TTL = 99
LAYER_UDP_PORT = 53535
LAYER_UDP_PREFIX = b"P5UDPX:"
LAYER_HTTP_TOKEN = "mb5token"
LAYER_TCP_DPORT = 8080
LAYER_HTTP_DPORT = 80
#: The non-80 HTTP port half the l7-http units run on (#89): the four tools'
#: l7-http rules are declared port-agnostic — alternating the port makes the
#: corpus test that claim instead of the port number.
LAYER_HTTP_DPORT_ALT = 8080
#: ARP sender protocol addresses the l2-eth rules watch.
LAYER_ARP_WATCHED = ("198.18.0.10", "198.18.0.11")

LAYER_NAMES = ("l2-eth", "l3-ip", "l4-tcp", "l4-udp", "l7-http")

#: Per-layer proto name used in the truth rows (mmt aliases: arp, ip, tcp, udp, http).
LAYER_PROTOS = {
    "l2-eth": "arp",
    "l3-ip": "ip",
    "l4-tcp": "tcp",
    "l4-udp": "udp",
    "l7-http": "http",
}

#: Rule ids each tool reports for a trigger of that layer, in the spelling
#: the tool itself emits: mmt property_id, Suricata ``sid:<n>``, Snort 3
#: ``gid:sid:rev``, Zeek the module-qualified ``Notice::Type``. Tools that
#: cannot express a layer are absent (l2-eth Suricata and Snort 3, l4-udp mmt).
LAYER_RULE_IDS = {
    "l2-eth": {
        "mmt-probe": ["9101"],
        "zeek": ["P5Layers::P5_L2_ARP_WATCHED_SENDER"],
    },
    "l3-ip": {
        "mmt-probe": ["9102"],
        "suricata": ["sid:9100002", "9100002"],
        "snort3": ["1:9100002:1"],
        "zeek": ["P5Layers::P5_L3_IPV4_TTL"],
    },
    "l4-tcp": {
        "mmt-probe": ["9103"],
        "suricata": ["sid:9100003", "9100003"],
        "snort3": ["1:9100003:1"],
        "zeek": ["P5Layers::P5_L4_TCP_SYN_PAYLOAD"],
    },
    "l4-udp": {
        "suricata": ["sid:9100004", "9100004"],
        "snort3": ["1:9100004:1"],
        "zeek": ["P5Layers::P5_L4_UDP_PREFIX"],
    },
    "l7-http": {
        "mmt-probe": ["9105"],
        "suricata": ["sid:9100005", "9100005"],
        "snort3": ["1:9100005:1"],
        "zeek": ["P5Layers::P5_L7_HTTP_URI_TOKEN"],
    },
}

LAYER_DESCRIPTIONS = {
    "l2-eth": "ARP reply whose sender IP is in the watched set",
    "l3-ip": f"IPv4 packet with TTL {LAYER_TRIGGER_TTL}",
    "l4-tcp": "TCP SYN carrying payload",
    "l4-udp": (
        f"UDP datagram to port {LAYER_UDP_PORT} with payload prefix {LAYER_UDP_PREFIX.decode()!r}"
    ),
    "l7-http": f"HTTP/1.1 request whose URI contains {LAYER_HTTP_TOKEN!r}",
}


def _ipv4_header(src_ip: int, dst_ip: int, proto: int, ttl: int, l4: bytes) -> bytes:
    """A 20-byte IPv4 header (no options) over ``l4``, with valid checksum."""
    header = struct.pack(
        ">BBHHHBBHII", 0x45, 0, 20 + len(l4), 0, 0x4000, ttl, proto, 0, src_ip, dst_ip
    )
    checksum = 0xFFFF - _fold(_sum16(header))
    return header[:10] + struct.pack(">H", checksum) + header[12:]


def _arp_frame(src_mac: bytes, dst_mac: bytes, spa: int, tpa: int) -> bytes:
    """An Ethernet/ARP reply frame (op 2): ``spa`` is at ``src_mac``."""
    body = (
        struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2)
        + src_mac
        + struct.pack(">I", spa)
        + dst_mac
        + struct.pack(">I", tpa)
    )
    return dst_mac + src_mac + b"\x08\x06" + body


def _udp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: int,
    dst_ip: int,
    sport: int,
    dport: int,
    payload: bytes,
    ttl: int = 64,
) -> bytes:
    """An Ethernet/IPv4/UDP frame with valid checksums."""
    udp_len = 8 + len(payload)
    header = struct.pack(">HHHH", sport, dport, udp_len, 0)
    pseudo = struct.pack(">IIBBH", src_ip, dst_ip, 0, 17, udp_len)
    checksum = 0xFFFF - _fold(_sum16(pseudo) + _sum16(header) + _sum16(payload))
    l4 = header[:6] + struct.pack(">H", checksum or 0xFFFF) + payload
    ip = _ipv4_header(src_ip, dst_ip, 17, ttl, l4)
    return dst_mac + src_mac + b"\x08\x00" + ip + l4


def _tcp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: int,
    dst_ip: int,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    ttl: int = 64,
) -> bytes:
    """An Ethernet/IPv4/TCP frame (no options) with valid checksums."""
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = struct.pack(">IIBBH", src_ip, dst_ip, 0, 6, 20 + len(payload))
    checksum = 0xFFFF - _fold(_sum16(pseudo) + _sum16(tcp) + _sum16(payload))
    l4 = tcp[:16] + struct.pack(">H", checksum or 0xFFFF) + tcp[18:] + payload
    ip = _ipv4_header(src_ip, dst_ip, 6, ttl, l4)
    return dst_mac + src_mac + b"\x08\x00" + ip + l4


def _layers_draw(stream: _Stream) -> tuple[int, int, int, bytes, bytes]:
    """A fresh 5-tuple (src/dst benchmark IPs, source port) and MAC pair."""
    src_ip = 0xC6120000 | stream.uint(2)  # 198.18.0.0/16
    dst_ip = 0xC6130000 | stream.uint(2)  # 198.19.0.0/16
    sport = 49152 + (stream.uint(2) & 0x3FFF)
    src_mac = b"\x02" + stream.take(5)
    dst_mac = b"\x02" + stream.take(5)
    return src_ip, dst_ip, sport, src_mac, dst_mac


def _layers_arp_unit(
    stream: _Stream, match: bool, index: int
) -> tuple[list[bytes], dict[str, Any] | None]:
    """One ARP reply. ``spa`` is a watched IP in match, a random benchmark IP
    (never a watched one) in nomatch — the single trigger frame is at index 0."""
    src_ip, dst_ip, _, src_mac, dst_mac = _layers_draw(stream)
    if match:
        spa = int(ipaddress.IPv4Address(LAYER_ARP_WATCHED[index % len(LAYER_ARP_WATCHED)]))
    else:
        watched = {int(ipaddress.IPv4Address(ip)) for ip in LAYER_ARP_WATCHED}
        spa = src_ip
        while spa in watched:
            spa = 0xC6120000 | stream.uint(2)
    frame = _arp_frame(src_mac, dst_mac, spa, dst_ip)
    attack = (
        {
            "layer": "l2-eth",
            "offset": 0,
            "src": str(ipaddress.IPv4Address(spa)),
            "dst": str(ipaddress.IPv4Address(dst_ip)),
        }
        if match
        else None
    )
    return [frame], attack


def _layers_ttl_unit(stream: _Stream, match: bool) -> tuple[list[bytes], dict[str, Any] | None]:
    """One IPv4/UDP datagram; TTL is the watched value in match, 64 in nomatch."""
    src_ip, dst_ip, sport, src_mac, dst_mac = _layers_draw(stream)
    ttl = LAYER_TRIGGER_TTL if match else 64
    frame = _udp_frame(src_mac, dst_mac, src_ip, dst_ip, sport, DST_PORT, stream.take(32), ttl=ttl)
    attack = (
        {
            "layer": "l3-ip",
            "offset": 0,
            "src": str(ipaddress.IPv4Address(src_ip)),
            "dst": str(ipaddress.IPv4Address(dst_ip)),
        }
        if match
        else None
    )
    return [frame], attack


def _layers_tcp_unit(stream: _Stream, match: bool) -> tuple[list[bytes], dict[str, Any] | None]:
    """A complete handshake (SYN, SYN/ACK, ACK). In match the SYN carries
    payload (frame 0 is the trigger); in nomatch it is empty."""
    src_ip, dst_ip, sport, src_mac, dst_mac = _layers_draw(stream)
    seq_c, seq_s = stream.uint(4), stream.uint(4)
    syn_payload = stream.take(24) if match else b""
    consumed = 1 + len(syn_payload)
    frames = [
        _tcp_frame(
            src_mac, dst_mac, src_ip, dst_ip, sport, LAYER_TCP_DPORT, seq_c, 0, 0x02, syn_payload
        ),
        _tcp_frame(
            dst_mac, src_mac, dst_ip, src_ip, LAYER_TCP_DPORT, sport, seq_s, seq_c + consumed, 0x12
        ),
        _tcp_frame(
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            sport,
            LAYER_TCP_DPORT,
            seq_c + consumed,
            seq_s + 1,
            0x10,
        ),
    ]
    attack = (
        {
            "layer": "l4-tcp",
            "offset": 0,
            "src": str(ipaddress.IPv4Address(src_ip)),
            "dst": str(ipaddress.IPv4Address(dst_ip)),
        }
        if match
        else None
    )
    return frames, attack


def _layers_udp_unit(stream: _Stream, match: bool) -> tuple[list[bytes], dict[str, Any] | None]:
    """One UDP datagram to the watched port; the payload starts with the fixed
    prefix in match, with random bytes of the same length in nomatch."""
    src_ip, dst_ip, sport, src_mac, dst_mac = _layers_draw(stream)
    head = LAYER_UDP_PREFIX if match else stream.take(len(LAYER_UDP_PREFIX))
    frame = _udp_frame(
        src_mac, dst_mac, src_ip, dst_ip, sport, LAYER_UDP_PORT, head + stream.take(25)
    )
    attack = (
        {
            "layer": "l4-udp",
            "offset": 0,
            "src": str(ipaddress.IPv4Address(src_ip)),
            "dst": str(ipaddress.IPv4Address(dst_ip)),
        }
        if match
        else None
    )
    return [frame], attack


def _layers_http_unit(
    stream: _Stream, match: bool, index: int
) -> tuple[list[bytes], dict[str, Any] | None]:
    """A full HTTP/1.1 exchange: handshake, GET, 200 response, teardown. The
    GET (frame 3) is the trigger when its URI carries the token; the nomatch
    URI is the same length without it. The server port alternates between
    :data:`LAYER_HTTP_DPORT` (even units) and :data:`LAYER_HTTP_DPORT_ALT`
    (odd units) — the layer rules are port-agnostic, so the capture makes
    each tool prove it on both ports."""
    src_ip, dst_ip, sport, src_mac, dst_mac = _layers_draw(stream)
    seq_c, seq_s = stream.uint(4), stream.uint(4)
    dport = LAYER_HTTP_DPORT if index % 2 == 0 else LAYER_HTTP_DPORT_ALT
    query = LAYER_HTTP_TOKEN if match else "r3sult00"  # same length, no token
    request = f"GET /search?q={query}&p=1 HTTP/1.1\r\nHost: bench.local\r\n\r\n".encode()
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"

    def c2s(seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
        return _tcp_frame(src_mac, dst_mac, src_ip, dst_ip, sport, dport, seq, ack, flags, payload)

    def s2c(seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
        return _tcp_frame(dst_mac, src_mac, dst_ip, src_ip, dport, sport, seq, ack, flags, payload)

    frames = [
        c2s(seq_c, 0, 0x02),  # SYN
        s2c(seq_s, seq_c + 1, 0x12),  # SYN/ACK
        c2s(seq_c + 1, seq_s + 1, 0x10),  # ACK
        c2s(seq_c + 1, seq_s + 1, 0x18, request),  # GET — the trigger frame
        s2c(seq_s + 1, seq_c + 1 + len(request), 0x18, response),  # 200 OK
        c2s(seq_c + 1 + len(request), seq_s + 1 + len(response), 0x11),  # FIN/ACK
        s2c(seq_s + 1 + len(response), seq_c + 2 + len(request), 0x11),  # FIN/ACK
        c2s(seq_c + 2 + len(request), seq_s + 2 + len(response), 0x10),  # ACK
    ]
    attack = (
        {
            "layer": "l7-http",
            "offset": 3,
            "src": str(ipaddress.IPv4Address(src_ip)),
            "dst": str(ipaddress.IPv4Address(dst_ip)),
        }
        if match
        else None
    )
    return frames, attack


def _layers_units(
    stream: _Stream, match: bool, per_layer: int
) -> tuple[list[list[bytes]], list[dict[str, Any]]]:
    """The trigger units, interleaved round-robin by layer. Each attack gets the
    absolute index of its trigger frame inside the flattened frame list."""
    units: list[tuple[list[bytes], dict[str, Any] | None]] = []
    for i in range(per_layer):
        units.append(_layers_arp_unit(stream, match, i))
        units.append(_layers_ttl_unit(stream, match))
        units.append(_layers_tcp_unit(stream, match))
        units.append(_layers_udp_unit(stream, match))
        units.append(_layers_http_unit(stream, match, i))
    frames: list[list[bytes]] = []
    attacks: list[dict[str, Any]] = []
    index = 0
    for unit_frames, attack in units:
        if attack is not None:
            attack["index"] = index + attack.pop("offset")
            attacks.append(attack)
        frames.append(unit_frames)
        index += len(unit_frames)
    return frames, attacks


def _layers_min_packets(per_layer: int) -> int:
    """Packets the trigger units alone need for ``per_layer`` triggers a layer:
    ARP 1, TTL 1, TCP handshake 3, UDP 1, HTTP exchange 8."""
    return per_layer * (1 + 1 + 3 + 1 + 8)


def generate_layers(
    seed: int, packets: int, flows: int, out: Path, *, match: bool
) -> tuple[list[dict[str, Any]], int]:
    """Write one ``c-layers`` variant to ``out``; return its attacks and the
    per-layer trigger count.

    ``match=True`` gives ``per_layer`` trigger units per layer (~1% of the
    capture) and returns one attack per trigger; ``match=False`` writes the
    same shape with zero triggers and returns an empty list. The remaining
    packets are benign 198.18/198.19 UDP frames (TTL 64, discard port 9), so no
    filler frame can ever satisfy a trigger. Raises :class:`ValueError` when
    ``packets`` cannot hold the trigger units.
    """
    if seed < 0:
        raise ValueError("the seed must be >= 0")
    if flows < 1:
        raise ValueError("the flow count must be >= 1")
    per_layer = max(1, packets // 100)
    if packets < _layers_min_packets(per_layer):
        raise ValueError(
            f"the packet count must be >= {_layers_min_packets(per_layer)} "
            f"to hold {per_layer} trigger units per layer"
        )
    stream = _Stream(
        f"mbench corpus gen v{LAYERS_GENERATOR_VERSION} {LAYERS_SET} {seed} "
        f"{'match' if match else 'nomatch'}".encode()
    )
    units, attacks = _layers_units(stream, match, per_layer)
    # Benign filler flows, drawn after the units so adding a unit never shifts
    # existing filler bytes for the same seed.
    filler_flows = [_layers_draw(stream) for _ in range(flows)]
    flat = [frame for unit in units for frame in unit]
    for i in range(len(flat), packets):
        src_ip, dst_ip, sport, src_mac, dst_mac = filler_flows[i % flows]
        flat.append(_udp_frame(src_mac, dst_mac, src_ip, dst_ip, sport, DST_PORT, stream.take(32)))
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(f".{out.name}.tmp")
    try:
        with open(tmp, "wb") as f:
            writer = pcap.Writer(f)
            for i, frame in enumerate(flat):
                usec = i * GAP_USEC
                writer.write(frame, BASE_TIME + usec // 1_000_000, usec % 1_000_000)
        os.replace(tmp, out)
    finally:
        tmp.unlink(missing_ok=True)
    return attacks, per_layer


def _layers_truth(sha256: str, attacks: Sequence[dict[str, Any]], command: str) -> dict[str, Any]:
    """The ground truth of a ``c-layers`` variant: one attack per trigger unit,
    each carrying the per-tool rule ids expected to catch it (empty for
    ``-nomatch``)."""
    counts: dict[str, int] = {}
    rows = []
    for attack in attacks:
        layer = attack["layer"]
        counts[layer] = counts.get(layer, 0) + 1
        at = BASE_TIME + attack["index"] * GAP_USEC / 1_000_000
        rows.append(
            {
                "id": f"{layer}-{counts[layer]}",
                "start": at,
                "end": at,
                "src": attack["src"],
                "dst": attack["dst"],
                "proto": LAYER_PROTOS[layer],
                "category": "synthetic",
                "description": LAYER_DESCRIPTIONS[layer],
                "rule_ids": LAYER_RULE_IDS[layer],
            }
        )
    return {
        "schema_version": 1,
        "pcap_sha256": sha256,
        "source": f"synthetic: {command}",
        "attacks": rows,
    }


def _layers_generator_params(
    seed: int, packets: int, flows: int, variant: str, per_layer: int
) -> dict[str, Any]:
    """The ``generator`` block of a c-layers entry, with the exact per-layer
    trigger counts the variant contains."""
    return {
        "kind": "layers",
        "version": LAYERS_GENERATOR_VERSION,
        "seed": seed,
        "packets": packets,
        "flows": flows,
        "variant": variant,
        "trigger_counts": {layer: per_layer if variant == "match" else 0 for layer in LAYER_NAMES},
    }


def gen_layers_entry(
    manifest_path: Path,
    seed: int,
    packets: int,
    flows: int,
    label_prefix: str,
    manifest: dict[str, Any],
) -> list[tuple[dict[str, Any], str]]:
    """Generate the ``<prefix>-match`` and ``<prefix>-nomatch`` captures and
    upsert both into the manifest.

    Same contract as :func:`gen_entry`: a label already used by a
    non-generated entry is refused before any byte is written, an unchanged
    entry with a matching file and current truth is skipped, and the manifest
    is validated before and after the write.
    """
    from mbench import validate

    command = (
        f"mbench corpus gen {LAYERS_SET} --seed {seed} --packets {packets} --flows {flows}"
        + (f" --label {label_prefix}" if label_prefix != LAYERS_SET else "")
    )
    labels = [f"{label_prefix}-match", f"{label_prefix}-nomatch"]
    for label in labels:
        if not LABEL_RE.fullmatch(label):
            raise ValueError(f"{label!r}: labels must match {LABEL_RE.pattern}")
        existing = find_entry(manifest, label)
        if existing is not None and existing.get("generator") is None:
            raise ValueError(
                f"{label}: the manifest uses this label for an entry that was not generated"
            )
    per_layer = max(1, packets // 100)
    if packets < _layers_min_packets(per_layer):
        raise ValueError(
            f"the packet count must be >= {_layers_min_packets(per_layer)} "
            f"to hold {per_layer} trigger units per layer"
        )

    description = (
        "synthetic ARP/IPv4/TCP/UDP/HTTP-1.1 mix with complete handshakes "
        f"(HTTP on ports {LAYER_HTTP_DPORT} and {LAYER_HTTP_DPORT_ALT}); "
        f"{{variant}} variant, {per_layer} trigger units per layer"
    )
    planned_entries = []
    for label, variant in zip(labels, ("match", "nomatch"), strict=True):
        planned_entries.append(
            ordered(
                {
                    "label": label,
                    "path": f"{DATA_DIR}/{label}.pcap",
                    "sha256": "0" * 64,
                    "size_bytes": 24,
                    "packets": packets,
                    "avg_packet_bytes": 0.0,
                    "source": f"synthetic: {command}",
                    "licence": GENERATED_LICENCE,
                    "ground_truth": f"{DATA_DIR}/{label}.truth.json",
                    "local_only": False,
                    "description": description.format(variant=variant),
                    "generator": _layers_generator_params(seed, packets, flows, variant, per_layer),
                }
            )
        )
    simulated = {**manifest, "entries": [*manifest.get("entries", [])]}
    for planned in planned_entries:
        upsert(simulated, planned)
    problems = validate.manifest_errors(simulated)
    if problems:
        raise ManifestError(
            f"{manifest_path}: refusing to write an INVALID manifest ({len(problems)} problems)",
            problems,
        )

    results: list[tuple[dict[str, Any], str]] = []
    for label, variant in zip(labels, ("match", "nomatch"), strict=True):
        match = variant == "match"
        out = manifest_path.parent / DATA_DIR / f"{label}.pcap"
        truth_path = manifest_path.parent / DATA_DIR / f"{label}.truth.json"
        provenance: dict[str, Any] = {
            "source": f"synthetic: {command}",
            "licence": GENERATED_LICENCE,
            "ground_truth": f"{DATA_DIR}/{label}.truth.json",
            "local_only": False,
            "description": description.format(variant=variant),
            "generator": _layers_generator_params(seed, packets, flows, variant, per_layer),
        }
        existing = find_entry(manifest, label)
        if out.is_file():
            try:
                candidate = entry_from_file(manifest_path, out, label=label, **provenance)
            except (OSError, pcap.CaptureError):
                candidate = None
            if (
                candidate is not None
                and existing == candidate
                and _truth_is_current(manifest_path, candidate)
            ):
                results.append((candidate, "unchanged"))
                continue
        attacks, _ = generate_layers(seed, packets, flows, out, match=match)
        entry = entry_from_file(manifest_path, out, label=label, **provenance)
        _write_truth(truth_path, _layers_truth(entry["sha256"], attacks, command))
        upsert(manifest, entry)
        results.append((entry, "generated"))
    checked_save(manifest_path, manifest)
    return results


# --- the manifest ------------------------------------------------------------


class ManifestError(ValueError):
    """The manifest cannot be read, or does not validate."""

    def __init__(self, message: str, problems: list[str] | None = None) -> None:
        super().__init__(message)
        self.problems = problems or []


def load(path: Path) -> dict[str, Any]:
    """Read and validate the manifest. A missing file is an empty manifest.

    Raises :class:`ManifestError` and :class:`OSError`.
    """
    from mbench import validate

    if not path.exists():
        return {"schema_version": SCHEMA_VERSION, "entries": []}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ManifestError(f"{path}: not valid YAML: {exc}") from None
    problems = validate.manifest_errors(data)
    if problems:
        raise ManifestError(f"{path}: INVALID ({len(problems)} problems)", problems)
    assert isinstance(data, dict)
    return data


def dump(manifest: dict[str, Any]) -> str:
    return MANIFEST_HEADER + "\n" + yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True)


def save(path: Path, manifest: dict[str, Any]) -> None:
    """Write the manifest, replacing the file only once it is complete."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        tmp.write_text(dump(manifest), encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def checked_save(path: Path, manifest: dict[str, Any]) -> None:
    """Save ``manifest`` only when it validates; leave ``path`` untouched.

    Raises :class:`ManifestError` naming every problem otherwise. The guard
    every write that merges caller-supplied fields goes through: fields the
    schema constrains but :func:`entry_from_file` does not check
    (``--source``, ``--licence``, ``--ground-truth``, ``--description``) or a
    duplicate path must never leave a manifest :func:`load` would refuse.
    """
    from mbench import validate

    problems = validate.manifest_errors(manifest)
    if problems:
        raise ManifestError(
            f"{path}: refusing to write an INVALID manifest ({len(problems)} problems)",
            problems,
        )
    save(path, manifest)


def ordered(entry: dict[str, Any]) -> dict[str, Any]:
    """``entry`` with its fields in :data:`ENTRY_FIELDS` order."""
    return {k: entry[k] for k in ENTRY_FIELDS if k in entry}


def find_entry(manifest: dict[str, Any], label: str) -> dict[str, Any] | None:
    """The entry named ``label``, or None."""
    entries: list[dict[str, Any]] = manifest.get("entries", [])
    return next((e for e in entries if e.get("label") == label), None)


def upsert(manifest: dict[str, Any], entry: dict[str, Any]) -> str:
    """Add ``entry``, or replace the one with its label: ``added``, ``replaced``
    or ``unchanged``."""
    entries: list[dict[str, Any]] = manifest.setdefault("entries", [])
    entry = ordered(entry)
    for i, old in enumerate(entries):
        if old.get("label") == entry["label"]:
            if old == entry:
                return "unchanged"
            entries[i] = entry
            return "replaced"
    entries.append(entry)
    return "added"


def entry_from_file(
    manifest_path: Path,
    file: Path,
    *,
    label: str,
    source: str,
    licence: str,
    ground_truth: str | None,
    local_only: bool,
    description: str | None = None,
    generator: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A manifest entry whose computed fields all come from ``file``'s bytes.

    ``file`` must be under the manifest's ``data/`` directory. Raises
    :class:`ValueError` (and :class:`mbench.pcap.CaptureError`) and
    :class:`OSError`.
    """
    if not LABEL_RE.fullmatch(label):
        raise ValueError(f"{label!r}: labels must match {LABEL_RE.pattern}")
    data_dir = (manifest_path.parent / DATA_DIR).resolve()
    resolved = file.resolve()
    if not resolved.is_relative_to(data_dir):
        raise ValueError(
            f"{file}: captures must be under {manifest_path.parent / DATA_DIR}/, which git ignores"
        )
    st = pcap.stats(resolved)
    entry: dict[str, Any] = {
        "label": label,
        "path": f"{DATA_DIR}/{resolved.relative_to(data_dir).as_posix()}",
        "sha256": st.sha256,
        "size_bytes": st.size_bytes,
        "packets": st.packets,
        "avg_packet_bytes": st.avg_packet_bytes,
        "source": source,
        "licence": licence,
        "ground_truth": ground_truth,
        "local_only": local_only,
    }
    if description is not None:
        entry["description"] = description
    if generator is not None:
        entry["generator"] = generator
    return ordered(entry)


def generator_params(
    spec: SetSpec, seed: int, packets: int, flows: int, data_in_syn: int = 0
) -> dict[str, Any]:
    """The ``generator`` block a generated entry carries."""
    params: dict[str, Any] = {
        "set": spec.name,
        "version": GENERATOR_VERSION,
        "seed": seed,
        "packets": packets,
        "flows": flows,
        "frame_bytes": spec.frame_bytes,
    }
    if data_in_syn:
        params["data_in_syn"] = data_in_syn
    return params


def _write_truth(path: Path, data: dict[str, Any]) -> None:
    """Write a generated ground-truth file atomically, like :func:`save`."""
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _data_in_syn_truth(sha256: str, syn_flows: Sequence[_SynFlow], command: str) -> dict[str, Any]:
    """The ground truth of a ``--data-in-syn`` capture: one attack per SYN
    packet — each on its own 5-tuple, so its alert can only match that attack
    (mmt-security rule 13, "Data in SYN packet", category evasion)."""
    attacks = []
    for i, flow in enumerate(syn_flows):
        at = BASE_TIME + i * GAP_USEC / 1_000_000
        attacks.append(
            {
                "id": f"data-in-syn-{i + 1}",
                "start": at,
                "end": at,
                "src": str(ipaddress.IPv4Address(flow.src_ip)),
                "dst": str(ipaddress.IPv4Address(flow.dst_ip)),
                "proto": "tcp",
                "category": "evasion",
                "description": "TCP SYN packet carrying payload",
                "rule_ids": {"mmt-probe": ["13"]},
            }
        )
    return {
        "schema_version": 1,
        "pcap_sha256": sha256,
        "source": f"synthetic: {command}",
        "attacks": attacks,
    }


def _truth_is_current(manifest_path: Path, entry: dict[str, Any]) -> bool:
    """Whether the entry's ground-truth file is present and pins this pcap.

    ``gen`` owns the truth files it writes the same way it owns the pcaps: a
    missing or stale one is regenerated, exactly like a corrupted capture.
    """
    rel = entry.get("ground_truth")
    if rel is None:
        return True
    from mbench import truth

    try:
        return truth.load(manifest_path.parent / str(rel)).pcap_sha256 == str(entry["sha256"])
    except (OSError, truth.TruthError):
        return False


def gen_entry(
    manifest_path: Path,
    spec: SetSpec,
    seed: int,
    packets: int,
    flows: int,
    label: str,
    manifest: dict[str, Any],
    *,
    data_in_syn: int = 0,
    description: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Generate ``spec`` under the manifest's data directory and upsert it.

    Returns the entry and ``generated`` or ``unchanged``. When the manifest
    already holds the same entry and the file still matches it — and its
    generated ground truth, when it has one — nothing is written. A ``label``
    already used by an entry with no ``generator`` block is refused: ``gen``
    never overwrites a capture it does not own. And every refusal happens
    before the first capture byte is written (#26): a refused run leaves
    every file in ``data/`` and the manifest untouched.

    ``data_in_syn`` makes the first packets TCP SYNs carrying payload and
    writes ``data/<label>.truth.json``, the ground truth that scores the
    run's detection. ``description`` replaces the set's own text on the
    entry — a labelled variant documents what it is for (#106).
    """
    from mbench import validate

    out = manifest_path.parent / DATA_DIR / f"{label}.pcap"
    command = f"mbench corpus gen {spec.name} --seed {seed} --packets {packets} --flows {flows}"
    if data_in_syn:
        command += f" --data-in-syn {data_in_syn}"
    if not LABEL_RE.fullmatch(label):
        raise ValueError(f"{label!r}: labels must match {LABEL_RE.pattern}")
    existing = find_entry(manifest, label)
    if existing is not None and existing.get("generator") is None:
        raise ValueError(
            f"{label}: the manifest uses this label for an entry that was not generated"
        )
    _check_params(spec, seed, packets, flows, data_in_syn)
    provenance: dict[str, Any] = {
        "source": f"synthetic: {command}",
        "licence": GENERATED_LICENCE,
        "ground_truth": f"{DATA_DIR}/{label}.truth.json" if data_in_syn else None,
        "local_only": False,
        "description": (
            description
            if description is not None
            else spec.description
            + (
                f"; its first {data_in_syn} packets are TCP SYNs with payload"
                if data_in_syn
                else ""
            )
        ),
        "generator": generator_params(spec, seed, packets, flows, data_in_syn),
    }
    # The manifest the upsert below would write is checked now, before the
    # capture is: every field is known except the file's sha256 and size,
    # which stand in for the real ones. A refused run has written nothing.
    planned = ordered(
        {
            "label": label,
            "path": f"{DATA_DIR}/{label}.pcap",
            "sha256": "0" * 64,
            # The file header is 24 B and each record header 16 B (mbench.pcap).
            "size_bytes": 24 + packets * (16 + spec.frame_bytes),
            "packets": packets,
            "avg_packet_bytes": float(spec.frame_bytes),
        }
        | provenance
    )
    simulated = {**manifest, "entries": [*manifest.get("entries", [])]}
    upsert(simulated, planned)
    problems = validate.manifest_errors(simulated)
    if problems:
        raise ManifestError(
            f"{manifest_path}: refusing to write an INVALID manifest ({len(problems)} problems)",
            problems,
        )
    if out.is_file():
        try:
            candidate = entry_from_file(manifest_path, out, label=label, **provenance)
        except (OSError, pcap.CaptureError):
            candidate = None  # an unreadable file is regenerated below
        if (
            candidate is not None
            and existing == candidate
            and _truth_is_current(manifest_path, candidate)
        ):
            return candidate, "unchanged"
    syn_flows = generate(spec, seed, packets, flows, out, data_in_syn=data_in_syn)
    entry = entry_from_file(manifest_path, out, label=label, **provenance)
    truth_path = manifest_path.parent / DATA_DIR / f"{label}.truth.json"
    if data_in_syn:
        _write_truth(truth_path, _data_in_syn_truth(entry["sha256"], syn_flows, command))
    else:
        truth_path.unlink(missing_ok=True)  # a stale truth is for the old bytes
    upsert(manifest, entry)
    checked_save(manifest_path, manifest)
    return entry, "generated"


def result_ref(entry: dict[str, Any]) -> dict[str, Any]:
    """What results and reports may show of an entry.

    A ``local_only`` entry is its label and sha256 and nothing else: not its
    path, source, size or packet count. Results (#8) must name a capture
    through this function.
    """
    if entry.get("local_only", True):
        return {"label": entry["label"], "sha256": entry["sha256"], "local_only": True}
    ref = {
        k: entry[k]
        for k in (
            "label",
            "sha256",
            "size_bytes",
            "packets",
            "avg_packet_bytes",
            "source",
            "licence",
            "ground_truth",
        )
    } | {"local_only": False}
    gen = entry.get("generator")
    if isinstance(gen, dict) and "unreported_packets" in gen:
        ref["unreported_packets"] = gen["unreported_packets"]
    return ref


# --- pinned-commit imports and mixes (#82) ------------------------------------
#
# `mbench corpus import --from repo@commit:dir` assembles the captures of a
# pinned-commit directory into one corpus pcap: each source capture is a
# "unit", written back to back (IMPORT_GAP_US apart) in its own rewire
# UnitSpace, so its 5-tuples cannot collide with another unit's, and the
# expect rows it carries become the truth file's attacks, shifted and
# remapped the same way. `--repeat N` repeats the whole assembly N times —
# every pass its own spaces. `mbench corpus mix --base B --attacks A
# --rate R` interleaves unit copies of the attacks capture (seeded order,
# whole units until the attack packet share reaches the rate) into the
# base's own timeline, and unions the two truth files.


@dataclass(frozen=True)
class _Unit:
    """One source capture inside an assembled import."""

    name: str  # the unit's name, unique across the import — the attack-id prefix
    file: str  # the capture's name in the source directory
    sha256: str  # sha256 of the source pcap bytes
    packets: tuple[pcap.Packet, ...]
    attacks: tuple[dict[str, Any], ...]  # expect rows on the source timeline


@dataclass(frozen=True)
class _Exclusion:
    """A source capture the import skips, with the reason."""

    capture: str
    reason: str


def _stem(file: str) -> str:
    """A capture file's stem: ``15.nikto.pcap`` -> ``15.nikto``."""
    return file.rsplit(".", 1)[0]


def _sidecar_reason(sidecars: dict[str, str]) -> str | None:
    """Why a capture with an ``.opt``/``.env`` sidecar cannot be imported.

    The mmt-probe adapter drives the probe with a generated
    ``mmt-probe.conf`` per campaign cell (``adapters.mmt_probe``): there is
    no way to pass a capture its own environment variables, a ``-R``
    reassembly flag or a ``-x`` rule mask, so the capture is excluded and
    the reason recorded — exactly what mmt-security's Makefile documents
    the sidecars for.
    """
    env = sidecars.get(".env")
    if env is not None:
        names = ", ".join(
            sorted({line.split("=", 1)[0].strip() for line in env.splitlines() if "=" in line})
        )
        return (
            f"needs environment variables ({names or env.strip()}), which the "
            "probe adapter cannot pass to a run"
        )
    opt = sidecars.get(".opt")
    if opt is not None:
        flags = opt.split()
        if "-R" in flags:
            return (
                "needs -R (IP defragmentation and TCP reassembly), which every "
                "mmt-probe config profile leaves disabled"
            )
        if "-x" in flags:
            mask = flags[flags.index("-x") + 1] if flags.index("-x") + 1 < len(flags) else ""
            return (
                f"needs -x {mask} (a per-capture rule mask), which the bench "
                "cannot express: one ruleset applies to a whole campaign cell"
            )
        return f"needs .opt flags the adapter cannot express: {' '.join(flags)!r}"
    return None


def _classification_protocols(path: Path) -> dict[str, Sequence[str]]:
    """rule id -> protocols, from the committed rule classification."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ManifestError(f"{path}: cannot read the classification: {exc}") from None
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise ManifestError(f"{path}: not a rule-classification file (no rules list)")
    return {
        str(rule["id"]): tuple(rule.get("protocols") or ())
        for rule in data["rules"]
        if isinstance(rule, dict) and "id" in rule
    }


def _source_units(
    source: gitsrc.Source,
    *,
    expect_dir: str | None,
    protocol_of: dict[str, Sequence[str]],
    skip: Sequence[str],
    taken: set[str],
    seen: dict[str, str],
) -> tuple[list[_Unit], list[_Exclusion]]:
    """The units and exclusions of one ``--from`` directory.

    A capture becomes a unit unless it is refused: a sidecar the adapter
    cannot express, a non-pcap or non-Ethernet file, a missing or
    unconvertible ``check/expect`` file, or an expect row naming a rule the
    classification does not contain (the image cannot emit an alert for a
    rule it does not carry, so the row cannot be checked truth).
    """
    from mbench import expect

    names = gitsrc.ls_files(source, (*IMPORT_SUFFIXES, ".pcapng", ".opt", ".env"))
    sidecars: dict[str, dict[str, str]] = {}
    for name in names:
        stem, _, suffix = name.rpartition(".")
        if suffix in ("opt", "env") and stem:
            try:
                sidecars.setdefault(stem, {})["." + suffix] = gitsrc.read(source, name).decode(
                    "utf-8", errors="replace"
                )
            except gitsrc.SourceError:
                sidecars.setdefault(stem, {})["." + suffix] = ""
    units: list[_Unit] = []
    excluded: list[_Exclusion] = []
    for name in names:
        if name.lower().endswith(".pcapng"):
            excluded.append(_Exclusion(name, "pcapng is not supported here (classic pcap only)"))
            continue
        if not name.lower().endswith(IMPORT_SUFFIXES):
            continue  # the sidecars themselves
        stem = _stem(name)
        skip_hit = next((p for p in skip if re.search(p, name)), None)
        if skip_hit is not None:
            excluded.append(_Exclusion(name, f"skipped: matches --skip {skip_hit!r}"))
            continue
        reason = _sidecar_reason(sidecars.get(stem, {}))
        if reason is not None:
            excluded.append(_Exclusion(name, reason))
            continue
        raw = gitsrc.read(source, name)
        unit_name = stem
        k = 2
        while unit_name in taken:
            unit_name = f"{stem}~{k}"
            k += 1
        csv_raw = b""
        if expect_dir is not None:
            csv_name = f"{stem}.csv"
            csv_src = gitsrc.Source(source.repo, source.commit, expect_dir)
            if not gitsrc.exists(csv_src, csv_name):
                excluded.append(_Exclusion(name, f"no check/expect file {csv_name!r}"))
                continue
            try:
                csv_raw = gitsrc.read(csv_src, csv_name)
                rows = expect.parse(csv_raw.decode("utf-8"))
            except (gitsrc.SourceError, UnicodeDecodeError, expect.ExpectError) as exc:
                excluded.append(_Exclusion(name, f"unreadable expect file: {exc}"))
                continue
        else:
            rows = []
        # The dedup key is the capture plus its expect file: the same bytes
        # under a different check/expect is a different test, not a duplicate.
        sha = hashlib.sha256(raw).hexdigest()
        key = sha + ":" + hashlib.sha256(csv_raw).hexdigest()
        if key in seen:
            excluded.append(_Exclusion(name, f"the same test as {seen[key]}"))
            continue
        try:
            linktype, packets = pcap.read_packets_bytes(raw, name)
            if linktype != pcap.LINKTYPE_ETHERNET:
                excluded.append(_Exclusion(name, f"link type {linktype}: only Ethernet imports"))
                continue
            if not packets:
                excluded.append(_Exclusion(name, "an empty capture"))
                continue
            attacks = expect.to_attacks(
                rows, unit=unit_name, packets=packets, protocol_of=protocol_of
            )
        except (pcap.CaptureError, expect.ExpectError) as exc:
            excluded.append(_Exclusion(name, str(exc)))
            continue
        taken.add(unit_name)
        seen[key] = f"{unit_name} ({name})"
        units.append(_Unit(unit_name, name, sha, tuple(packets), tuple(attacks)))
    return units, excluded


def _place(
    unit: _Unit,
    unit_index: int,
    first_ts_us: int,
    placement_name: str,
    seed: int,
) -> tuple[list[pcap.Packet], list[dict[str, Any]]]:
    """``unit``'s packets at ``first_ts_us`` in its own :class:`UnitSpace`,
    and its attacks shifted and remapped to match."""
    space = rewire.UnitSpace(unit_index, seed)
    shift = first_ts_us - unit.packets[0].ts_us
    out = [
        pcap.Packet(
            pkt.ts_us + shift,
            pkt.wire_len,
            rewire.rewrite_frame(pkt.data, space),
        )
        for pkt in unit.packets
    ]
    attacks = []
    for a in unit.attacks:
        # An endpoint off the rewritten header — a tunnel's inner
        # address — is the same in the corpus as in the source capture,
        # and the replay loop's address shift must not move it either.
        row = {
            "id": f"{placement_name}:{a['rule_id']}:{a['n']}",
            "start": (a["start_us"] + shift) / 1e6,
            "end": (a["end_us"] + shift) / 1e6,
            "src": space.map_addr(a["src"]) if a.get("map_src", True) else a["src"],
            "dst": space.map_addr(a["dst"]) if a.get("map_dst", True) else a["dst"],
            "proto": a["proto"],
            "category": a["category"],
            "description": a["description"],
            "rule_ids": {"mmt-probe": [a["rule_id"]]},
        }
        if not a.get("map_src", True):
            row["src_fixed"] = True
        if not a.get("map_dst", True):
            row["dst_fixed"] = True
        attacks.append(row)
    return out, attacks


def _checked_label(manifest: dict[str, Any], label: str, kind: str) -> dict[str, Any] | None:
    """The label policy every corpus writer shares: a fresh label, or one
    already owned by the same kind of command — an import never overwrites
    a ``gen`` or a ``mix`` entry, and vice versa. Returns the existing
    entry (of the same kind) or None."""
    if not LABEL_RE.fullmatch(label):
        raise ValueError(f"{label!r}: labels must match {LABEL_RE.pattern}")
    existing = find_entry(manifest, label)
    if existing is None:
        return None
    gen = existing.get("generator")
    if gen is None or gen.get("kind") != kind:
        raise ValueError(
            f"{label}: the manifest uses this label for an entry that was not "
            f"written by corpus {kind}"
        )
    return existing


def _unreported(pkts: Sequence[pcap.Packet]) -> dict[str, Any]:
    """The ``unreported_packets`` declaration a corpus writer records:
    the net count of packets mmt-probe's reports will not carry —
    unreported records minus the extra attributions of encapsulated
    packets — derived from the capture bytes themselves (B2,
    :mod:`mbench.attribution`), with its signed cause breakdown."""
    counted = attribution.count(list(pkts))
    out: dict[str, Any] = {"unreported_packets": counted.declared}
    if counted.reasons:
        out["unreported_reasons"] = dict(sorted(counted.reasons.items()))
    return out


def import_entry(
    manifest_path: Path,
    label: str,
    sources: Sequence[gitsrc.Source],
    manifest: dict[str, Any],
    *,
    seed: int = 0,
    repeat: int = 1,
    expect_dir: str | None = None,
    classification: Path | None = None,
    skip: Sequence[str] = (),
    licence: str,
    description: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Assemble the captures of the ``--from`` directories into ``label``'s
    pcap and upsert it, with the expect-derived ground truth.

    Returns the entry and ``generated`` or ``unchanged``. Everything is
    decided and refused before the first capture byte is written — the same
    contract :func:`gen_entry` keeps. On a rebuild without ``description``
    the existing entry's own description is kept.
    """
    existing = _checked_label(manifest, label, "import")
    if not sources:
        raise ValueError("at least one --from source is required")
    if seed < 0:
        raise ValueError("the seed must be >= 0")
    if repeat < 1:
        raise ValueError("--repeat must be >= 1")
    for pattern in skip:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"--skip {pattern!r}: {exc}") from None
    protocol_of: dict[str, Sequence[str]] = {}
    if expect_dir is not None:
        if len(sources) != 1:
            raise ValueError("--expect applies to a single --from source")
        if classification is None:
            raise ValueError("--expect needs --classification (the rules the image carries)")
        protocol_of = _classification_protocols(classification)
    units: list[_Unit] = []
    excluded: list[_Exclusion] = []
    taken: set[str] = set()
    seen: dict[str, str] = {}
    for source in sources:
        u, x = _source_units(
            source,
            expect_dir=expect_dir,
            protocol_of=protocol_of,
            skip=skip,
            taken=taken,
            seen=seen,
        )
        units.extend(u)
        excluded.extend(x)
    if not units:
        raise ValueError(f"nothing to import: {len(excluded)} capture(s) excluded, none importable")
    if repeat * len(units) > rewire.MAX_UNITS:
        raise ValueError(
            f"{repeat} x {len(units)} units need more than {rewire.MAX_UNITS} disjoint unit spaces"
        )
    packets: list[pcap.Packet] = []
    attacks: list[dict[str, Any]] = []
    placed: list[dict[str, Any]] = []
    cursor = ASSEMBLED_BASE_US
    for r in range(repeat):
        for u_idx, unit in enumerate(units):
            placement = unit.name if repeat == 1 else f"{unit.name}#r{r}"
            out, rows = _place(unit, r * len(units) + u_idx, cursor, placement, seed)
            packets.extend(out)
            attacks.extend(rows)
            placed.append(
                {
                    "name": placement,
                    "capture": unit.file,
                    "sha256": unit.sha256,
                    "packets": len(unit.packets),
                    "start": out[0].ts_us / 1e6,
                    "end": out[-1].ts_us / 1e6,
                }
            )
            cursor = out[-1].ts_us + IMPORT_GAP_US
    out_file = manifest_path.parent / DATA_DIR / f"{label}.pcap"
    truth_rel = f"{DATA_DIR}/{label}.truth.json" if attacks else None
    provenance: dict[str, Any] = {
        "source": "imported: "
        + ", ".join(dict.fromkeys(s.describe() for s in sources))
        + f" (repeat {repeat})",
        "licence": licence,
        "ground_truth": truth_rel,
        "local_only": False,
        "generator": {
            "kind": "import",
            "version": IMPORT_VERSION,
            "seed": seed,
            "repeat": repeat,
            "gap_us": IMPORT_GAP_US,
            "skip": list(skip),
            "sources": [
                {"repo": s.name, "commit": s.commit, "path": s.path}
                | ({"expect": expect_dir} if expect_dir is not None else {})
                for s in sources
            ],
            "units": placed,
            "excluded": [{"capture": x.capture, "reason": x.reason} for x in excluded],
        }
        | _unreported(packets),
    }
    if description is None and existing is not None:
        description = existing.get("description")
    if description is not None:
        provenance["description"] = description
    planned = ordered(
        {
            "label": label,
            "path": f"{DATA_DIR}/{label}.pcap",
            "sha256": "0" * 64,
            "size_bytes": 24,
            "packets": len(packets),
            "avg_packet_bytes": 0.0,
        }
        | provenance
    )
    simulated = {**manifest, "entries": [*manifest.get("entries", [])]}
    upsert(simulated, planned)
    from mbench import validate

    problems = validate.manifest_errors(simulated)
    if problems:
        raise ManifestError(
            f"{manifest_path}: refusing to write an INVALID manifest ({len(problems)} problems)",
            problems,
        )
    pcap.write_packets(out_file, packets)
    entry = entry_from_file(manifest_path, out_file, label=label, **provenance)
    truth_path = manifest_path.parent / DATA_DIR / f"{label}.truth.json"
    if attacks:
        _write_truth(
            truth_path,
            {
                "schema_version": 1,
                "pcap_sha256": entry["sha256"],
                "source": "check/expect rows converted by mbench corpus import",
                "attacks": attacks,
            },
        )
    else:
        truth_path.unlink(missing_ok=True)
    outcome = upsert(manifest, entry)
    checked_save(manifest_path, manifest)
    return entry, "unchanged" if outcome == "unchanged" else "generated"


def _corpus_units(entry: dict[str, Any], packets: Sequence[pcap.Packet]) -> list[_Unit]:
    """An attack corpus entry's units, sliced by the recorded packet counts.

    An imported entry records each unit's packet count, so slicing the
    capture reconstructs exactly the units that were assembled. Any other
    entry is a single unit the label names — a mix can only inject it whole.
    """
    gen = entry.get("generator") or {}
    records = gen.get("units") if gen.get("kind") == "import" else None
    if not records:
        if not packets:
            raise ValueError(f"{entry['label']}: the capture is empty")
        return [
            _Unit(
                str(entry["label"]),
                str(entry["path"]),
                str(entry["sha256"]),
                tuple(packets),
                (),
            )
        ]
    if sum(u["packets"] for u in records) != len(packets):
        raise ValueError(
            f"{entry['label']}: generator.units counts "
            f"{sum(u['packets'] for u in records)} packets, the capture has {len(packets)}"
        )
    units = []
    pos = 0
    for record in records:
        n = record["packets"]
        units.append(
            _Unit(
                record["name"],
                record["capture"],
                record["sha256"],
                tuple(packets[pos : pos + n]),
                (),
            )
        )
        pos += n
    return units


def _shuffle(order: list[int], stream: _Stream) -> list[int]:
    """A Fisher-Yates shuffle of ``order`` drawing on ``stream``."""
    out = list(order)
    for i in range(len(out) - 1, 0, -1):
        j = stream.uint(4) % (i + 1)
        out[i], out[j] = out[j], out[i]
    return out


def _frame_ips(data: bytes) -> tuple[int, int] | None:
    """A frame's (src, dst) addresses as integers, for the collision check."""
    endpoints = rewire.l3_endpoints(data)
    if endpoints is None:
        return None
    return (int(ipaddress.ip_address(endpoints[0])), int(ipaddress.ip_address(endpoints[1])))


def _endpoint_text(net: Any) -> str:
    """A truth endpoint as written: the plain address for a /32 or /128."""
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def _endpoint_in(
    net: Any,
    outer: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address],
    inner: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address],
) -> bool:
    """Whether the corpus rewrite moves the truth endpoint ``net``: an
    outer address of the unit, other than a tunnel's inner address."""
    return net.num_addresses == 1 and net.network_address in outer - inner


def mix_entry(
    manifest_path: Path,
    label: str,
    base_label: str,
    attacks_label: str,
    rate: float,
    manifest: dict[str, Any],
    *,
    seed: int = 0,
    skip: Sequence[str] = (),
    description: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Interleave attack units into ``base``'s timeline as ``label``'s pcap.

    ``rate`` is the attack packet share ``attacks/(base+attacks)``; whole
    units are injected in a seeded order until the share reaches it (one
    unit may overshoot it: a unit is never cut mid-attack). Every injected
    copy lands in its own UnitSpace — checked disjoint from the base's
    addresses — at a seeded offset inside the base window, and the truth is
    the union of both files'. A unit whose name matches a ``--skip``
    pattern is never injected and drops its truth rows — an attack whose
    detection domain is the whole stream rather than its own flow (a
    global per-window counter) cannot carry a per-copy expectation under
    interleaving (#103). Returns the entry and the upsert outcome.
    On a rebuild without ``description`` the existing entry's own
    description is kept.
    """
    existing = _checked_label(manifest, label, "mix")
    if not 0 < rate < 0.5:
        raise ValueError("--rate must be a packet share in (0, 0.5)")
    if seed < 0:
        raise ValueError("the seed must be >= 0")
    for pattern in skip:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"--skip {pattern!r}: {exc}") from None
    base_entry = find_entry(manifest, base_label)
    if base_entry is None:
        raise ValueError(f"--base: no manifest entry for {base_label!r}")
    atk_entry = find_entry(manifest, attacks_label)
    if atk_entry is None:
        raise ValueError(f"--attacks: no manifest entry for {attacks_label!r}")
    if not atk_entry.get("ground_truth"):
        raise ValueError(f"--attacks {attacks_label!r}: the entry has no ground truth")
    from mbench import truth

    base_pk = manifest_path.parent / str(base_entry["path"])
    atk_pk = manifest_path.parent / str(atk_entry["path"])
    base_link, base_packets = pcap.read_packets(base_pk)
    atk_link, atk_packets = pcap.read_packets(atk_pk)
    if base_link != pcap.LINKTYPE_ETHERNET or atk_link != pcap.LINKTYPE_ETHERNET:
        raise ValueError("mix needs Ethernet captures on both sides")
    if not base_packets or not atk_packets:
        raise ValueError("mix needs non-empty captures on both sides")
    units = _corpus_units(atk_entry, atk_packets)
    excluded: list[_Exclusion] = []
    skipped: list[_Unit] = []
    kept: list[_Unit] = []
    for u in units:
        skip_hit = next((p for p in skip if re.search(p, u.name)), None)
        (skipped if skip_hit is not None else kept).append(u)
        if skip_hit is not None:
            excluded.append(_Exclusion(u.name, f"skipped: matches --skip {skip_hit!r}"))
    units = kept
    skipped_names = {u.name for u in skipped}
    if not units:
        raise ValueError(
            f"nothing to mix: --skip excluded all {len(skipped)} unit(s) of {attacks_label}"
        )
    # A unit's outer L3 (or ARP protocol) addresses are the only addresses
    # the rewriter moves; its inner tunnel addresses move never — a truth
    # endpoint naming an inner address is the same in the mixed capture as
    # in the source (#103).
    outer_addrs = {
        u.name: frozenset(
            ipaddress.ip_address(ep)
            for pkt in u.packets
            for ep in (rewire.l3_endpoints(pkt.data) or ())
        )
        for u in units
    }
    inner_addrs = {
        u.name: frozenset(
            ipaddress.ip_address(ep)
            for pkt in u.packets
            for ep in (rewire.inner_l3_endpoints(pkt.data) or ())
        )
        for u in units
    }
    base_ips = {ip for pkt in base_packets for ip in (_frame_ips(pkt.data) or ())}
    if any(0xF0000000 <= ip <= 0xFFFFFFFF for ip in base_ips):
        raise ValueError(
            f"--base {base_label!r} uses the reserved 240.0.0.0/4 range the "
            "rewriter maps into — a mix cannot separate injected tuples"
        )
    target = round(rate * len(base_packets) / (1 - rate))
    stream = _Stream(f"mbench corpus mix v{MIX_VERSION} {seed}".encode())
    gt = truth.load(manifest_path.parent / str(atk_entry["ground_truth"]))
    unit_attacks: dict[str, list[dict[str, Any]]] = {u.name: [] for u in units}
    for attack in gt.attacks:
        named = attack.id.split(":", 1)[0]
        if named in skipped_names:
            continue  # the row drops with its unit's --skip
        unit = next((u for u in units if u.name == named), None)
        if unit is None:
            window = (attack.start * 1e6, attack.end * 1e6)
            unit = next(
                (
                    u
                    for u in units
                    if u.packets[0].ts_us <= window[0] and window[1] <= u.packets[-1].ts_us
                ),
                None,
            )
        if unit is None:
            raise ValueError(
                f"{attacks_label}: attack {attack.id!r} belongs to no unit — "
                "the corpus cannot be mixed"
            )
        unit_attacks[unit.name].append(
            {
                "orig_id": attack.id,
                "start": attack.start,
                "end": attack.end,
                "src": _endpoint_text(attack.src),
                "dst": _endpoint_text(attack.dst),
                "map_src": _endpoint_in(attack.src, outer_addrs[unit.name], inner_addrs[unit.name]),
                "map_dst": _endpoint_in(attack.dst, outer_addrs[unit.name], inner_addrs[unit.name]),
                "proto": attack.proto,
                "category": attack.category,
                "description": attack.description,
                "rule_ids": dict(attack.rule_ids),
            }
        )
    injected: list[pcap.Packet] = []
    attacks_out: list[dict[str, Any]] = []
    id_count: dict[str, int] = {}
    b0, b1 = base_packets[0].ts_us, base_packets[-1].ts_us
    span = b1 - b0
    injected_packets = 0
    copies: list[dict[str, Any]] = []
    pass_no = 0
    while injected_packets < target:
        order = _shuffle(list(range(len(units))), stream)
        for pos in order:
            if injected_packets >= target:
                break
            unit = units[pos]
            m = len(copies)
            if m >= rewire.MAX_UNITS:
                raise ValueError(
                    f"the mix needs more than {rewire.MAX_UNITS} unit copies "
                    "for this rate — raise the base size instead"
                )
            space = rewire.UnitSpace(m, seed)
            unit_span = unit.packets[-1].ts_us - unit.packets[0].ts_us
            frac = stream.uint(4) / 0xFFFFFFFF
            anchor = b0 + int(frac * max(0, span - unit_span))
            shift = anchor - unit.packets[0].ts_us
            for pkt in unit.packets:
                injected.append(
                    pcap.Packet(
                        pkt.ts_us + shift, pkt.wire_len, rewire.rewrite_frame(pkt.data, space)
                    )
                )
            for a in unit_attacks[unit.name]:
                k = id_count.get(a["orig_id"], 0)
                id_count[a["orig_id"]] = k + 1
                attack_id = a["orig_id"] if k == 0 else f"{a['orig_id']}#{k + 1}"
                row = {
                    "id": attack_id,
                    "start": a["start"] + shift / 1e6,
                    "end": a["end"] + shift / 1e6,
                    "src": space.map_addr(a["src"]) if a["map_src"] else a["src"],
                    "dst": space.map_addr(a["dst"]) if a["map_dst"] else a["dst"],
                    "category": a["category"],
                    "description": a["description"],
                }
                if not a["map_src"]:
                    row["src_fixed"] = True
                if not a["map_dst"]:
                    row["dst_fixed"] = True
                if a["proto"] is not None:
                    row["proto"] = a["proto"]
                if a["rule_ids"]:
                    row["rule_ids"] = {tool: sorted(ids) for tool, ids in a["rule_ids"].items()}
                attacks_out.append(row)
            copies.append({"unit": unit.name, "pass": pass_no, "packets": len(unit.packets)})
            injected_packets += len(unit.packets)
        pass_no += 1
    merged = base_packets + injected
    merged.sort(key=lambda pkt: pkt.ts_us)
    attacks_rows: list[dict[str, Any]] = []
    if base_entry.get("ground_truth"):
        base_gt = truth.load(manifest_path.parent / str(base_entry["ground_truth"]))
        for base_attack in base_gt.attacks:
            base_row: dict[str, Any] = {
                "id": base_attack.id,
                "start": base_attack.start,
                "end": base_attack.end,
                "src": _endpoint_text(base_attack.src),
                "dst": _endpoint_text(base_attack.dst),
            }
            for key in ("proto", "category", "description"):
                if getattr(base_attack, key):
                    base_row[key] = getattr(base_attack, key)
            if base_attack.rule_ids:
                base_row["rule_ids"] = {k: sorted(ids) for k, ids in base_attack.rule_ids.items()}
            attacks_rows.append(base_row)
    attacks_rows.extend(attacks_out)
    out_file = manifest_path.parent / DATA_DIR / f"{label}.pcap"
    local_only = bool(base_entry.get("local_only")) or bool(atk_entry.get("local_only"))
    licences = {str(base_entry["licence"]), str(atk_entry["licence"])}
    provenance: dict[str, Any] = {
        "source": f"mixed: mbench corpus mix --base {base_label} --attacks "
        f"{attacks_label} --rate {rate:g} --seed {seed}",
        "licence": next(iter(licences)) if len(licences) == 1 else "+".join(sorted(licences)),
        "ground_truth": f"{DATA_DIR}/{label}.truth.json",
        "local_only": local_only,
        "generator": {
            "kind": "mix",
            "version": MIX_VERSION,
            "seed": seed,
            "base": {"label": base_label, "sha256": base_entry["sha256"]},
            "attacks": {"label": attacks_label, "sha256": atk_entry["sha256"]},
            "rate": rate,
            "skip": list(skip),
            "attack_packets": injected_packets,
            "units": copies,
            "excluded": [{"unit": x.capture, "reason": x.reason} for x in excluded],
        }
        | _unreported(merged),
    }
    if description is None and existing is not None:
        description = existing.get("description")
    if description is not None:
        provenance["description"] = description
    planned = ordered(
        {
            "label": label,
            "path": f"{DATA_DIR}/{label}.pcap",
            "sha256": "0" * 64,
            "size_bytes": 24,
            "packets": len(merged),
            "avg_packet_bytes": 0.0,
        }
        | provenance
    )
    simulated = {**manifest, "entries": [*manifest.get("entries", [])]}
    upsert(simulated, planned)
    from mbench import validate

    problems = validate.manifest_errors(simulated)
    if problems:
        raise ManifestError(
            f"{manifest_path}: refusing to write an INVALID manifest ({len(problems)} problems)",
            problems,
        )
    pcap.write_packets(out_file, merged)
    entry = entry_from_file(manifest_path, out_file, label=label, **provenance)
    _write_truth(
        manifest_path.parent / DATA_DIR / f"{label}.truth.json",
        {
            "schema_version": 1,
            "pcap_sha256": entry["sha256"],
            "source": f"the union of {base_label!r} and {attacks_label!r} truth, "
            "shifted and remapped by mbench corpus mix",
            "attacks": attacks_rows,
        },
    )
    outcome = upsert(manifest, entry)
    checked_save(manifest_path, manifest)
    return entry, "unchanged" if outcome == "unchanged" else "generated"


# --- the sha256 check --------------------------------------------------------


@dataclass(frozen=True)
class Check:
    """The outcome of checking one entry against its file."""

    label: str
    status: str  # ok | mismatch | missing | unreadable
    problems: tuple[str, ...] = ()


def _problem(entry: dict[str, Any], file: Path, exc: OSError | pcap.CaptureError) -> str:
    """The error text for an unreadable capture.

    Names the entry's manifest-relative ``path``, never the resolved ``file``:
    for a ``local_only`` entry only the manifest-relative name is
    operator-facing.
    """
    rel = str(entry["path"])
    if isinstance(exc, OSError) and exc.strerror:
        return f"{rel}: {exc.strerror}"
    return str(exc).replace(str(file), rel)


def check_entry(manifest_path: Path, entry: dict[str, Any]) -> Check:
    """Compare a file with its entry: sha256 first, then the computed fields.

    A ``local_only`` file is only hashed, and its problems name only its sha256.
    """
    label = str(entry["label"])
    file = manifest_path.parent / str(entry["path"])
    if not file.is_file():
        return Check(label, "missing", ("the file is not present",))
    st: pcap.Stats | None
    try:
        if entry["local_only"]:
            sha = pcap.sha256_file(file)
            st = None
        else:
            st = pcap.stats(file)
            sha = st.sha256
    except (OSError, pcap.CaptureError) as exc:
        return Check(label, "unreadable", (_problem(entry, file, exc),))
    if sha != entry["sha256"]:
        return Check(label, "mismatch", (f"sha256 is {sha}, manifest says {entry['sha256']}",))
    if st is None:
        return Check(label, "ok")
    problems = tuple(
        f"{name} is {actual}, manifest says {entry[name]}"
        for name, actual in (
            ("size_bytes", st.size_bytes),
            ("packets", st.packets),
            ("avg_packet_bytes", st.avg_packet_bytes),
        )
        if actual != entry[name]
    )
    return Check(label, "mismatch" if problems else "ok", problems)
