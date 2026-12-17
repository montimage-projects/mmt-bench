"""How many of a capture's packet records mmt-probe attributes to a report.

The B2 integrity gate compares the pass's packet total against the sum of
the tool's report-99/100 packet counts.  With the shipped probe config —
``enable-ip-defragmentation`` is parsed but never wired into mmt-dpi —
``ip_sessionizer`` reassembles fragments unconditionally: a datagram that
completes emits **one** reassembled packet, and every fragment record of a
datagram that never completes is attributed to no session and no protocol
row.  So ``reported`` differs from the record count by::

    packets - reported = unreported - extra

``unreported`` is the count of records that produce zero attributions:

- IPv4/IPv6 fragment records never emitted as a reassembled packet
  (incomplete or timed-out datagrams, duplicated offsets, malformed
  updates that free the whole datagram);
- frames that are neither IPv4, IPv6 nor ARP — or too short to hold the
  header the ethertype promises — which the probe does not sessionize;
  and
- encapsulated packets whose inner layer cannot sessionize at all — a
  GRE or IP-in-IP payload that is absent, truncated or unparseable — or
  that hits a malformed fragment update: the record then counts nowhere.
  (A *parked* inner fragment only loses its own layer's count: the outer
  layer's attribution stands.)

``extra`` is the count of attributions beyond the first: a packet whose
encapsulated IP layer sessionizes — IP-in-IP (proto 4), IPv6-in-IP
(proto 41) or GRE (proto 47, incl. a PPP-framed inner) — is counted once
per layer, so a single tunnel adds one.

This module reproduces that accounting from the capture bytes themselves
so the corpus builder can *declare* the gap in the manifest instead of
leaving the B2 gate to flag it.  The fragment state machine is a port of
mmt-dpi's ``ip_dgram_update``/``ip_dgram_update_holes``
(``src/mmt_tcpip/lib/protocols/proto_ip_dgram.c``),
``ipv6_dgram_update`` (``proto_ipv6_dgram.c``) and
``ip_process_fragment``/``ip6_process_fragment`` (``proto_ip.c`` /
``proto_ipv6.c``), plus the shared ``mmt_ip_frag_map_sweep`` (30 s idle,
run at each strictly advancing second) and the 1024-entry LRU bound of
``mmt_ip_frag_map_make_room``.  The GRE header walk is
``gre_classify_next_proto`` (``proto_gre.c``): optional fields are the
csum, key and seq 32-bit words, plus the RFC 2637 ack word only when
version is 1 and the A bit is set.
"""

from __future__ import annotations

import struct
from collections import OrderedDict
from dataclasses import dataclass, field

from mbench import pcap, rewire

#: Bounds of mmt-dpi's fragment reassembly (proto_ip_dgram.h).
_MAX_DGRAM = 65535  # MMT_IP_FRAG_MAX_DGRAM
_MAX_FRAGS = 64  # MMT_MAX_NUMBER_FRAGMENT
_MAX_MAP = 1024  # MMT_IP_FRAG_MAP_MAX_ENTRIES
_TIMEOUT_S = 30  # MMT_IP_FRAG_TIMEOUT_SEC

#: L4 protocols whose payload mmt re-classifies as an inner IP layer
#: (``ip_l4_proto_table.inc``: 4 → PROTO_IP, 41 → PROTO_IPV6, 47 → PROTO_GRE).
_PROTO_IPIP = 4
_PROTO_IPV6_IN_IP = 41
_PROTO_GRE = 47
_TUNNEL_PROTOS = frozenset({_PROTO_IPIP, _PROTO_IPV6_IN_IP, _PROTO_GRE})

#: IPv6 extension-header numbers mmt walks (``is_extention_header``);
#: the walk stops AT the fragment header (44).
_EXT_HEADERS = frozenset({0, 43, 51, 60, 135, 139, 140, 50})
_NEXTHDR_FRAGMENT = 44

#: Reason keys of :attr:`Attribution.reasons`.
REASON_FRAGMENT = "ip-fragment-non-initial"
REASON_FRAME = "frame-not-attributable"
REASON_TUNNEL_MALFORMED = "ip-encapsulated-inner-malformed"
REASON_TUNNEL_INNER = "ip-encapsulated-inner"


def _update_holes(dg: _Dgram, off: int, plen: int, mf: bool) -> int:
    """``ip_dgram_update_holes``: maintains the ordered hole list; returns
    the C code's result (only ``1`` — malformed — matters to the caller)."""
    if off + plen > _MAX_DGRAM:
        return 1
    loff, roff = off, off + plen
    is_overlapped = 0
    unused = 1
    holes = dg.holes
    i = 0
    while i < len(holes):
        hole = holes[i]
        delete = False
        if hole[1] < loff:
            i += 1
            continue
        if hole[0] > roff:
            break
        if hole[0] < loff:
            if mf and hole[1] > roff:
                holes.insert(i + 1, [roff, hole[1]])
                hole[1] = loff - 1
                i += 1
            else:
                if roff > hole[1]:
                    is_overlapped = 4
                hole[1] = loff - 1
            unused = 0
        elif mf and hole[1] > roff:
            if loff < hole[0]:
                is_overlapped = 3
            hole[0] = roff
            unused = 0
        else:
            delete = True
            if hole[0] > loff and hole[1] < roff:
                is_overlapped = 5
            unused = 0
        if roff > dg.x_len:
            dg.x_len = roff
        if delete:
            holes.pop(i)
        else:
            i += 1
    return 6 if unused else is_overlapped


@dataclass
class _Dgram:
    """One open datagram of a fragment map (``ip_dgram_t``/``ipv6_dgram_t``)."""

    x_len: int = 0
    nb_packets: int = 0
    max_packet_size: int = 0
    current_packet_size: int = 0
    has_last_fragment: bool = False  # IPv6 only
    offsets: list[int] = field(default_factory=list)
    holes: list[list[int]] = field(default_factory=lambda: [[0, _MAX_DGRAM]])
    last_activity: int = 0

    def update4(self, ip_len: int, ip_off: int, mf: bool, ip_hl: int, caplen_l3: int) -> int:
        """``ip_dgram_update``: ``ip_off`` in bytes, ``caplen_l3`` the bytes
        captured from the IPv4 header on (1 = malformed — the datagram is
        freed, 2 = duplicated offset, 3..5 overlap, 6 unused, 0 clean)."""
        if ip_hl < 20 or ip_hl > caplen_l3:
            return 1
        if ip_len < ip_hl or ip_len > caplen_l3:
            return 1
        if ip_off + (ip_len - ip_hl) > _MAX_DGRAM:
            return 1
        self.nb_packets += 1
        self.max_packet_size = max(self.max_packet_size, ip_off + ip_len - ip_hl)
        if ip_off in self.offsets or len(self.offsets) >= _MAX_FRAGS:
            return 2
        self.offsets.append(ip_off)
        self.current_packet_size += ip_len - ip_hl
        return _update_holes(self, ip_off, ip_len - ip_hl, mf)

    def update6(
        self,
        declared_plen: int,
        frag_off: int,
        mf: bool,
        payload_offset: int,
        ext_header_len: int,
        avail: int,
    ) -> int:
        """``ipv6_dgram_update``: ``frag_off`` in 8-byte units; ``avail`` the
        bytes captured from the IPv6 header on."""
        if ext_header_len >= declared_plen or payload_offset > avail:
            return 1
        plen = declared_plen - ext_header_len
        if payload_offset + plen > avail:
            return 1
        if frag_off * 8 + plen > _MAX_DGRAM:
            return 1
        self.nb_packets += 1
        if frag_off == 0:
            self.max_packet_size = plen
        if not mf:
            self.max_packet_size = frag_off * 8 + plen
            self.has_last_fragment = True
        if frag_off in self.offsets or len(self.offsets) >= _MAX_FRAGS:
            return 2
        self.offsets.append(frag_off)
        self.current_packet_size += plen
        return _update_holes(self, frag_off * 8, plen, mf)

    def complete4(self) -> bool:
        return self.current_packet_size >= self.max_packet_size and not self.holes

    def complete6(self) -> bool:
        return (
            self.has_last_fragment
            and self.current_packet_size >= self.max_packet_size
            and not self.holes
        )


@dataclass(frozen=True)
class Attribution:
    """The declared packet accounting of a capture.

    ``unreported`` records produce no session or protocol row; ``extra``
    counts the attributions beyond the first of encapsulated packets.
    The declared B2 gap is ``unreported - extra``: a pass is clean only
    when ``reported == packets - declared``.  ``reasons`` is the signed
    cause -> count breakdown and always sums to ``unreported - extra``.
    """

    packets: int
    unreported: int
    extra: int
    reasons: dict[str, int]

    @property
    def declared(self) -> int:
        return self.unreported - self.extra


def _gre_inner(buf: bytes, l4: int) -> tuple[int, int] | None:
    """The ``(offset, ethertype)`` of the payload under a GRE header at
    ``l4`` — ``gre_classify_next_proto``: the base header is flags+ptype,
    then one 32-bit word per set csum/key/seq flag, plus the ack word when
    version is 1 and its flag is set.  PPP payloads resolve to their inner
    IP ethertype.  ``None`` when the header does not parse."""
    if len(buf) < l4 + 4:
        return None
    flags, ptype = struct.unpack(">HH", buf[l4 : l4 + 4])
    pos = l4 + 4
    nb_lignes = int(bool(flags & 0x8000)) + int(bool(flags & 0x2000)) + int(bool(flags & 0x1000))
    if flags & 7 == 1 and flags & 0x0080:
        nb_lignes += 1
    if nb_lignes and len(buf) < pos + nb_lignes * 4:
        return None
    pos += nb_lignes * 4
    if ptype == 0x880B:  # PPP: RFC 1661 — address/control and the protocol
        # field may each compress to one octet.
        if pos + 4 <= len(buf) and buf[pos] == 0xFF and buf[pos + 1] == 0x03:
            proto = struct.unpack(">H", buf[pos + 2 : pos + 4])[0]
            pos += 4
        elif pos < len(buf) and buf[pos] & 1:
            proto = buf[pos]
            pos += 1
        elif pos + 2 <= len(buf):
            proto = struct.unpack(">H", buf[pos : pos + 2])[0]
            pos += 2
        else:
            return None
        if proto == 0x0021:
            ptype = 0x0800
        elif proto == 0x0057:
            ptype = 0x86DD
        else:
            return None
    if ptype not in (0x0800, 0x86DD):
        return None
    return pos, ptype


def _ext_len(nxt: int, data: bytes, off: int) -> int | None:
    """``get_next_header_offset`` for a non-fragment extension header:
    ``8 + ext_len * 8`` for every header mmt walks (it treats AH like the
    generic extension headers), None when the header is not captured."""
    if off + 2 > len(data):
        return None
    return 8 + data[off + 1] * 8


class _Model:
    """The two fragment maps and the last expiry-sweep timestamp."""

    def __init__(self) -> None:
        # insertion/move-to-end order is the LRU order (oldest first)
        self.dg4: OrderedDict[tuple[bytes, bytes, int], _Dgram] = OrderedDict()
        self.dg6: OrderedDict[tuple[bytes, int], _Dgram] = OrderedDict()
        self.last_expiry = 0

    def _get[K](self, m: OrderedDict[K, _Dgram], key: K) -> _Dgram:
        dg = m.get(key)
        if dg is None:
            # mmt_ip_frag_map_make_room: evict the LRU end until < _MAX_MAP
            while len(m) >= _MAX_MAP:
                m.popitem(last=False)
            dg = _Dgram()
            m[key] = dg
        return dg

    def fragment4(self, data: bytes, l3: int, ts_sec: int) -> tuple[bool, int, bool]:
        """``ip_process_fragment``: ``(emitted, l4_proto, fatal)`` — the
        reassembled packet proceeds with the completing fragment's header,
        so the emitted layer's L4 protocol is that fragment's ``protocol``;
        a malformed update frees the whole datagram and drops the record."""
        ip = data[l3:]
        ihl = (ip[0] & 0xF) * 4
        frag = struct.unpack(">H", ip[6:8])[0]
        ip_off = (frag & 0x1FFF) << 3
        mf = bool(frag & 0x2000)
        ip_len = struct.unpack(">H", ip[2:4])[0]
        key = (ip[12:16], ip[16:20], struct.unpack(">H", ip[4:6])[0])
        dg = self._get(self.dg4, key)
        result = dg.update4(ip_len, ip_off, mf, ihl, len(data) - l3)
        if result == 1:
            del self.dg4[key]
            return False, -1, True
        dg.last_activity = ts_sec
        self.dg4.move_to_end(key)
        if not dg.complete4():
            return False, -1, False
        del self.dg4[key]
        return True, ip[9], False

    def fragment6(
        self, data: bytes, l3: int, ts_sec: int, next_offset: int
    ) -> tuple[bool, int, bool]:
        """``ip6_process_fragment``: ``(emitted, l4_proto, fatal)`` where
        ``next_offset`` is the fragment header's offset from the IPv6
        header; the emitted packet's L4 protocol is the frag header's
        nexthdr field."""
        if l3 + next_offset + 8 > len(data):
            return False, -1, True
        frag_header = data[l3 + next_offset : l3 + next_offset + 8]
        flag, ident = struct.unpack(">HI", frag_header[2:8])
        frag_off = flag >> 3
        mf = bool(flag & 1)
        ext_header_len = next_offset + 8 - 40
        avail = len(data) - l3
        key = (data[l3 + 8 : l3 + 40], ident)
        dg = self._get(self.dg6, key)
        declared = struct.unpack(">H", data[l3 + 4 : l3 + 6])[0]
        result = dg.update6(declared, frag_off, mf, next_offset + 8, ext_header_len, avail)
        if result == 1:
            del self.dg6[key]
            return False, -1, True
        dg.last_activity = ts_sec
        self.dg6.move_to_end(key)
        if not dg.complete6():
            return False, -1, False
        del self.dg6[key]
        return True, frag_header[0], False

    def sweep(self, ts_sec: int) -> None:
        """The ``mmt_ip_frag_map_sweep`` pass ``process_timedout_sessions``
        runs after each record whose ``tv_sec`` strictly advances."""
        if ts_sec > self.last_expiry and self.last_expiry != 0:
            _sweep_map(self.dg4, ts_sec)
            _sweep_map(self.dg6, ts_sec)
        self.last_expiry = ts_sec


def _sweep_map[K](m: OrderedDict[K, _Dgram], ts_sec: int) -> None:
    for key in [
        k
        for k, d in m.items()
        if ts_sec >= d.last_activity and ts_sec - d.last_activity >= _TIMEOUT_S
    ]:
        del m[key]


def _walk6(data: bytes, l3: int) -> int | None:
    """The sessionizer's extension-header walk: the offset of the fragment
    header, or None when the chain holds none (or is not captured)."""
    nxt = data[l3 + 6]
    next_offset = 40
    while nxt != _NEXTHDR_FRAGMENT and nxt in _EXT_HEADERS:
        if l3 + next_offset + 2 > len(data):
            return None
        hdr_len = _ext_len(nxt, data, l3 + next_offset)
        if hdr_len is None:
            return None
        nxt = data[l3 + next_offset]
        next_offset += hdr_len
    return next_offset if nxt == _NEXTHDR_FRAGMENT else None


def _walk6_l4(data: bytes, l3: int) -> tuple[int, int]:
    """A non-fragmented IPv6's ``(l4_proto, l4_offset)``, extension headers
    walked like ``build_ipv6_session_key`` does — through every extension
    header, a fragment header included."""
    nxt = data[l3 + 6]
    off = l3 + 40
    while nxt in _EXT_HEADERS | {_NEXTHDR_FRAGMENT} and off + 2 <= len(data):
        hdr_len = _ext_len(nxt, data, off)
        if hdr_len is None:
            break
        nxt, off = data[off], off + hdr_len
    return nxt, off


def _layer4(model: _Model, data: bytes, l3: int, ts_sec: int) -> tuple[int, int, int, bool, bool]:
    """One IPv4 layer of ``ip_sessionizer``: ``(attributions, l4_proto,
    l4_offset, fatal, is_fragment)``.  A parked fragment counts nothing at
    this layer but leaves the record's earlier layers counted; a malformed
    one (``ip_dgram_update`` result 1 — the datagram is freed) or a header
    shorter than 20 captured bytes makes the record count nowhere."""
    if len(data) < l3 + 20:
        return 0, -1, 0, True, False
    ihl = (data[l3] & 0xF) * 4
    frag = struct.unpack(">H", data[l3 + 6 : l3 + 8])[0]
    if (frag & 0x2000) or (frag & 0x1FFF):
        emitted, proto, fatal = model.fragment4(data, l3, ts_sec)
        if emitted:
            return 1, proto, l3 + ihl, False, True
        return 0, -1, 0, fatal, True
    return 1, data[l3 + 9], l3 + ihl, False, False


def _layer6(model: _Model, data: bytes, l3: int, ts_sec: int) -> tuple[int, int, int, bool, bool]:
    """One IPv6 layer of ``ip6_sessionizer``, same tuple as ``_layer4``."""
    if len(data) < l3 + 40:
        return 0, -1, 0, True, False
    frag_off = _walk6(data, l3)
    if frag_off is not None:
        emitted, proto, fatal = model.fragment6(data, l3, ts_sec, frag_off)
        if emitted:
            return 1, proto, l3 + frag_off + 8, False, True
        return 0, -1, 0, fatal, True
    proto, l4 = _walk6_l4(data, l3)
    return 1, proto, l4, False, False


def _inner_ip(proto: int, data: bytes, l4: int) -> tuple[int, int] | None:
    """The inner ``(l3 offset, ethertype)`` when ``proto`` tunnels IP,
    else None — including a GRE whose header or inner cannot parse, which
    leaves the whole record without any attribution."""
    if proto == _PROTO_IPIP:
        return (l4, 0x0800)
    if proto == _PROTO_IPV6_IN_IP:
        return (l4, 0x86DD)
    if proto == _PROTO_GRE:
        return _gre_inner(data, l4)
    return None


def _attr_of_record(model: _Model, data: bytes, ts_sec: int) -> tuple[int, str | None]:
    """One record's ``(attributions, reason)`` — how many report rows count
    it, and the cause when it counts nowhere.

    The chain of IP layers proceeds while each classifies an inner layer.
    A layer that sessionizes counts one; a parked fragment counts nothing
    at its own layer but leaves the outer layers' count; a malformed
    layer — an ``ip_dgram_update``-1 fragment, an IP header not fully
    captured, an encapsulated payload that does not parse — drops the
    record's count to zero.
    """
    parsed = rewire._l3_offset(data)
    if parsed is None:
        return 0, REASON_FRAME
    et, l3 = parsed
    if et == rewire.ETYPE_ARP:
        return 1, None
    attributions = 0
    for depth in range(8):
        if et == rewire.ETYPE_IPV4:
            attr, proto, l4, fatal, is_frag = _layer4(model, data, l3, ts_sec)
        elif et == rewire.ETYPE_IPV6:
            attr, proto, l4, fatal, is_frag = _layer6(model, data, l3, ts_sec)
        else:
            return 0, REASON_FRAME
        if fatal:
            return 0, REASON_FRAGMENT if is_frag else (
                REASON_FRAME if depth == 0 else REASON_TUNNEL_MALFORMED
            )
        attributions += attr
        if attr == 0:
            # a parked fragment: nothing at this layer, outer count kept
            return (attributions, None) if attributions else (0, REASON_FRAGMENT)
        if proto not in _TUNNEL_PROTOS:
            return attributions, None
        inner = _inner_ip(proto, data, l4)
        if inner is None:
            return 0, REASON_TUNNEL_MALFORMED
        l3, et = inner
    return attributions, None


def count(pkts: list[pcap.Packet]) -> Attribution:
    """The declared packet accounting of ``pkts`` — the B2 gap the probe
    will report for the capture, derived from the capture bytes alone.

    ``reasons`` is the signed cause -> count breakdown:

    - ``ip-fragment-non-initial``: fragment records a datagram never
      reassembled and emitted (incomplete, timed out, duplicated or
      malformed at any encapsulation layer — a malformed inner fragment
      drops the whole record);
    - ``frame-not-attributable``: records the probe sessionizes nowhere
      (non-IPv4/IPv6/ARP frames, IP headers not fully captured);
    - ``ip-encapsulated-inner-malformed``: encapsulated records whose
      inner layer could not sessionize (absent, truncated or unparseable
      inner header), which drops the whole record;
    - ``ip-encapsulated-inner`` (negative): the attributions beyond the
      first of encapsulated packets whose inner sessionized.
    """
    model = _Model()
    unreported = extra = 0
    reasons: dict[str, int] = {}
    for pkt in pkts:
        ts_sec = pkt.ts_us // 1_000_000
        attr, reason = _attr_of_record(model, pkt.data, ts_sec)
        if attr == 0:
            unreported += 1
            if reason:
                reasons[reason] = reasons.get(reason, 0) + 1
        elif attr > 1:
            extra += attr - 1
        model.sweep(ts_sec)
    if extra:
        reasons[REASON_TUNNEL_INNER] = -extra
    return Attribution(len(pkts), unreported, extra, reasons)
