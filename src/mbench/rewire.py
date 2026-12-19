"""Deterministic packet rewriting for ``mbench corpus import|mix`` (#82).

An injected capture — an imported ``check/pcap`` unit, a ``--repeat``
iteration, or one attack copy inside a mix — gets its own :class:`UnitSpace`:
a disjoint address range its packets are rewritten into, so the same
capture never shares a 5-tuple with another unit, another pass, or the
base's address space. IPv4 units live in 240.0.0.0/12 (RFC 1112 reserved
space — never base traffic): unit *u* owns the /16 ``240.u>>8.u&255.0.0``,
IPv6 units the ``3fff::`` documentation space (RFC 9637). Inside a unit
addresses are mapped in first-seen packet order from a seeded offset —
same seed and inputs, same output bytes.

Rewriting covers Ethernet II (VLAN tags walked), IPv4, IPv6 and ARP. IPv4
header checksums and TCP/UDP/ICMPv6 transport checksums (pseudo-header
included) are recomputed over the captured bytes; when the full segment
is not in the record — a first fragment or a truncated capture — the
recorded checksum is adjusted for the address delta (RFC 1624), and a
non-first fragment's payload is never touched. SCTP needs nothing: its
CRC32C covers only the SCTP bytes, which an address rewrite does not
touch. Other ethertypes and transports are passed through unchanged.
"""

from __future__ import annotations

import hashlib
import ipaddress
import struct
from collections.abc import Callable

#: Ethertypes carrying a remapable address.
ETYPE_IPV4 = 0x0800
ETYPE_ARP = 0x0806
ETYPE_IPV6 = 0x86DD
_VLAN_TYPES = frozenset({0x8100, 0x88A8, 0x9100, 0x9200})

PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMPV4 = 1
PROTO_ICMPV6 = 58

#: The remap space: 4096 unit /16 blocks inside 240.0.0.0/12 (240.0.0.0 to
#: 240.15.255.255 — a slice of the reserved 240.0.0.0/4).
MAX_UNITS = 4096
_HOST_V4 = 0x10000  # 65536 addresses per unit /16
_HOST_V6 = 1 << 48
_V4_BASE = 0xF0000000
_V6_BASE = 0x3FFF << 112  # 3fff::/20 documentation space


class RewireError(ValueError):
    """A capture or mix that the deterministic rewriter cannot express."""


def _sum16(data: bytes) -> int:
    """The 16-bit one's-complement sum of ``data``, not folded."""
    if len(data) % 2:
        data += b"\0"
    return sum(struct.unpack(f">{len(data) // 2}H", data))


def _fold(total: int) -> int:
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


class UnitSpace:
    """The disjoint address space of one injected unit.

    ``index`` selects the unit's /16 (v4) or /96+48 (v6) block; ``seed``
    moves the first mapped host inside the block. Two units never share a
    mapped address, and the space never overlaps the generated sets'
    198.18.0.0/15.
    """

    def __init__(self, index: int, seed: int) -> None:
        if not 0 <= index < MAX_UNITS:
            raise RewireError(f"unit index {index}: only {MAX_UNITS} disjoint unit spaces exist")
        self.index = index
        key = hashlib.sha256(f"mbench rewire v1 {seed} {index}".encode()).digest()
        self._off4 = int.from_bytes(key[:4], "big") % _HOST_V4
        self._off6 = int.from_bytes(key[4:12], "big") % _HOST_V6
        self._map4: dict[int, int] = {}
        self._map6: dict[int, int] = {}

    def map4(self, ip: int) -> int:
        """The unit's image of an IPv4 address (first-seen order)."""
        mapped = self._map4.get(ip)
        if mapped is None:
            n = len(self._map4)
            if n >= _HOST_V4 - 1:
                raise RewireError(
                    f"unit {self.index}: more than {_HOST_V4 - 1} distinct IPv4 addresses"
                )
            host = 1 + (self._off4 + n) % (_HOST_V4 - 1)  # skip .0.0.0
            mapped = (_V4_BASE | ((self.index >> 8) & 0xF) << 24 | (self.index & 0xFF) << 16) | host
            self._map4[ip] = mapped
        return mapped

    def map6(self, ip: int) -> int:
        """The unit's image of an IPv6 address (first-seen order)."""
        mapped = self._map6.get(ip)
        if mapped is None:
            n = len(self._map6)
            host = (self._off6 + n) % _HOST_V6
            mapped = _V6_BASE | (self.index << 48) | host
            self._map6[ip] = mapped
        return mapped

    def map_addr(self, text: str) -> str:
        """``map4``/``map6`` for a textual endpoint — an address, or a CIDR
        whose network address is mapped with its prefix kept."""
        net = ipaddress.ip_network(text, strict=False)
        first = int(net.network_address)
        mapped = self.map4(first) if net.version == 4 else self.map6(first)
        if net.num_addresses == 1:
            return str(ipaddress.ip_address(mapped))
        return f"{ipaddress.ip_address(mapped)}/{net.prefixlen}"


def _l3_offset(buf: bytes | bytearray) -> tuple[int, int] | None:
    """The (ethertype, offset) of the L3 header of an Ethernet II frame."""
    if len(buf) < 14:
        return None
    pos = 12
    etype = struct.unpack(">H", buf[pos : pos + 2])[0]
    pos += 2
    while etype in _VLAN_TYPES:
        if len(buf) < pos + 4:
            return None
        etype = struct.unpack(">H", buf[pos + 2 : pos + 4])[0]
        pos += 4
    return etype, pos


def _delta_csum(old: bytes, new: bytes, captured: int) -> int:
    """``captured`` updated for the ``old``→``new`` word change (RFC 1624).

    A checksum whose covered bytes are only partly in the record — the
    transport field of a first fragment or of a truncated segment — stays
    right when only the pseudo-header's addresses move.
    """
    total = ~captured & 0xFFFF
    for i in range(0, len(old), 2):
        total += ~struct.unpack(">H", old[i : i + 2])[0] & 0xFFFF
    total += _sum16(new)
    return ~_fold(total) & 0xFFFF


def _rewire_ipv4(buf: bytearray, l3: int, map4: Callable[[int], int]) -> None:
    if len(buf) < l3 + 20 or buf[l3] >> 4 != 4:
        return
    ihl = (buf[l3] & 0x0F) * 4
    if ihl < 20 or len(buf) < l3 + ihl:
        return
    total_len = struct.unpack(">H", buf[l3 + 2 : l3 + 4])[0]
    flags_frag = struct.unpack(">H", buf[l3 + 6 : l3 + 8])[0]
    frag_off = flags_frag & 0x1FFF
    more_frags = flags_frag & 0x2000
    proto = buf[l3 + 9]
    old_addrs = bytes(buf[l3 + 12 : l3 + 20])
    buf[l3 + 12 : l3 + 16] = struct.pack(">I", map4(int.from_bytes(buf[l3 + 12 : l3 + 16], "big")))
    buf[l3 + 16 : l3 + 20] = struct.pack(">I", map4(int.from_bytes(buf[l3 + 16 : l3 + 20], "big")))
    buf[l3 + 10 : l3 + 12] = b"\x00\x00"
    buf[l3 + 10 : l3 + 12] = struct.pack(">H", 0xFFFF - _fold(_sum16(bytes(buf[l3 : l3 + ihl]))))
    if proto not in (PROTO_TCP, PROTO_UDP) or total_len <= ihl or frag_off:
        # A non-first fragment's bytes past the IP header are payload:
        # nothing of a transport header is there to adjust.
        return
    l4 = l3 + ihl
    seg_len = total_len - ihl
    csum_off = l4 + (16 if proto == PROTO_TCP else 6)
    if len(buf) < csum_off + 2 or len(buf) < l4 + 8:
        return  # truncated capture: the recorded checksum stays as captured
    if proto == PROTO_UDP and buf[csum_off : csum_off + 2] == b"\x00\x00":
        return  # zero UDP checksum: "no checksum" (RFC 768)
    captured = struct.unpack(">H", buf[csum_off : csum_off + 2])[0]
    if more_frags or len(buf) < l4 + seg_len:
        if captured:
            buf[csum_off : csum_off + 2] = struct.pack(
                ">H", _delta_csum(old_addrs, bytes(buf[l3 + 12 : l3 + 20]), captured) or 0xFFFF
            )
        return
    pseudo = bytes(buf[l3 + 12 : l3 + 20]) + struct.pack(">BBH", 0, proto, seg_len)
    segment = (
        bytes(buf[l4 : l4 + csum_off - l4]) + b"\x00\x00" + bytes(buf[csum_off + 2 : l4 + seg_len])
    )
    checksum = 0xFFFF - _fold(_sum16(pseudo) + _sum16(segment))
    buf[csum_off : csum_off + 2] = struct.pack(">H", checksum or 0xFFFF)


#: IPv6 fragment header — only its first fragment carries the L4 header.
_PROTO_FRAGMENT = 44


def _rewire_ipv6(buf: bytearray, l3: int, map6: Callable[[int], int]) -> None:
    if len(buf) < l3 + 40 or buf[l3] >> 4 != 6:
        return
    payload_len = struct.unpack(">H", buf[l3 + 4 : l3 + 6])[0]
    nxt = buf[l3 + 6]
    old_addrs = bytes(buf[l3 + 8 : l3 + 40])
    buf[l3 + 8 : l3 + 24] = map6(int.from_bytes(buf[l3 + 8 : l3 + 24], "big")).to_bytes(16, "big")
    buf[l3 + 24 : l3 + 40] = map6(int.from_bytes(buf[l3 + 24 : l3 + 40], "big")).to_bytes(16, "big")
    if nxt == _PROTO_FRAGMENT:
        # 8-byte fragment header; a nonzero offset holds payload, not a
        # transport header.
        if len(buf) < l3 + 48:
            return
        frag_off = (struct.unpack(">H", buf[l3 + 42 : l3 + 44])[0] >> 3) & 0x1FFF
        inner = buf[l3 + 40]
        if frag_off or inner not in (PROTO_TCP, PROTO_UDP, PROTO_ICMPV6):
            return
        l4 = l3 + 48
        csum_off = l4 + (16 if inner == PROTO_TCP else 6 if inner == PROTO_UDP else 2)
        if len(buf) < csum_off + 2:
            return
        captured = struct.unpack(">H", buf[csum_off : csum_off + 2])[0]
        if captured:
            buf[csum_off : csum_off + 2] = struct.pack(
                ">H", _delta_csum(old_addrs, bytes(buf[l3 + 8 : l3 + 40]), captured) or 0xFFFF
            )
        return
    if nxt not in (PROTO_TCP, PROTO_UDP, PROTO_ICMPV6) or payload_len <= 0:
        return
    l4 = l3 + 40
    if len(buf) < l4 + payload_len or len(buf) < l4 + 8:
        return  # truncated, or a header chain the rewriter does not walk
    csum_off = l4 + (16 if nxt == PROTO_TCP else 6 if nxt == PROTO_UDP else 2)
    if nxt == PROTO_UDP and buf[csum_off : csum_off + 2] == b"\x00\x00":
        return
    pseudo = bytes(buf[l3 + 8 : l3 + 40]) + struct.pack(">I3xB", payload_len, nxt)
    segment = (
        bytes(buf[l4 : l4 + csum_off - l4])
        + b"\x00\x00"
        + bytes(buf[csum_off + 2 : l4 + payload_len])
    )
    checksum = 0xFFFF - _fold(_sum16(pseudo) + _sum16(segment))
    buf[csum_off : csum_off + 2] = struct.pack(">H", checksum or 0xFFFF)


def _rewire_arp(buf: bytearray, l3: int, map4: Callable[[int], int]) -> None:
    """Remap the IPv4 protocol addresses of an Ethernet/ARP message."""
    if len(buf) < l3 + 28:
        return
    htype, ptype, hln, pln = struct.unpack(">HHBB", buf[l3 : l3 + 6])
    if (htype, ptype, hln, pln) != (1, ETYPE_IPV4, 6, 4):
        return
    buf[l3 + 14 : l3 + 18] = struct.pack(">I", map4(int.from_bytes(buf[l3 + 14 : l3 + 18], "big")))
    buf[l3 + 24 : l3 + 28] = struct.pack(">I", map4(int.from_bytes(buf[l3 + 24 : l3 + 28], "big")))


def rewrite_frame(frame: bytes, space: UnitSpace) -> bytes:
    """``frame`` with its addresses rewritten into ``space``.

    Non-Ethernet frames and unknown ethertypes pass through unchanged; a
    frame too short to parse is kept verbatim.
    """
    parsed = _l3_offset(frame)
    if parsed is None:
        return frame
    etype, l3 = parsed
    if etype not in (ETYPE_IPV4, ETYPE_IPV6, ETYPE_ARP):
        return frame
    buf = bytearray(frame)
    if etype == ETYPE_IPV4:
        _rewire_ipv4(buf, l3, space.map4)
    elif etype == ETYPE_IPV6:
        _rewire_ipv6(buf, l3, space.map6)
    else:
        _rewire_arp(buf, l3, space.map4)
    return bytes(buf)


def shift_frame_addresses(frame: bytes, delta: int) -> bytes:
    """``frame`` with its addresses moved by ``delta`` (replay loops, #53).

    The run-time replay repeats the capture under fresh 5-tuples per loop —
    on identical tuples a session-tracking engine does not re-fire its
    stateful rules, whatever the loop gap. Same granularity as
    :func:`rewrite_frame`: the outer L3 endpoints and ARP protocol
    addresses move by ``delta`` modulo the address width, inner tunnel and
    payload addresses and every checksum stay consistent.
    """
    if delta == 0:
        return frame
    parsed = _l3_offset(frame)
    if parsed is None:
        return frame
    etype, l3 = parsed
    if etype not in (ETYPE_IPV4, ETYPE_IPV6, ETYPE_ARP):
        return frame
    buf = bytearray(frame)
    if etype == ETYPE_IPV4:
        _rewire_ipv4(buf, l3, _shifted(delta, 1 << 32))
    elif etype == ETYPE_IPV6:
        _rewire_ipv6(buf, l3, _shifted(delta, 1 << 128))
    else:
        _rewire_arp(buf, l3, _shifted(delta, 1 << 32))
    return bytes(buf)


def _shifted(delta: int, width: int) -> Callable[[int], int]:
    """The ``+delta`` map for an address space ``width`` bits wide."""
    return lambda ip: (ip + delta) % width


def shift_endpoint(text: str, delta: int) -> str:
    """``map_addr``'s shift twin: an address or CIDR's network moved by
    ``delta`` modulo its width, prefix kept — what a replayed ground truth's
    endpoints move by."""
    if delta == 0:
        return text
    net = ipaddress.ip_network(text, strict=False)
    width = 1 << (32 if net.version == 4 else 128)
    moved = (int(net.network_address) + delta) % width
    if net.num_addresses == 1:
        return str(ipaddress.ip_address(moved))
    return f"{ipaddress.ip_address(moved)}/{net.prefixlen}"


def l3_endpoints(data: bytes) -> tuple[str, str] | None:
    """A frame's (src, dst) addresses for truth derivation.

    IPv4/IPv6 give the header addresses, ARP the protocol addresses; other
    frames give ``None`` — the caller decides whether that is an error.
    """
    parsed = _l3_offset(data)
    if parsed is None:
        return None
    etype, l3 = parsed
    if etype == ETYPE_IPV4:
        if len(data) < l3 + 20 or data[l3] >> 4 != 4:
            return None
        return (
            str(ipaddress.IPv4Address(data[l3 + 12 : l3 + 16])),
            str(ipaddress.IPv4Address(data[l3 + 16 : l3 + 20])),
        )
    if etype == ETYPE_IPV6:
        if len(data) < l3 + 40 or data[l3] >> 4 != 6:
            return None
        return (
            str(ipaddress.IPv6Address(data[l3 + 8 : l3 + 24])),
            str(ipaddress.IPv6Address(data[l3 + 24 : l3 + 40])),
        )
    if etype == ETYPE_ARP:
        if len(data) < l3 + 28:
            return None
        htype, ptype, hln, pln = struct.unpack(">HHBB", data[l3 : l3 + 6])
        if (htype, ptype, hln, pln) != (1, ETYPE_IPV4, 6, 4):
            return None
        return (
            str(ipaddress.IPv4Address(data[l3 + 14 : l3 + 18])),
            str(ipaddress.IPv4Address(data[l3 + 24 : l3 + 28])),
        )
    return None


#: IP protocol numbers whose payload is a tunnelled IP packet: IPIP, IPv6
#: encapsulation and GRE.
_TUNNEL_PROTOS = frozenset({4, 41, 47})


def inner_l3_endpoints(data: bytes) -> tuple[str, str] | None:
    """The inner (src, dst) of a tunnelled packet, else ``None``.

    A sessionizing engine attributes a tunnelled packet to its inner flow,
    while the corpus rewrite moves only the outer header — truth derivation
    needs to know the pair the engine will name.
    """
    outer = _l3_offset(data)
    if outer is None:
        return None
    etype, l3 = outer
    if etype == ETYPE_IPV4:
        if len(data) < l3 + 20 or data[l3] >> 4 != 4:
            return None
        ihl = (data[l3] & 0x0F) * 4
        proto = data[l3 + 9]
        inner = l3 + ihl
        if proto == 47:  # GRE: flags+proto then optional C/K/S fields
            if len(data) < inner + 4:
                return None
            flags = struct.unpack(">H", data[inner : inner + 2])[0]
            inner += 4
            if flags & 0x8000:  # checksum
                inner += 4
            if flags & 0x2000:  # key
                inner += 4
            if flags & 0x1000:  # sequence
                inner += 4
        elif proto not in _TUNNEL_PROTOS:
            return None
    elif etype == ETYPE_IPV6:
        if len(data) < l3 + 40 or data[l3] >> 4 != 6:
            return None
        if data[l3 + 6] not in _TUNNEL_PROTOS:
            return None
        inner = l3 + 40
    else:
        return None
    if len(data) < inner + 1:
        return None
    ver = data[inner] >> 4
    if ver == 4 and len(data) >= inner + 20:
        return (
            str(ipaddress.IPv4Address(data[inner + 12 : inner + 16])),
            str(ipaddress.IPv4Address(data[inner + 16 : inner + 20])),
        )
    if ver == 6 and len(data) >= inner + 40:
        return (
            str(ipaddress.IPv6Address(data[inner + 8 : inner + 24])),
            str(ipaddress.IPv6Address(data[inner + 24 : inner + 40])),
        )
    return None
