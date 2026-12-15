"""mbench.attribution: the derived B2 gap — how many capture records
mmt-probe will not attribute, reproduced from the capture bytes (W5)."""

from __future__ import annotations

import struct

from mbench import attribution, pcap


def _fold(total: int) -> int:
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    return (~_fold(sum(struct.unpack(f">{len(data) // 2}H", data)))) & 0xFFFF


def _eth(payload: bytes, etype: int = 0x0800) -> bytes:
    return (
        b"\xaa\xbb\xcc\xdd\xee\xff"
        + b"\x11\x22\x33\x44\x55\x66"
        + struct.pack(">H", etype)
        + payload
    )


def _ipv4(
    payload: bytes,
    proto: int = 17,
    src: bytes = b"\x0a\x00\x00\x01",
    dst: bytes = b"\x0a\x00\x00\x02",
    ident: int = 1,
    frag: int = 0,
) -> bytes:
    hdr = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, frag, 64, proto, 0, src, dst
    )
    return hdr[:10] + struct.pack(">H", _checksum(hdr)) + hdr[12:] + payload


def _udp() -> bytes:
    return struct.pack(">HHHH", 12345, 9, 16, 0) + b"\x00" * 8


def _pkts(*frames: bytes, ts_us: int = 1_000_000, step_us: int = 1000) -> list[pcap.Packet]:
    return [pcap.Packet(ts_us + i * step_us, len(f), f) for i, f in enumerate(frames)]


def test_plain_packets_are_all_attributed() -> None:
    a = attribution.count(_pkts(_eth(_ipv4(_udp())), _eth(_ipv4(_udp()))))
    assert (a.packets, a.unreported, a.extra, a.declared) == (2, 0, 0, 0)
    assert a.reasons == {}


def test_a_completed_datagram_emits_once() -> None:
    # Two fragment records of one datagram -> one reassembled packet: the
    # parked first fragment is never reported, the completing one is.
    f0 = _eth(_ipv4(b"\x00" * 16, proto=6, frag=0x2000))
    f1 = _eth(_ipv4(b"\x00" * 8, proto=6, frag=(16 // 8)))
    a = attribution.count(_pkts(f0, f1))
    assert (a.unreported, a.declared) == (1, 1)
    assert a.reasons == {attribution.REASON_FRAGMENT: 1}


def test_an_incomplete_datagram_is_never_reported() -> None:
    f0 = _eth(_ipv4(b"\x00" * 16, proto=6, frag=0x2000))
    a = attribution.count(_pkts(f0, f0))  # two parked dups of one fragment
    assert a.unreported == 2 and a.declared == 2


def test_a_malformed_update_poisons_the_whole_datagram() -> None:
    # ip_dgram_update result 1 frees the datagram: a good first fragment,
    # then one whose ip_len exceeds the capture -> both records lost.
    good = _eth(_ipv4(b"\x00" * 16, proto=6, frag=0x2000))
    bad_inner = bytearray(_ipv4(b"\x00" * 8, proto=6, frag=(16 // 8)))
    bad_inner[14 + 2 : 14 + 4] = struct.pack(">H", 65535)  # ip_len over the capture
    a = attribution.count(_pkts(good, _eth(bytes(bad_inner))))
    assert a.unreported == 2 and a.declared == 2


def test_a_timed_out_datagram_cannot_complete_late() -> None:
    # The sweep runs at end-of-packet, so a fragment arriving late still
    # joins its datagram — eviction only bites once an intervening record
    # has triggered the expiry pass while the datagram sat idle.
    f0 = _eth(_ipv4(b"\x00" * 16, proto=6, frag=0x2000, ident=7))
    f1 = _eth(_ipv4(b"\x00" * 8, proto=6, frag=(16 // 8), ident=7))
    x = _eth(_ipv4(_udp()))  # any record at t+35 s triggers the sweep
    a = attribution.count(_pkts(f0, x, f1, ts_us=1_000_000, step_us=35_000_000))
    # f0's datagram was evicted at x's end-of-packet pass; f1 starts a
    # fresh, never-completing datagram — both fragment records lost.
    assert a.unreported == 2
    # Without the gap the same pair completes: one record reported.
    a2 = attribution.count(_pkts(f0, f1, ts_us=1_000_000, step_us=25_000_000))
    assert a2.unreported == 1


def test_a_non_ip_frame_is_unreported() -> None:
    frame = b"\xff" * 12 + struct.pack(">H", 0x88B5) + b"\x00" * 40
    a = attribution.count(_pkts(frame))
    assert a.unreported == 1 and a.declared == 1
    assert a.reasons == {attribution.REASON_FRAME: 1}


def test_arp_counts_once() -> None:
    arp = b"\xff" * 6 + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", 0x0806) + b"\x00" * 28
    a = attribution.count(_pkts(arp))
    assert (a.unreported, a.extra, a.declared) == (0, 0, 0)


def test_an_ip_in_ip_packet_is_counted_twice() -> None:
    # proto 4 re-classifies the payload as an inner IP: one record, two
    # attributions — the declared gap goes negative by one.
    inner = _ipv4(_udp(), src=b"\xc0\xa8\x00\x31", dst=b"\xc0\xa8\x00\xc2")
    outer = _eth(_ipv4(inner, proto=4))
    a = attribution.count(_pkts(outer))
    assert (a.unreported, a.extra, a.declared) == (0, 1, -1)
    assert a.reasons == {attribution.REASON_TUNNEL_INNER: -1}


def test_a_gre_packet_with_an_ip_inner_is_counted_twice() -> None:
    # GRE flags 0x0003 (K+S present) then the two optional words, ptype IPv4.
    inner = _ipv4(_udp(), src=b"\xc0\xa8\x00\x31", dst=b"\xc0\xa8\x00\xc2")
    gre = struct.pack(">HH", 0x0003, 0x0800) + b"\x00" * 8 + inner
    a = attribution.count(_pkts(_eth(_ipv4(gre, proto=47))))
    assert (a.unreported, a.extra, a.declared) == (0, 1, -1)


def test_a_gre_packet_whose_inner_cannot_parse_is_unreported() -> None:
    # A GRE header declaring fields that are not captured leaves nothing
    # to sessionize: the whole record counts nowhere.
    gre = struct.pack(">HH", 0x3000, 0x0800)  # K+S declared, absent
    a = attribution.count(_pkts(_eth(_ipv4(gre, proto=47))))
    assert a.unreported == 1 and a.declared == 1
    assert a.reasons == {attribution.REASON_TUNNEL_MALFORMED: 1}


def test_a_parked_inner_fragment_keeps_the_outer_attribution() -> None:
    # The deepest layer decides: a parked inner fragment loses only its
    # own layer's count — the outer (proto-4) layer still counts once.
    inner = _ipv4(
        b"\x00" * 16,
        proto=6,
        src=b"\xc0\xa8\x00\x31",
        dst=b"\xc0\xa8\x00\xc2",
        frag=0x2000,
    )
    a = attribution.count(_pkts(_eth(_ipv4(inner, proto=4))))
    assert (a.unreported, a.extra, a.declared) == (0, 0, 0)


def test_the_signed_reasons_sum_to_the_declared_gap() -> None:
    # The corpus c-attack shape in miniature: an incomplete datagram, a
    # non-IP frame and one tunnel packet -> declared = 2 - 1 = 1.
    frag = _eth(_ipv4(b"\x00" * 16, proto=6, frag=0x2000))
    non_ip = b"\xff" * 12 + struct.pack(">H", 0x88B5) + b"\x00" * 40
    inner = _ipv4(_udp(), src=b"\xc0\xa8\x00\x31", dst=b"\xc0\xa8\x00\xc2")
    tunnel = _eth(_ipv4(inner, proto=4))
    a = attribution.count(_pkts(frag, non_ip, tunnel))
    assert a.declared == 1
    assert sum(a.reasons.values()) == a.declared
