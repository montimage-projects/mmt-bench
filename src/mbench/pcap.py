"""Read and write packet captures in pure Python, with no packet tool (#7).

``mbench corpus`` needs two things from a capture: to write the synthetic
C-small and C-large sets, and to compute a manifest entry's fields from the
file itself (sha256, size, packet count, average packet size). Both are done
here with :mod:`struct`, so nothing is installed on the host.

Writing produces the classic libpcap format (microsecond timestamps, Ethernet
link type). Reading accepts classic pcap in either byte order, with microsecond
or nanosecond timestamps, and pcapng.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from mbench import rewire

#: Link type of an Ethernet capture (LINKTYPE_ETHERNET).
LINKTYPE_ETHERNET = 1
#: Snapshot length written in the file header: large enough for any frame.
SNAPLEN = 65535

_PCAP_MAGIC_US = 0xA1B2C3D4
_PCAP_MAGIC_NS = 0xA1B23C4D
_PCAPNG_SHB = 0x0A0D0D0A
_PCAPNG_BYTE_ORDER = 0x1A2B3C4D

#: The first four bytes of every capture format :func:`stats` reads, in file
#: order. ``tools/ci/check_no_captures.py`` looks for the same signatures.
MAGICS = (
    b"\xd4\xc3\xb2\xa1",  # pcap, little-endian, microseconds
    b"\xa1\xb2\xc3\xd4",  # pcap, big-endian, microseconds
    b"\x4d\x3c\xb2\xa1",  # pcap, little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d",  # pcap, big-endian, nanoseconds
    b"\x0a\x0d\x0d\x0a",  # pcapng section header block
)

_CHUNK = 1 << 20

#: The gap between two loops of a replayed capture, in microseconds. It is
#: longer than every tool's largest flow or session timeout — the mmt-probe
#: configs the harness generates set ``long-session-timeout = 6000`` s,
#: Suricata's tcp.established timeout is 600 s, Snort's stream_tcp idle
#: timeout defaults to 180 s and Zeek's inactivity timeouts are minutes —
#: so a flow whose packets reappear in the next loop is scored as a new
#: flow: no loop can carry flow state into the next (#53).
LOOP_GAP_US = 6_600_000_000

#: Each replay loop's address shift — loop ``k``'s L3 endpoints move by
#: ``k * LOOP_TUPLE_SHIFT`` so no loop reuses a previous loop's 5-tuple:
#: a session-tracking engine re-fires its stateful rules on fresh tuples,
#: while identical tuples across loops would leave its rule state armed
#: from the earlier pass whatever the gap (#103).
LOOP_TUPLE_SHIFT = 0x0010_0000


class CaptureError(ValueError):
    """The file is not a capture this module reads, or it is truncated."""


@dataclass(frozen=True)
class Stats:
    """What a manifest entry records about a capture, computed from its bytes."""

    format: str
    sha256: str
    size_bytes: int
    packets: int
    #: The sum of every packet's original (wire) length.
    wire_bytes: int

    @property
    def avg_packet_bytes(self) -> float:
        """The average wire length of a packet, rounded to 2 decimals."""
        return round(self.wire_bytes / self.packets, 2) if self.packets else 0.0


class Writer:
    """Write a classic libpcap file, one frame at a time."""

    def __init__(self, out: BinaryIO, linktype: int = LINKTYPE_ETHERNET) -> None:
        self._out = out
        out.write(struct.pack("<IHHiIII", _PCAP_MAGIC_US, 2, 4, 0, 0, SNAPLEN, linktype))

    def write(self, frame: bytes, ts_sec: int, ts_usec: int) -> None:
        self._out.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
        self._out.write(frame)


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def is_classic(path: str | Path) -> bool:
    """Whether ``path`` opens as a classic pcap (never pcapng)."""
    try:
        with open(path, "rb") as f:
            return f.read(4) in MAGICS[:4]
    except OSError:
        return False


def _read_exact(f: BinaryIO, n: int, what: str) -> bytes:
    data = f.read(n)
    if len(data) != n:
        raise CaptureError(f"truncated {what}: {len(data)} of {n} bytes")
    return data


@dataclass(frozen=True)
class Packet:
    """One record of a classic pcap file.

    ``ts_us`` is the record timestamp in microseconds since the epoch —
    nanosecond captures are truncated to microseconds, which is the
    resolution :func:`write_packets` stores. ``data`` is the captured frame
    (``wire_len`` is the original length when it is longer).
    """

    ts_us: int
    wire_len: int
    data: bytes


def read_packets(path: str | Path) -> tuple[int, list[Packet]]:
    """The link type and every packet of a classic pcap file.

    Only the classic format is read — the import and mix commands need the
    raw records, not just lengths, so pcapng is refused (``stats`` still
    counts it). Raises :class:`OSError` and :class:`CaptureError`.
    """
    p = Path(path)
    with open(p, "rb") as f:
        return _read_packets(f.read(), str(p))


def read_packets_bytes(data: bytes, name: str = "<bytes>") -> tuple[int, list[Packet]]:
    """:func:`read_packets` for a capture held in memory (a git object)."""
    return _read_packets(data, name)


def _read_packets(data: bytes, name: str) -> tuple[int, list[Packet]]:
    import io

    packets: list[Packet] = []
    f = io.BytesIO(data)
    header = f.read(24)
    if len(header) != 24:
        raise CaptureError(f"{name}: truncated pcap file header: {len(header)} of 24 bytes")
    magic_le = struct.unpack("<I", header[:4])[0]
    if magic_le == _PCAP_MAGIC_US:
        endian, scale = "<", 1
    elif magic_le == _PCAP_MAGIC_NS:
        endian, scale = "<", 1000
    elif header[:4] == MAGICS[-1]:
        raise CaptureError(f"{name}: pcapng is not supported here (classic pcap only)")
    else:
        magic_be = struct.unpack(">I", header[:4])[0]
        if magic_be == _PCAP_MAGIC_US:
            endian, scale = ">", 1
        elif magic_be == _PCAP_MAGIC_NS:
            endian, scale = ">", 1000
        else:
            raise CaptureError(f"{name}: not a pcap file (magic {header[:4].hex() or 'none'})")
    linktype = struct.unpack(endian + "I", header[20:24])[0]
    record = struct.Struct(endian + "IIII")
    while True:
        raw = f.read(record.size)
        if not raw:
            break
        if len(raw) != record.size:
            raise CaptureError(f"{name}: truncated pcap record header: {len(raw)} of 16 bytes")
        ts_sec, ts_frac, incl_len, orig_len = record.unpack(raw)
        frame = _read_exact(f, incl_len, "pcap record")
        packets.append(Packet(ts_sec * 1_000_000 + ts_frac // scale, orig_len, frame))
    return linktype, packets


def write_packets(
    path: str | Path, packets: Iterable[Packet], linktype: int = LINKTYPE_ETHERNET
) -> None:
    """Write ``packets`` as a classic little-endian microsecond pcap file.

    ``wire_len`` is kept as the record's original length, so a truncated
    source packet stays truncated. The file is written next to ``path``
    first and renamed, so a failed write never leaves a partial file under
    the final name. Raises :class:`OSError`.
    """
    import os

    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.tmp")
    record = struct.Struct("<IIII")
    try:
        with open(tmp, "wb") as f:
            f.write(struct.pack("<IHHiIII", _PCAP_MAGIC_US, 2, 4, 0, 0, SNAPLEN, linktype))
            for pkt in packets:
                ts_us = pkt.ts_us
                if ts_us < 0:
                    raise CaptureError(f"negative packet timestamp: {ts_us}")
                f.write(
                    record.pack(ts_us // 1_000_000, ts_us % 1_000_000, len(pkt.data), pkt.wire_len)
                )
                f.write(pkt.data)
        os.replace(tmp, p)
    finally:
        tmp.unlink(missing_ok=True)


@dataclass(frozen=True)
class Looped:
    """A capture written by :func:`loop`: ``src`` replayed ``loops`` times.

    ``packets``, ``first_ts_us`` and ``span_us`` describe one loop (the base
    capture); the looped file holds ``packets * loops`` records.
    ``shifts_us[k]`` is the timestamp shift loop ``k`` was written under —
    what a scaled ground truth offsets its attacks by. ``tuple_shift`` is
    the address shift loop ``k * tuple_shift`` was written under — what a
    scaled ground truth moves its endpoints by.
    """

    path: Path
    sha256: str
    packets: int
    first_ts_us: int
    span_us: int
    gap_us: int
    loops: int
    shifts_us: tuple[int, ...]
    tuple_shift: int = 0


def loop(
    src: str | Path,
    dst: str | Path,
    loops: int,
    gap_us: int = LOOP_GAP_US,
    tuple_shift: int = LOOP_TUPLE_SHIFT,
) -> Looped:
    """Write ``src`` repeated ``loops`` times to ``dst`` (#53).

    The base capture's packets are read once; the ``loops`` passes are
    streamed through :func:`write_packets`, so the looped capture never
    exists in memory. Loop ``k`` keeps the base capture's relative timing,
    shifted by ``k * (span + gap_us)``: the replay is monotonic and every
    loop starts ``gap_us`` after the previous loop's last packet — a gap
    longer than every tool's flow or session timeout, so each loop is
    scored from fresh flow state. Loop ``k``'s L3 addresses additionally
    move by ``k * tuple_shift`` (``tuple_shift=0`` copies them verbatim):
    on identical 5-tuples a session-tracking engine would not re-fire its
    stateful rules — the time gap clears its flow table, not its rule
    state (#103). Payloads are copied untouched; the output is always
    little-endian microsecond pcap.
    """
    linktype, packets = read_packets(src)
    if not packets:
        raise CaptureError(f"{src} has no packets")
    first = packets[0].ts_us
    span = max(0, packets[-1].ts_us - first)
    step = span + gap_us

    def _frames() -> Iterator[Packet]:
        for k in range(loops):
            offset = k * step
            shift = k * tuple_shift
            for pkt in packets:
                yield Packet(
                    pkt.ts_us + offset,
                    pkt.wire_len,
                    pkt.data if not shift else rewire.shift_frame_addresses(pkt.data, shift),
                )

    write_packets(dst, _frames(), linktype=linktype)
    return Looped(
        Path(dst),
        sha256_file(dst),
        len(packets),
        first,
        span,
        gap_us,
        loops,
        tuple(k * step for k in range(loops)),
        tuple_shift,
    )


def _pcap_lengths(f: BinaryIO, header: bytes) -> Iterator[int]:
    """The original length of each packet of a classic pcap file."""
    magic_le = struct.unpack("<I", header[:4])[0]
    endian = "<" if magic_le in (_PCAP_MAGIC_US, _PCAP_MAGIC_NS) else ">"
    _read_exact(f, 20, "pcap file header")
    record = struct.Struct(endian + "IIII")
    while True:
        raw = f.read(record.size)
        if not raw:
            return
        if len(raw) != record.size:
            raise CaptureError(f"truncated pcap record header: {len(raw)} of 16 bytes")
        _, _, incl_len, orig_len = record.unpack(raw)
        f.seek(incl_len, 1)
        yield orig_len


def _pcapng_lengths(f: BinaryIO) -> Iterator[int]:
    """The original length of each packet of a pcapng file."""
    endian = "<"
    first = True
    while True:
        head = f.read(8)
        if not head:
            return
        if len(head) != 8:
            raise CaptureError(f"truncated pcapng block header: {len(head)} of 8 bytes")
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            bom = _read_exact(f, 4, "pcapng section header")
            if struct.unpack("<I", bom)[0] == _PCAPNG_BYTE_ORDER:
                endian = "<"
            elif struct.unpack(">I", bom)[0] == _PCAPNG_BYTE_ORDER:
                endian = ">"
            else:
                raise CaptureError("pcapng section header has no valid byte-order magic")
            length = struct.unpack(endian + "I", head[4:])[0]
            body_left = length - 12
        elif first:
            raise CaptureError("pcapng file does not start with a section header block")
        else:
            block_type, length = struct.unpack(endian + "II", head)
            body_left = length - 8
            if block_type in (6, 2):  # enhanced packet block, obsolete packet block
                body = _read_exact(f, 20, "pcapng packet block")
                body_left -= 20
                yield struct.unpack(endian + "I", body[16:20])[0]
            elif block_type == 3:  # simple packet block
                body = _read_exact(f, 4, "pcapng simple packet block")
                body_left -= 4
                yield struct.unpack(endian + "I", body)[0]
        first = False
        if length < 12 or length % 4 or body_left < 0:
            raise CaptureError(f"pcapng block has an invalid length ({length})")
        f.seek(body_left, 1)


def stats(path: str | Path) -> Stats:
    """Every manifest field that is computed from the capture's bytes.

    Raises :class:`OSError` and :class:`CaptureError`.
    """
    p = Path(path)
    size = p.stat().st_size
    with open(p, "rb") as f:
        header = f.read(4)
        if header not in MAGICS:
            raise CaptureError(f"{p}: not a pcap or pcapng file (magic {header.hex() or 'none'})")
        fmt = "pcapng" if header == MAGICS[-1] else "pcap"
        f.seek(0)
        lengths = _pcapng_lengths(f) if fmt == "pcapng" else _pcap_lengths(f, f.read(4))
        packets = wire = 0
        try:
            for length in lengths:
                packets += 1
                wire += length
        except CaptureError as exc:
            raise CaptureError(f"{p}: {exc}") from None
        if f.tell() > size:
            raise CaptureError(f"{p}: truncated: the last packet runs past the end of the file")
    return Stats(fmt, sha256_file(p), size, packets, wire)
