"""mmt-security ``check/expect`` CSV rows as ground-truth attacks (#82).

At commit ``129ce57c356dc5a0f6f495051c1198e2257be0df``,
``src/lib/mmt_security.c:print_verdict`` writes one CSV line per expected
alert::

    10,0,"",<print-time>,<rule-id>,"<verdict>","<type>","<description>",<trace>

and ``check/Makefile`` compares only fields 5 on (``cut -d, -f5-``), so the
prefix is the harness's, not the rule's. The fields used here:

- field 5 (``rule-id``): the ``mmt-probe`` rule id that fires;
- field 6 (``verdict``): ``detected``, ``respected`` or ``not_respected`` —
  kept in the description so a non-``detected`` expected alert stays
  readable;
- field 7 (``type``): the attack's ``category``;
- field 8 (``description``): the attack's ``description``;
- field 9 (``trace``): ``{"event_N":{"timestamp":t,"counter":n,
  "attributes":[["proto.attr",v],...]},...}`` — ``timestamp`` sets the
  attack's span (earliest to latest event, in packet time), ``counter`` the
  1-based packet ordinal the event reports, and the first
  ``ip.src``/``arp.ar_sip`` and ``ip.dst``/``arp.ar_tip`` attribute values
  its endpoints, exactly as the adapter reads them
  (:func:`mbench.adapters.mmt_probe._trace_alert`). A row whose trace names
  no endpoints falls back to the addresses of the packet ``counter``
  points at in the source capture.

The attack ``proto`` comes from the rule's ``protocols`` in the committed
``rulesets/mmt-security.classification.yaml``, run through the adapter's
own :func:`~mbench.adapters.mmt_probe._pick_protocol` — the same source the
adapter uses, so truth and alerts pick the same protocol
(docs/methodology.md, *Ground truth*).
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from mbench import pcap, rewire
from mbench.adapters.mmt_probe import _pick_protocol


class ExpectError(ValueError):
    """A ``check/expect`` file this converter cannot turn into truth."""


@dataclass(frozen=True)
class Row:
    """One expected alert: a ``check/expect`` line parsed."""

    rule_id: str
    verdict: str
    category: str
    description: str
    #: (timestamp seconds, 1-based packet counter) per trace event, in order.
    events: tuple[tuple[float, int], ...]
    src: str | None
    dst: str | None


def _fields(line: str) -> list[str]:
    """The nine CSV fields of one line: eight quoted-or-bare fields, then
    the trace JSON kept verbatim."""
    fields: list[str] = []
    i = 0
    for _ in range(8):
        if i >= len(line):
            raise ExpectError(f"truncated row: {line!r}")
        if line[i] == '"':
            j = i + 1
            buf = ""
            while True:
                if j >= len(line):
                    raise ExpectError(f"unterminated quoted field: {line!r}")
                if line[j] == '"':
                    if j + 1 < len(line) and line[j + 1] == '"':
                        buf += '"'
                        j += 2
                        continue
                    break
                buf += line[j]
                j += 1
            fields.append(buf)
            i = j + 2  # past the closing quote and the comma
        else:
            j = line.find(",", i)
            if j < 0:
                raise ExpectError(f"truncated row: {line!r}")
            fields.append(line[i:j])
            i = j + 1
    fields.append(line[i:])
    return fields


def parse(text: str) -> list[Row]:
    """Every expected alert of a ``check/expect`` file, in file order.

    Raises :class:`ExpectError` on a malformed row: a missing field, an
    unquoted verdict or a trace that is not the documented JSON object.
    """
    rows: list[Row] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            fields = _fields(line)
            trace = json.loads(fields[8])
        except (ExpectError, json.JSONDecodeError) as exc:
            raise ExpectError(f"line {lineno}: {exc}") from None
        if not isinstance(trace, dict):
            raise ExpectError(f"line {lineno}: the trace is not a JSON object")
        events: list[tuple[float, int]] = []
        src = dst = None
        for event in trace.values():
            if not isinstance(event, dict):
                continue
            try:
                events.append((float(event["timestamp"]), int(event["counter"])))
            except (KeyError, TypeError, ValueError):
                continue
            for att in event.get("attributes", ()):
                if not (isinstance(att, Sequence) and not isinstance(att, str) and len(att) == 2):
                    continue
                key, val = att
                if not isinstance(val, str):
                    continue
                if key in ("ip.src", "arp.ar_sip") and src is None:
                    src = val
                elif key in ("ip.dst", "arp.ar_tip") and dst is None:
                    dst = val
        if not events:
            raise ExpectError(f"line {lineno}: no event with a timestamp and a counter")
        rows.append(
            Row(
                rule_id=fields[4],
                verdict=fields[5],
                category=fields[6],
                description=fields[7],
                events=tuple(events),
                src=src,
                dst=dst,
            )
        )
    return rows


def to_attacks(
    rows: Sequence[Row],
    *,
    unit: str,
    packets: Sequence[pcap.Packet],
    protocol_of: dict[str, Sequence[str]],
) -> list[dict[str, Any]]:
    """The truth-file attack dicts of one unit's rows, on the source
    capture's own timeline (the importer shifts and remaps them).

    ``packets`` is the source capture's records — an event's 1-based
    ``counter`` indexes it — and ``protocol_of`` maps a rule id to its
    classification protocols. A row naming a rule the classification does
    not know is an :class:`ExpectError`: the image cannot emit an alert for
    a rule it does not carry, so the row cannot be checked truth.
    """
    attacks: list[dict[str, Any]] = []
    for i, row in enumerate(rows, start=1):
        protocols = protocol_of.get(row.rule_id)
        if protocols is None:
            raise ExpectError(
                f"{unit}: expect names rule {row.rule_id}, which the "
                "classification does not contain"
            )
        counter = max(row.events)[1]
        if not 1 <= counter <= len(packets):
            raise ExpectError(
                f"{unit}: line {i} names packet {counter}, the capture holds {len(packets)}"
            )
        outer = rewire.l3_endpoints(packets[counter - 1].data)
        src, dst = row.src, row.dst
        if src is None or dst is None:
            if outer is None:
                raise ExpectError(
                    f"{unit}: line {i} has no endpoints and packet {counter} carries none"
                )
            src, dst = outer
            map_src = map_dst = True
        else:
            inner = rewire.inner_l3_endpoints(packets[counter - 1].data)
            packet_ips = {
                ipaddress.ip_address(ep) for ep in tuple(outer or ()) + tuple(inner or ())
            }
            if (
                inner is not None
                and _is_ip(src)
                and _is_ip(dst)
                and {
                    ipaddress.ip_address(src),
                    ipaddress.ip_address(dst),
                }
                <= packet_ips
            ):
                # The alert on a tunnelled packet names its inner session —
                # the truth is the inner pair, which the corpus rewrite
                # never moves (#103).
                src, dst = inner
                map_src = map_dst = False
            else:
                # The rewrite moves only the packet's outer endpoints (and
                # ARP protocol addresses) — a trace endpoint off the header
                # (a payload address) stays as captured, and so does the
                # truth's.
                outer_ips = {ipaddress.ip_address(ep) for ep in outer} if outer else set()
                map_src = _mapped(src, outer_ips)
                map_dst = _mapped(dst, outer_ips)
        start_us = round(min(ts for ts, _ in row.events) * 1_000_000)
        end_us = round(max(ts for ts, _ in row.events) * 1_000_000)
        attacks.append(
            {
                "rule_id": row.rule_id,
                "n": i,
                "start_us": start_us,
                "end_us": end_us,
                "src": src,
                "dst": dst,
                "map_src": map_src,
                "map_dst": map_dst,
                "proto": _pick_protocol(protocols),
                "category": row.category,
                "description": (
                    row.description
                    if row.verdict == "detected"
                    else f"[{row.verdict}] {row.description}"
                ),
            }
        )
    return attacks


def _is_ip(text: str | None) -> bool:
    try:
        ipaddress.ip_address(text or "")
    except ValueError:
        return False
    return True


def _mapped(
    endpoint: str | None,
    outer: set[ipaddress.IPv4Address | ipaddress.IPv6Address],
) -> bool:
    """Whether the corpus rewrite moves ``endpoint``: one of the packet's
    outer addresses."""
    return endpoint is not None and _is_ip(endpoint) and ipaddress.ip_address(endpoint) in outer
