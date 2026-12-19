"""``mbench corpus``: the synthetic sets, the manifest and the sha256 check (#7)."""

from __future__ import annotations

import struct
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from mbench import corpus, pcap, truth, validate
from mbench.cli import EXIT_INVALID, EXIT_OK, EXIT_USAGE, main


def frames(path: Path) -> Iterator[tuple[bytes, int]]:
    """Read a little-endian classic pcap without help from ``mbench.pcap``."""
    data = path.read_bytes()
    assert data[:4] == b"\xd4\xc3\xb2\xa1"
    pos = 24
    while pos < len(data):
        _, _, incl, orig = struct.unpack("<IIII", data[pos : pos + 16])
        pos += 16
        yield data[pos : pos + incl], orig
        pos += incl
    assert pos == len(data)


def _sum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    return sum(struct.unpack(f">{len(data) // 2}H", data))


def _fold(total: int) -> int:
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def entry(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "label": "x",
        "path": "data/x.pcap",
        "sha256": "0" * 64,
        "size_bytes": 100,
        "packets": 1,
        "avg_packet_bytes": 60.0,
        "source": "a capture",
        "licence": "CC0-1.0",
        "ground_truth": None,
        "local_only": False,
    }
    base.update(over)
    return base


def manifest(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"schema_version": corpus.SCHEMA_VERSION, "entries": list(entries)}


# --- the generator ------------------------------------------------------------


@pytest.mark.parametrize("set_name", ["c-small", "c-large"])
def test_every_frame_is_the_set_size(set_name: str, tmp_path: Path) -> None:
    spec = corpus.SETS[set_name]
    out = tmp_path / "x.pcap"
    corpus.generate(spec, 0, 300, 4, out)
    sizes = {(len(frame), orig) for frame, orig in frames(out)}
    assert sizes == {(spec.frame_bytes, spec.frame_bytes)}


def test_same_seed_same_bytes(tmp_path: Path) -> None:
    spec = corpus.SETS["c-small"]
    a, b, c, d = (tmp_path / n for n in "abcd")
    corpus.generate(spec, 42, 500, 8, a)
    corpus.generate(spec, 42, 500, 8, b)
    corpus.generate(spec, 43, 500, 8, c)
    corpus.generate(spec, 42, 500, 16, d)
    assert a.read_bytes() == b.read_bytes()
    for other in (c, d):
        assert a.read_bytes() != other.read_bytes()


def test_frames_have_valid_ip_and_udp_checksums(tmp_path: Path) -> None:
    out = tmp_path / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 1, 50, 8, out)
    for frame, _ in frames(out):
        ip = frame[14:]
        assert ip[0] == 0x45 and ip[9] == 17
        assert _fold(_sum16(ip[:20])) == 0xFFFF, "bad IPv4 header checksum"
        udp_len = struct.unpack(">H", ip[24:26])[0]
        pseudo = ip[12:20] + struct.pack(">BBH", 0, 17, udp_len)
        assert _fold(_sum16(pseudo) + _sum16(ip[20 : 20 + udp_len])) == 0xFFFF


def test_flows_are_distinct_five_tuples(tmp_path: Path) -> None:
    out = tmp_path / "x.pcap"
    corpus.generate(corpus.SETS["c-large"], 3, 24, 6, out)
    tuples = set()
    for frame, _ in frames(out):
        ip = frame[14:]
        tuples.add((ip[12:16], ip[16:20], struct.unpack(">H", ip[20:22])[0]))
    assert len(tuples) == 6


def test_flows_are_interleaved_not_sequential(tmp_path: Path) -> None:
    """The flows run round-robin, so N flows are concurrently open (#106).

    Packet ``i`` runs on 5-tuple ``i mod N``: the first N packets touch N
    distinct flows and packet ``i + N`` is flow ``i``'s next packet — never
    one flow after another. A flow's packets are N µs apart, far inside the
    probe's 60 s default session timeout, so the whole set stays open for
    the capture's span.
    """
    out = tmp_path / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 24, 6, out)
    tuples = []
    for frame, _ in frames(out):
        ip = frame[14:]
        tuples.append((ip[12:16], ip[16:20], struct.unpack(">H", ip[20:22])[0]))
    assert len(set(tuples[:6])) == 6
    assert all(tuples[i] == tuples[i + 6] for i in range(18))


def test_payloads_carry_the_sequence_number(tmp_path: Path) -> None:
    out = tmp_path / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 20, 2, out)
    for i, (frame, _) in enumerate(frames(out)):
        assert struct.unpack(">Q", frame[14 + 20 + 8 : 14 + 20 + 16])[0] == i


def test_data_in_syn_packets_are_tcp_syn_with_payload(tmp_path: Path) -> None:
    out = tmp_path / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 20, 2, out, data_in_syn=3)
    seen5 = set()
    for i, (frame, _) in enumerate(frames(out)):
        ip = frame[14:]
        if i < 3:
            assert ip[9] == 6, "not TCP"
            tcp = ip[20:]
            assert tcp[13] & 0x02, "not a SYN"
            assert len(tcp) > 20, "a SYN without payload"
            assert _fold(_sum16(ip[:20])) == 0xFFFF, "bad IPv4 header checksum"
            tcp_len = struct.unpack(">H", ip[2:4])[0] - 20
            pseudo = ip[12:20] + struct.pack(">BBH", 0, 6, tcp_len)
            assert _fold(_sum16(pseudo) + _sum16(ip[20 : 20 + tcp_len])) == 0xFFFF
            seen5.add((ip[12:16], ip[16:20], struct.unpack(">H", tcp[:2])[0]))
        else:
            assert ip[9] == 17, "a data-in-SYN packet beyond the first N"
    assert len(seen5) == 3, "the SYN packets must each be their own 5-tuple"


def test_data_in_syn_bounds_are_checked(tmp_path: Path) -> None:
    spec = corpus.SETS["c-small"]
    out = tmp_path / "x.pcap"
    with pytest.raises(ValueError, match="data-in-SYN"):
        corpus.generate(spec, 0, 10, 2, out, data_in_syn=-1)
    with pytest.raises(ValueError, match="data-in-SYN"):
        corpus.generate(spec, 0, 10, 2, out, data_in_syn=11)


def test_data_in_syn_is_deterministic(tmp_path: Path) -> None:
    spec = corpus.SETS["c-small"]
    a, b, c = (tmp_path / n for n in "abc")
    corpus.generate(spec, 7, 20, 2, a, data_in_syn=3)
    corpus.generate(spec, 7, 20, 2, b, data_in_syn=3)
    corpus.generate(spec, 7, 20, 2, c, data_in_syn=4)
    assert a.read_bytes() == b.read_bytes()
    assert a.read_bytes() != c.read_bytes()


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"seed": -1}, "seed"),
        ({"packets": 0}, "packet count"),
        ({"flows": 0}, "flow count"),
        ({"packets": 5, "flows": 6}, "flow count"),
    ],
)
def test_generate_rejects_bad_parameters(
    kwargs: dict[str, int], match: str, tmp_path: Path
) -> None:
    spec = corpus.SETS["c-small"]
    args = {"seed": 0, "packets": 10, "flows": 2} | kwargs
    with pytest.raises(ValueError, match=match):
        corpus.generate(spec, args["seed"], args["packets"], args["flows"], tmp_path / "x.pcap")


def test_flow_count_is_bounded_by_the_memory_budget() -> None:
    spec = corpus.SETS["c-large"]
    assert corpus.max_flows(spec, 1 << 24) == corpus.FLOW_BUDGET_BYTES // spec.frame_bytes


# --- the manifest -------------------------------------------------------------

REQUIRED = [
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
]


@pytest.mark.parametrize("missing", REQUIRED)
def test_a_missing_entry_field_is_named(missing: str) -> None:
    e = entry()
    del e[missing]
    errors = validate.manifest_errors(manifest(e))
    assert errors == [f"missing field: entries[0].{missing}"]


@pytest.mark.parametrize(
    ("over", "part"),
    [
        ({"label": "Bad Label"}, "entries[0].label"),
        ({"label": "x" * 65}, "entries[0].label"),
        ({"path": "elsewhere/x.pcap"}, "entries[0].path"),
        ({"path": "data/../x.pcap"}, "entries[0].path"),
        ({"path": "data//x.pcap"}, "entries[0].path"),
        ({"sha256": "0" * 63}, "entries[0].sha256"),
        ({"sha256": "g" * 64}, "entries[0].sha256"),
        ({"size_bytes": 10}, "entries[0].size_bytes"),
        ({"packets": -1}, "entries[0].packets"),
        ({"source": ""}, "entries[0].source"),
        ({"licence": ""}, "entries[0].licence"),
        ({"ground_truth": "../truth.txt"}, "entries[0].ground_truth"),
        ({"local_only": "yes"}, "entries[0].local_only"),
        ({"bogus": 1}, "bogus"),
    ],
)
def test_an_invalid_entry_field_is_named(over: dict[str, Any], part: str) -> None:
    errors = validate.manifest_errors(manifest(entry(**over)))
    assert errors and all(part in e for e in errors), errors


def test_labels_and_paths_are_unique() -> None:
    errors = validate.manifest_errors(
        manifest(entry(), entry(path="data/y.pcap"), entry(label="y"))
    )
    joined = "\n".join(errors)
    assert "entries[1].label: duplicate 'x'" in joined
    assert "entries[2].path: duplicate 'data/x.pcap'" in joined


def test_a_generator_entry_must_match_its_own_fields() -> None:
    gen = {"set": "c-small", "version": 1, "seed": 0, "packets": 2, "flows": 1, "frame_bytes": 64}
    errors = validate.manifest_errors(
        manifest(entry(generator=gen, packets=3, avg_packet_bytes=64.0))
    )
    assert errors == ["entries[0].packets: 3 does not match its generator (2)"]
    errors = validate.manifest_errors(
        manifest(entry(generator=gen, packets=2, avg_packet_bytes=128.0))
    )
    assert errors == ["entries[0].avg_packet_bytes: 128.0 does not match its generator (64)"]


def test_an_empty_manifest_is_valid() -> None:
    assert validate.manifest_errors(manifest()) == []
    assert validate.manifest_errors({"schema_version": 1, "entries": []}) == []


def test_the_committed_manifest_is_valid(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parent.parent
    assert main(["validate", str(root / "corpus/manifest.yaml")]) == EXIT_OK


def test_load_missing_is_empty_and_load_invalid_fails(tmp_path: Path) -> None:
    assert corpus.load(tmp_path / "none.yaml") == {"schema_version": 1, "entries": []}
    path = tmp_path / "manifest.yaml"
    path.write_text("schema_version: 2\nentries: []\n", encoding="utf-8")
    with pytest.raises(corpus.ManifestError) as exc:
        corpus.load(path)
    assert exc.value.problems
    path.write_text("not: [closed\n", encoding="utf-8")
    with pytest.raises(corpus.ManifestError, match="not valid YAML"):
        corpus.load(path)


def test_upsert_adds_replaces_and_keeps() -> None:
    m = manifest()
    assert corpus.upsert(m, entry()) == "added"
    assert corpus.upsert(m, entry()) == "unchanged"
    assert corpus.upsert(m, entry(source="another")) == "replaced"
    assert corpus.upsert(m, entry(label="y", path="data/y.pcap")) == "added"
    assert [e["label"] for e in m["entries"]] == ["x", "y"]


# --- entries from files ---------------------------------------------------------


def test_entry_from_file_computes_every_field(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    out = tmp_path / "data" / "sub" / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 5, 40, 3, out)
    e = corpus.entry_from_file(
        mpath, out, label="x", source="s", licence="l", ground_truth=None, local_only=False
    )
    st = pcap.stats(out)
    assert e["path"] == "data/sub/x.pcap"
    assert e["sha256"] == st.sha256 == pcap.sha256_file(out)
    assert e["size_bytes"] == st.size_bytes == out.stat().st_size
    assert e["packets"] == st.packets == 40
    assert e["avg_packet_bytes"] == 64.0


def test_entry_from_file_refuses_a_path_outside_data(tmp_path: Path) -> None:
    out = tmp_path / "elsewhere" / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 5, 1, out)
    with pytest.raises(ValueError, match="under"):
        corpus.entry_from_file(
            tmp_path / "manifest.yaml",
            out,
            label="x",
            source="s",
            licence="l",
            ground_truth=None,
            local_only=False,
        )


def test_entry_from_file_refuses_a_bad_label(tmp_path: Path) -> None:
    out = tmp_path / "data" / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 5, 1, out)
    with pytest.raises(ValueError, match="label"):
        corpus.entry_from_file(
            tmp_path / "manifest.yaml",
            out,
            label="Bad Label",
            source="s",
            licence="l",
            ground_truth=None,
            local_only=False,
        )


# --- gen through the manifest -----------------------------------------------------


def test_gen_entry_adds_then_is_unchanged_then_replaced(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    spec = corpus.SETS["c-small"]
    m = corpus.load(mpath)
    e, outcome = corpus.gen_entry(mpath, spec, 0, 60, 4, "c-small", m)
    assert outcome == "generated" and e["generator"]["seed"] == 0
    m = corpus.load(mpath)
    e2, outcome = corpus.gen_entry(mpath, spec, 0, 60, 4, "c-small", m)
    assert outcome == "unchanged" and e2 == e
    # The manifest on disk was not rewritten.
    assert corpus.load(mpath)["entries"] == [e]
    m = corpus.load(mpath)
    e3, outcome = corpus.gen_entry(mpath, spec, 1, 60, 4, "c-small", m)
    assert outcome == "generated" and e3["sha256"] != e["sha256"]
    assert corpus.load(mpath)["entries"] == [e3]


def test_gen_repairs_a_corrupted_file_it_owns(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    spec = corpus.SETS["c-small"]
    m = corpus.load(mpath)
    e, _ = corpus.gen_entry(mpath, spec, 0, 20, 4, "c-small", m)
    out = tmp_path / "data" / "c-small.pcap"
    out.write_bytes(b"garbage-not-a-pcap")
    m = corpus.load(mpath)
    e2, outcome = corpus.gen_entry(mpath, spec, 0, 20, 4, "c-small", m)
    assert outcome == "generated" and e2 == e
    assert corpus.check_entry(mpath, e).status == "ok"


def test_gen_entry_refuses_a_label_it_does_not_own(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    m = manifest(entry())
    with pytest.raises(ValueError, match="not generated"):
        corpus.gen_entry(mpath, corpus.SETS["c-small"], 0, 5, 1, "x", m)


def test_gen_writes_the_entry_from_the_file(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    spec = corpus.SETS["c-large"]
    m = corpus.load(mpath)
    e, _ = corpus.gen_entry(mpath, spec, 2, 25, 4, "c-large", m)
    st = pcap.stats(tmp_path / "data" / "c-large.pcap")
    assert e["sha256"] == st.sha256 and e["packets"] == 25 and e["avg_packet_bytes"] == 1500.0
    assert validate.manifest_errors(corpus.load(mpath)) == []


def test_gen_entry_description_overrides_the_set_text(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    spec = corpus.SETS["c-small"]
    m = corpus.load(mpath)
    e, _ = corpus.gen_entry(mpath, spec, 0, 20, 4, "x", m, description="a labelled variant")
    assert e["description"] == "a labelled variant"
    # The same gen with the same text stays unchanged; another text regenerates.
    m = corpus.load(mpath)
    e2, outcome = corpus.gen_entry(mpath, spec, 0, 20, 4, "x", m, description="a labelled variant")
    assert outcome == "unchanged" and e2 == e
    m = corpus.load(mpath)
    e3, outcome = corpus.gen_entry(mpath, spec, 0, 20, 4, "x", m)
    assert outcome == "generated" and e3["description"] == spec.description


def test_gen_entry_with_data_in_syn_writes_the_truth(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    spec = corpus.SETS["c-small"]
    m = corpus.load(mpath)
    e, outcome = corpus.gen_entry(mpath, spec, 0, 20, 2, "x", m, data_in_syn=3)
    assert outcome == "generated"
    assert e["ground_truth"] == "data/x.truth.json"
    assert e["generator"]["data_in_syn"] == 3
    truth_path = tmp_path / "data" / "x.truth.json"
    gt = truth.load(truth_path)
    assert gt.pcap_sha256 == e["sha256"] and len(gt.attacks) == 3
    assert validate.manifest_errors(corpus.load(mpath)) == []
    # The same gen is unchanged while the pcap and its truth both match.
    m = corpus.load(mpath)
    e2, outcome = corpus.gen_entry(mpath, spec, 0, 20, 2, "x", m, data_in_syn=3)
    assert outcome == "unchanged" and e2 == e
    # A missing truth is regenerated, exactly like a corrupted capture.
    truth_path.unlink()
    m = corpus.load(mpath)
    e3, outcome = corpus.gen_entry(mpath, spec, 0, 20, 2, "x", m, data_in_syn=3)
    assert outcome == "generated" and e3 == e and truth_path.is_file()


def test_gen_entry_without_data_in_syn_removes_a_stale_truth(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    spec = corpus.SETS["c-small"]
    m = corpus.load(mpath)
    corpus.gen_entry(mpath, spec, 0, 20, 2, "x", m, data_in_syn=3)
    truth_path = tmp_path / "data" / "x.truth.json"
    assert truth_path.is_file()
    m = corpus.load(mpath)
    e, outcome = corpus.gen_entry(mpath, spec, 0, 20, 2, "x", m)
    assert outcome == "generated"
    assert e["ground_truth"] is None and "data_in_syn" not in e["generator"]
    assert not truth_path.exists()


# --- result_ref: what results may show ------------------------------------------


def test_result_ref_shows_a_local_only_entry_only_by_label_and_sha256() -> None:
    ref = corpus.result_ref(entry(local_only=True))
    assert ref == {"label": "x", "sha256": "0" * 64, "local_only": True}
    # Missing local_only fails closed: hidden too.
    e = entry()
    del e["local_only"]
    assert corpus.result_ref(e) == {"label": "x", "sha256": "0" * 64, "local_only": True}


def test_result_ref_shows_a_public_entry_without_its_path() -> None:
    ref = corpus.result_ref(entry(ground_truth="truth/x.json"))
    assert ref == {
        "label": "x",
        "sha256": "0" * 64,
        "size_bytes": 100,
        "packets": 1,
        "avg_packet_bytes": 60.0,
        "source": "a capture",
        "licence": "CC0-1.0",
        "ground_truth": "truth/x.json",
        "local_only": False,
    }
    assert "path" not in ref and "generator" not in ref


# --- the sha256 check -------------------------------------------------------------


def test_check_entry_ok_missing_mismatch(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    out = tmp_path / "data" / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 30, 2, out)
    e = corpus.entry_from_file(
        mpath, out, label="x", source="s", licence="l", ground_truth=None, local_only=False
    )
    assert corpus.check_entry(mpath, e).status == "ok"
    assert corpus.check_entry(mpath, entry(label="gone", path="data/gone.pcap")) == corpus.Check(
        "gone", "missing", ("the file is not present",)
    )
    data = bytearray(out.read_bytes())
    data[-1] ^= 0xFF  # flip one payload byte: still a valid pcap, wrong sha256
    out.write_bytes(bytes(data))
    bad = corpus.check_entry(mpath, e)
    assert bad.status == "mismatch" and "sha256" in bad.problems[0]


def test_check_entry_reports_a_hand_edited_field(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    out = tmp_path / "data" / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 30, 2, out)
    e = corpus.entry_from_file(
        mpath, out, label="x", source="s", licence="l", ground_truth=None, local_only=False
    ) | {"packets": 31}
    bad = corpus.check_entry(mpath, e)
    assert bad.status == "mismatch" and "packets is 30" in bad.problems[0]


def test_check_entry_on_a_local_only_file_names_only_its_sha256(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    out = tmp_path / "data" / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 30, 2, out)
    e = corpus.entry_from_file(
        mpath, out, label="x", source="s", licence="l", ground_truth=None, local_only=True
    )
    assert corpus.check_entry(mpath, e).status == "ok"
    bad = corpus.check_entry(mpath, e | {"sha256": "f" * 64})
    assert bad.status == "mismatch"
    assert all("sha256" in p for p in bad.problems)
    out.write_bytes(b"not even a capture")
    assert corpus.check_entry(mpath, e | {"sha256": pcap.sha256_file(out)}).status == "ok"


# --- the CLI -----------------------------------------------------------------------


def test_corpus_without_an_action_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["corpus"]) == EXIT_USAGE
    assert "usage:" in capsys.readouterr().err


def test_cli_gen_validate_check_cycle(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    m = tmp_path / "manifest.yaml"
    argv = [
        "corpus",
        "gen",
        "c-small",
        "--packets",
        "300",
        "--flows",
        "8",
        "--seed",
        "7",
        "--manifest",
        str(m),
    ]
    assert main(argv) == EXIT_OK
    out = capsys.readouterr().out
    assert "generated" in out and "sha256" in out
    assert main(argv) == EXIT_OK
    assert "unchanged" in capsys.readouterr().out
    assert main(["validate", str(m)]) == EXIT_OK
    assert "valid corpus manifest" in capsys.readouterr().out
    assert main(["corpus", "check", "--manifest", str(m)]) == EXIT_OK
    assert "c-small: ok" in capsys.readouterr().out


def test_cli_check_exits_non_zero_on_a_mismatch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = tmp_path / "manifest.yaml"
    assert main(["corpus", "gen", "c-small", "--packets", "30", "--manifest", str(m)]) == EXIT_OK
    capsys.readouterr()
    data = tmp_path / "data" / "c-small.pcap"
    data.write_bytes(data.read_bytes() + b"tampered")
    assert main(["corpus", "check", "--manifest", str(m)]) == EXIT_INVALID
    out = capsys.readouterr().out
    assert "c-small: MISMATCH" in out or "c-small: UNREADABLE" in out
    assert "1 failed" in out


def test_cli_check_reports_missing_without_failing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = tmp_path / "manifest.yaml"
    corpus.save(m, manifest(entry(), entry(label="y", path="data/y.pcap")))
    assert main(["corpus", "check", "--manifest", str(m)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "x: MISSING" in out and "2 missing" in out


def test_cli_check_filters_labels(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    m = tmp_path / "manifest.yaml"
    corpus.save(m, manifest(entry(), entry(label="y", path="data/y.pcap")))
    assert main(["corpus", "check", "y", "--manifest", str(m)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "y: MISSING" in out and "x:" not in out
    assert main(["corpus", "check", "unknown", "--manifest", str(m)]) == EXIT_USAGE
    assert "no manifest entry" in capsys.readouterr().err


def test_cli_gen_rejects_bad_parameters(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    m = tmp_path / "manifest.yaml"
    assert main(["corpus", "gen", "c-small", "--packets", "0", "--manifest", str(m)]) == (
        EXIT_USAGE
    )
    assert "packet count" in capsys.readouterr().err
    assert main(["corpus", "gen", "c-small", "--label", "Bad", "--manifest", str(m)]) == (
        EXIT_USAGE
    )
    assert "label" in capsys.readouterr().err


def test_cli_gen_data_in_syn_writes_a_valid_truth(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = tmp_path / "manifest.yaml"
    assert (
        main(
            [
                "corpus",
                "gen",
                "c-small",
                "--packets",
                "20",
                "--flows",
                "2",
                "--data-in-syn",
                "3",
                "--manifest",
                str(m),
            ]
        )
        == EXIT_OK
    )
    truth_path = tmp_path / "data" / "c-small.truth.json"
    assert truth_path.is_file()
    assert main(["validate", str(truth_path)]) == EXIT_OK
    assert "valid ground truth" in capsys.readouterr().out


def test_cli_gen_does_not_clobber_a_manual_entry(tmp_path: Path) -> None:
    m = tmp_path / "manifest.yaml"
    corpus.save(m, manifest(entry(label="c-small")))
    assert main(["corpus", "gen", "c-small", "--packets", "5", "--manifest", str(m)]) == (
        EXIT_USAGE
    )


def test_cli_add_registers_a_local_capture(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = tmp_path / "manifest.yaml"
    out = tmp_path / "data" / "dgx.pcap"
    corpus.generate(corpus.SETS["c-small"], 9, 25, 4, out)
    assert (
        main(
            [
                "corpus",
                "add",
                str(out),
                "--source",
                "dgx-spark capture, anonymised",
                "--licence",
                "proprietary-local",
                "--local-only",
                "--manifest",
                str(m),
            ]
        )
        == EXIT_OK
    )
    assert "local-only" in capsys.readouterr().out
    entries = corpus.load(m)["entries"]
    assert entries[0]["local_only"] is True and entries[0]["path"] == "data/dgx.pcap"
    # A second add of the same file reports unchanged and does not rewrite.
    assert (
        main(
            [
                "corpus",
                "add",
                str(out),
                "--source",
                "dgx-spark capture, anonymised",
                "--licence",
                "proprietary-local",
                "--local-only",
                "--manifest",
                str(m),
            ]
        )
        == EXIT_OK
    )
    assert "unchanged" in capsys.readouterr().out


def test_cli_add_refuses_a_capture_outside_data(tmp_path: Path) -> None:
    out = tmp_path / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 5, 1, out)
    assert (
        main(
            [
                "corpus",
                "add",
                str(out),
                "--source",
                "s",
                "--licence",
                "l",
                "--manifest",
                str(tmp_path / "manifest.yaml"),
            ]
        )
        == EXIT_USAGE
    )


def test_cli_manifest_must_be_valid(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    m = tmp_path / "manifest.yaml"
    m.write_text(yaml.safe_dump({"schema_version": 1, "entries": [{"label": "x"}]}))
    for argv in (
        ["corpus", "gen", "c-small", "--packets", "5", "--manifest", str(m)],
        ["corpus", "check", "--manifest", str(m)],
    ):
        assert main(argv) == EXIT_INVALID
        assert "missing field" in capsys.readouterr().err


# --- add/gen never write an invalid manifest -------------------------------------


def test_checked_save_refuses_an_invalid_manifest(tmp_path: Path) -> None:
    m = tmp_path / "manifest.yaml"
    with pytest.raises(corpus.ManifestError) as exc:
        corpus.checked_save(m, manifest(entry(source="")))
    assert any("entries[0].source" in p for p in exc.value.problems)
    assert not m.exists()


@pytest.mark.parametrize(
    ("extra", "field"),
    [
        (["--source", ""], "entries[1].source"),
        (["--licence", ""], "entries[1].licence"),
        (["--description", ""], "entries[1].description"),
        (["--ground-truth", "../../etc/passwd"], "entries[1].ground_truth"),
        (["--ground-truth", "/etc/passwd"], "entries[1].ground_truth"),
    ],
)
def test_cli_add_refuses_to_write_an_invalid_manifest(
    extra: list[str], field: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = tmp_path / "manifest.yaml"
    out = tmp_path / "data" / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 30, 2, out)
    corpus.save(m, manifest(entry(label="seed", path="data/seed.pcap")))
    before = m.read_bytes()
    argv = [
        "corpus",
        "add",
        str(out),
        "--source",
        "s",
        "--licence",
        "l",
        "--manifest",
        str(m),
        *extra,
    ]
    assert main(argv) == EXIT_USAGE
    err = capsys.readouterr().err
    assert "INVALID" in err and field in err
    # The manifest on disk is byte-identical: nothing was written.
    assert m.read_bytes() == before
    assert [e["label"] for e in corpus.load(m)["entries"]] == ["seed"]


def test_cli_add_refuses_a_second_entry_on_one_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = tmp_path / "manifest.yaml"
    out = tmp_path / "data" / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 30, 2, out)
    corpus.save(m, manifest(entry(label="seed", path="data/x.pcap")))
    before = m.read_bytes()
    assert (
        main(
            [
                "corpus",
                "add",
                str(out),
                "--label",
                "other",
                "--source",
                "s",
                "--licence",
                "l",
                "--manifest",
                str(m),
            ]
        )
        == EXIT_USAGE
    )
    assert "duplicate" in capsys.readouterr().err
    assert m.read_bytes() == before


def test_cli_add_still_registers_a_valid_entry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = tmp_path / "manifest.yaml"
    out = tmp_path / "data" / "x.pcap"
    corpus.generate(corpus.SETS["c-small"], 0, 30, 2, out)
    assert (
        main(
            [
                "corpus",
                "add",
                str(out),
                "--source",
                "s",
                "--licence",
                "l",
                "--ground-truth",
                "truth/x.json",
                "--manifest",
                str(m),
            ]
        )
        == EXIT_OK
    )
    assert "entry added" in capsys.readouterr().out
    written = corpus.load(m)
    assert validate.manifest_errors(written) == []
    assert written["entries"][0]["ground_truth"] == "truth/x.json"


def test_cli_gen_goes_through_the_same_guard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = tmp_path / "manifest.yaml"
    # gen writes data/c-small.pcap, which the seeded entry already uses: the
    # upsert would leave two entries on one path.
    corpus.save(m, manifest(entry(label="seed", path="data/c-small.pcap")))
    before = m.read_bytes()
    assert main(["corpus", "gen", "c-small", "--packets", "5", "--manifest", str(m)]) == EXIT_USAGE
    assert "duplicate" in capsys.readouterr().err
    assert m.read_bytes() == before
    # The refusal came before any write: the capture was never generated (#26).
    assert not (tmp_path / "data" / "c-small.pcap").exists()


def test_cli_gen_refused_leaves_every_file_and_the_manifest_byte_identical(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = tmp_path / "manifest.yaml"
    target = tmp_path / "data" / "c-small.pcap"
    # The file gen would write is already registered under another label:
    # overwriting it would corrupt that entry's sha256 (#24 re-review).
    corpus.generate(corpus.SETS["c-large"], 1, 40, 3, target)
    corpus.generate(corpus.SETS["c-small"], 2, 30, 2, tmp_path / "data" / "other.pcap")
    owner = corpus.entry_from_file(
        m, target, label="seed", source="s", licence="l", ground_truth=None, local_only=False
    )
    corpus.save(m, manifest(owner))
    before = m.read_bytes()
    hashes = {p.name: pcap.sha256_file(p) for p in (tmp_path / "data").iterdir()}
    assert main(["corpus", "gen", "c-small", "--packets", "5", "--manifest", str(m)]) == EXIT_USAGE
    assert "duplicate" in capsys.readouterr().err
    assert m.read_bytes() == before
    assert {p.name: pcap.sha256_file(p) for p in (tmp_path / "data").iterdir()} == hashes


def test_cli_check_unreadable_names_the_manifest_relative_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    m = tmp_path / "manifest.yaml"
    entries: list[dict[str, Any]] = []
    for name, local in (("x", False), ("y", True)):
        f = tmp_path / "data" / f"{name}.pcap"
        corpus.generate(corpus.SETS["c-small"], 0, 30, 2, f)
        entries.append(
            corpus.entry_from_file(
                m,
                f,
                label=name,
                source="s",
                licence="l",
                ground_truth=None,
                local_only=local,
            )
        )
    corpus.save(m, manifest(*entries))
    # A parse failure (x, garbage bytes) and a read failure (y): neither may
    # echo the resolved path.
    (tmp_path / "data" / "x.pcap").write_bytes(b"garbage-not-a-pcap")

    def denied(path: object) -> str:
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(pcap, "sha256_file", denied)
    assert main(["corpus", "check", "--manifest", str(m)]) == EXIT_INVALID
    printed = capsys.readouterr().out
    assert "x: UNREADABLE" in printed and "y: UNREADABLE" in printed
    assert "data/x.pcap" in printed and "data/y.pcap" in printed
    assert str(tmp_path) not in printed


# --- the c-layers generator (#88) --------------------------------------------


def layer_hits(frame: bytes) -> set[str]:
    """The c-layers triggers a frame satisfies, decoded straight from bytes —
    the same conditions the rulesets/p5-layers rules express."""
    hits: set[str] = set()
    etype = struct.unpack(">H", frame[12:14])[0]
    if etype == 0x0806:  # ARP
        arp = frame[14:]
        spa = ".".join(str(b) for b in arp[14:18])
        if struct.unpack(">H", arp[6:8])[0] == 2 and spa in corpus.LAYER_ARP_WATCHED:
            hits.add("l2-eth")
        return hits
    if etype != 0x0800:
        return hits
    ip = frame[14:]
    ihl = (ip[0] & 0x0F) * 4
    total = struct.unpack(">H", ip[2:4])[0]
    if ip[8] == corpus.LAYER_TRIGGER_TTL:
        hits.add("l3-ip")
    l4 = ip[ihl:total]
    if ip[9] == 6:  # TCP
        doff = (l4[12] >> 4) * 4
        payload = l4[doff:]
        if l4[13] == 0x02 and payload:
            hits.add("l4-tcp")
        request_line = payload.split(b"\r\n", 1)[0]
        if request_line.startswith(b"GET ") and corpus.LAYER_HTTP_TOKEN.encode() in request_line:
            hits.add("l7-http")
    elif ip[9] == 17:  # UDP
        dport = struct.unpack(">H", l4[2:4])[0]
        if dport == corpus.LAYER_UDP_PORT and l4[8:].startswith(corpus.LAYER_UDP_PREFIX):
            hits.add("l4-udp")
    return hits


def layer_counts(path: Path) -> dict[str, int]:
    counts = {layer: 0 for layer in corpus.LAYER_NAMES}
    for frame, _ in frames(path):
        for hit in layer_hits(frame):
            counts[hit] += 1
    return counts


def test_layers_match_hits_exactly_per_layer(tmp_path: Path) -> None:
    out = tmp_path / "x.pcap"
    attacks, per_layer = corpus.generate_layers(0, 1000, 8, out, match=True)
    assert per_layer == 10 and len(attacks) == 5 * per_layer
    assert layer_counts(out) == dict.fromkeys(corpus.LAYER_NAMES, per_layer)


def test_layers_nomatch_has_zero_triggers(tmp_path: Path) -> None:
    out = tmp_path / "x.pcap"
    attacks, per_layer = corpus.generate_layers(0, 1000, 8, out, match=False)
    assert per_layer == 10 and attacks == []
    assert layer_counts(out) == dict.fromkeys(corpus.LAYER_NAMES, 0)


def test_layers_same_seed_same_bytes(tmp_path: Path) -> None:
    a, b, c, d = (tmp_path / n for n in "abcd")
    corpus.generate_layers(42, 500, 4, a, match=True)
    corpus.generate_layers(42, 500, 4, b, match=True)
    corpus.generate_layers(43, 500, 4, c, match=True)
    corpus.generate_layers(42, 500, 4, d, match=False)
    assert a.read_bytes() == b.read_bytes()
    assert a.read_bytes() != c.read_bytes()
    assert a.read_bytes() != d.read_bytes()


def test_layers_ip_frames_have_valid_checksums(tmp_path: Path) -> None:
    out = tmp_path / "x.pcap"
    corpus.generate_layers(1, 500, 4, out, match=True)
    for frame, _ in frames(out):
        if frame[12:14] == b"\x08\x06":
            continue  # ARP: nothing to checksum
        ip = frame[14:]
        assert ip[0] == 0x45
        assert _fold(_sum16(ip[:20])) == 0xFFFF, "bad IPv4 header checksum"
        proto, l4 = ip[9], ip[20:]
        pseudo = ip[12:20] + struct.pack(">BBH", 0, proto, len(l4))
        assert _fold(_sum16(pseudo) + _sum16(l4)) == 0xFFFF, f"bad L4 checksum proto {proto}"


def test_layers_tcp_units_are_complete_exchanges(tmp_path: Path) -> None:
    """Every trigger 5-tuple runs a real handshake: [SYN,SYN-ACK,ACK] for the
    l4-tcp unit, a full request/teardown for each HTTP flow."""
    out = tmp_path / "x.pcap"
    corpus.generate_layers(0, 500, 4, out, match=True)
    flows: dict[tuple[bytes, bytes, int, int], dict[str, list[int]]] = {}
    service_ports = {
        corpus.LAYER_TCP_DPORT,
        corpus.LAYER_HTTP_DPORT,
        corpus.LAYER_HTTP_DPORT_ALT,
    }
    for frame, _ in frames(out):
        if frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        if ip[9] != 6:
            continue
        tcp = ip[20:]
        sport, dport = struct.unpack(">HH", tcp[:4])
        # Normalise to the client's tuple: the service port is the server side.
        assert sport in service_ports or dport in service_ports
        if dport in service_ports:
            key = (ip[12:16], ip[16:20], sport, dport)
            side = "c2s"
        else:
            key = (ip[16:20], ip[12:16], dport, sport)
            side = "s2c"
        flows.setdefault(key, {"c2s": [], "s2c": []})[side].append(tcp[13])
    # Port 8080 carries both the l4-tcp triggers and the alt-HTTP units, so a
    # flow is an HTTP exchange or an l4-tcp handshake by its flag pattern,
    # never by the port alone.
    http_pattern = {"c2s": [0x02, 0x10, 0x18, 0x11, 0x10], "s2c": [0x12, 0x18, 0x11]}
    tcp_pattern = {"c2s": [0x02, 0x10], "s2c": [0x12]}
    http_by_port: dict[int, int] = {}
    tcp_count = 0
    for (_, _, _, dport), sides in flows.items():
        if sides == http_pattern:
            assert dport in (corpus.LAYER_HTTP_DPORT, corpus.LAYER_HTTP_DPORT_ALT)
            http_by_port[dport] = http_by_port.get(dport, 0) + 1
        else:
            assert sides == tcp_pattern and dport == corpus.LAYER_TCP_DPORT
            tcp_count += 1
    assert tcp_count == 5
    assert http_by_port == {corpus.LAYER_HTTP_DPORT: 3, corpus.LAYER_HTTP_DPORT_ALT: 2}


def test_layers_rejects_too_few_packets(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="packet count"):
        corpus.generate_layers(0, 10, 4, tmp_path / "x.pcap", match=True)


def test_gen_layers_entry_writes_both_variants(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    m = corpus.load(mpath)
    pairs = corpus.gen_layers_entry(mpath, 0, 1000, 8, "x", m)
    assert [(e["label"], o) for e, o in pairs] == [
        ("x-match", "generated"),
        ("x-nomatch", "generated"),
    ]
    match, nomatch = (e for e, _ in pairs)
    assert match["generator"]["trigger_counts"] == dict.fromkeys(corpus.LAYER_NAMES, 10)
    assert nomatch["generator"]["trigger_counts"] == dict.fromkeys(corpus.LAYER_NAMES, 0)
    gt = truth.load(tmp_path / "data" / "x-match.truth.json")
    assert len(gt.attacks) == 50 and gt.pcap_sha256 == match["sha256"]
    assert truth.load(tmp_path / "data" / "x-nomatch.truth.json").attacks == ()
    assert validate.manifest_errors(corpus.load(mpath)) == []
    # A re-run with the same parameters is unchanged, like gen_entry.
    m = corpus.load(mpath)
    assert all(o == "unchanged" for _, o in corpus.gen_layers_entry(mpath, 0, 1000, 8, "x", m))


def test_gen_layers_entry_refuses_a_label_it_does_not_own(tmp_path: Path) -> None:
    mpath = tmp_path / "manifest.yaml"
    corpus.save(mpath, manifest(entry(label="x-match")))
    with pytest.raises(ValueError, match="x-match"):
        corpus.gen_layers_entry(mpath, 0, 500, 4, "x", corpus.load(mpath))


def test_cli_gen_layers(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    mpath = tmp_path / "manifest.yaml"
    rc = main(
        [
            "corpus",
            "gen",
            "c-layers",
            "--seed",
            "0",
            "--packets",
            "500",
            "--flows",
            "4",
            "--manifest",
            str(mpath),
        ]
    )
    assert rc == EXIT_OK
    printed = capsys.readouterr().out
    assert "data/c-layers-match.pcap" in printed and "data/c-layers-nomatch.pcap" in printed
    assert "l2-eth 5" in printed and "l7-http 5" in printed
    assert "l2-eth 0" in printed
    assert validate.manifest_errors(corpus.load(mpath)) == []


def test_cli_gen_layers_rejects_data_in_syn(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["corpus", "gen", "c-layers", "--data-in-syn", "1"])
    assert rc == EXIT_USAGE
    assert "--data-in-syn" in capsys.readouterr().err
    rc = main(["corpus", "gen", "c-layers", "--description", "x"])
    assert rc == EXIT_USAGE
    assert "--description" in capsys.readouterr().err
