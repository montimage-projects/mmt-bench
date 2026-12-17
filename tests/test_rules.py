"""``mbench rules classify`` (#80): the rule classification and the P2 rule sets.

The classification is generated from the image's ``rule_info`` over the
extracted, provenance-checked rules, each rule's class derived from its
XML beside the ``.so`` (``temporal`` on a ``delay_max`` above zero,
``embedded-state`` on mutable cross-packet state, ``single`` otherwise,
unknown without XML); the P2 defs are generated from the classification —
layer sets, the class sets, the nested N-sweep (Sainte-Laguë over one
global priority order) and a per-rule set per ``.so``. These tests pin
the document shape, the sweep's nesting and proportionality, the subset
staging and its provenance check, and ``--check``'s drift detection —
a ``RecordingDocker`` stands in for the image so no daemon runs.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
import yaml
from campaignfiles import campaign_doc, layout, write_provenance
from fakeadapter import FakeAdapter
from test_mmt_probe import RecordingDocker

from mbench import adapters, matrix, provenance, rules, validate
from mbench.adapters.base import ImageRef, InvalidValue, Ruleset
from mbench.adapters.mmt_probe import MmtProbeAdapter


@pytest.fixture
def fake_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    """Register FakeAdapter as the ``fake`` tool for campaign validation."""
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)


DIGEST = "sha256:" + "ab" * 32
REF = f"example.invalid/probe@{DIGEST}"

#: The synthetic listing: 10 rules across the five layers and the three
#: classes — rule 4's ``events_count`` is 2 while its class is ``single``
#: (the FSM-slot count the review's F1 proved is not the class signal) —
#: plus one builtin with no ``.so`` and no XML (9: class unknown).
LISTING = [
    # (id, type, events, protocols, description, has a .so, XML class)
    (1, "attack", 2, ["ip", "tcp"], "ssh brute force", True, "temporal"),
    (2, "attack", 1, ["ip", "udp"], "udp flood", True, "single"),
    (3, "attack", 2, ["arp"], "arp conflict", True, "temporal"),
    (4, "evasion", 2, ["http"], "http evasion", True, "single"),
    (5, "attack", 3, ["dicom"], "dicom pdu", True, "embedded-state"),
    (6, "attack", 2, ["ngap"], "5g ngap dos", True, "temporal"),
    (7, "attack", 1, ["ip", "tcp"], "tcp anomaly", True, "single"),
    (8, "evasion", 2, ["ip", "icmp"], "icmp tunnel", True, "embedded-state"),
    (9, "attack", 4, ["ip", "tcp"], "builtin implant answer", False, None),
    (10, "attack", 5, ["arp"], "arp storm", True, "temporal"),
]

LAYERS_OF = {
    1: "L4",
    2: "L4",
    3: "L2/3",
    4: "L7-web",
    5: "L7-dicom",
    6: "L7-5g",
    7: "L4",
    8: "L4",
    9: "L4",
    10: "L2/3",
}


def _rule_info_text(listing: Sequence[tuple[Any, ...]] = LISTING) -> str:
    """The ``rule_info`` output for ``listing``, in the real format."""
    out = ['INFO_SEC: update "input.max_message_size" from 3000 to 32824']
    out.append(f"Found {len(listing)} rules.")
    for n, (rid, rtype, events, protos, desc, _, _cls) in enumerate(listing, start=1):
        variables = ", ".join(f"{p}.field (1.{i})" for i, p in enumerate(protos, start=1))
        out.append(
            f"{n} - Rule id: {rid}\n"
            f"\t- type            : {rtype}\n"
            f"\t- events_count    : {events}\n"
            f"\t- variables_count : {len(protos)}\n"
            f"\t- variables       : {variables}\n"
            f"\t- description     : {desc}\n"
            f"\t- if_satisfied    : (nil)\n"
            f"\t- version         : 1.2.22 (129ce57 - 2026-12-4 22:43:39), "
            "dpi version 1.10.3 (6a0afb46)"
        )
    return "\n".join(out) + "\n"


class _Docker(RecordingDocker):
    def __init__(self, listing: Sequence[tuple[Any, ...]] = LISTING) -> None:
        super().__init__()
        self.rule_info_text = _rule_info_text(listing)


def _adapter(docker: RecordingDocker | None = None) -> MmtProbeAdapter:
    return MmtProbeAdapter(REF, docker=docker or _Docker())


def _rule_xml(cls: str) -> str:
    """A rule's XML that :func:`mmt_probe.rule_xml_class` classifies as ``cls``."""
    delay = 10 if cls == "temporal" else 0
    embedded = ""
    if cls == "embedded-state":
        embedded = (
            "<embedded_functions><![CDATA[\n"
            "static int counter;\n"
            "void on_load(void) { counter = 0; }\n"
            "int verdict(void) { counter = counter + 1; return counter > 0; }\n"
            "]]></embedded_functions>\n"
        )
    return (
        '<?xml version="1.0"?>\n<beginning>\n'
        f"{embedded}"
        f'<property value="THEN" delay_units="s" delay_min="0" delay_max="{delay}">\n'
        '  <event event_id="1"/>\n</property>\n</beginning>\n'
    )


def _rules_dir(tmp_path: Path, listing: Sequence[tuple[Any, ...]] = LISTING) -> Path:
    """The extracted set for ``listing``: one ``<id>.r<id>.so`` plus the
    rule's ``<id>.r<id>.xml`` source per rule with a ``.so`` — and the
    extraction's ``PROVENANCE.json`` recording both."""
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    for rid, _, _, _, _, has_file, cls in listing:
        if has_file:
            (rules_dir / f"{rid}.r{rid}.so").write_bytes(b"\x7fELF fake rule " + str(rid).encode())
            if cls is not None:
                (rules_dir / f"{rid}.r{rid}.xml").write_text(_rule_xml(cls), encoding="utf-8")
    write_provenance(rules_dir, DIGEST)
    return rules_dir


def _classify(
    tmp_path: Path,
    listing: Sequence[tuple[Any, ...]] = LISTING,
    *,
    check: bool = False,
    overrides_path: Path | None = None,
) -> tuple[rules.Outcome, Path, Path]:
    output = tmp_path / "out" / rules.CLASSIFICATION_BASENAME
    defs_dir = tmp_path / "out" / "defs"
    outcome = rules.classify(
        _adapter(_Docker(listing)),
        _rules_dir(tmp_path, listing),
        output,
        defs_dir,
        check=check,
        overrides_path=overrides_path,
    )
    return outcome, output, defs_dir


def _load(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _def(path: Path) -> dict[str, Any]:
    doc: dict[str, Any] = _load(path)
    assert doc["kind"] == "ruleset"
    return doc


# --- the classification document ------------------------------------------------


def test_the_classification_document(tmp_path: Path) -> None:
    _, output, _ = _classify(tmp_path)
    doc = _load(output)
    assert doc["schema_version"] == 1
    assert doc["kind"] == "rule-classification"
    assert doc["image"]["id"] == DIGEST
    assert doc["image"]["security_commit"] == "0" * 40
    assert doc["ruleset_sha256"] == Ruleset("mmt-security", _rules_dir(tmp_path)).sha256()
    assert doc["counts"] == {
        "rules": 10,
        "staged": 9,
        "by_layer": {"L2/3": 2, "L4": 5, "L7-web": 1, "L7-dicom": 1, "L7-5g": 1},
        "by_class": {"single": 3, "temporal": 4, "embedded-state": 2, "unknown": 1},
    }
    entries = {r["id"]: r for r in doc["rules"]}
    assert list(entries) == sorted(entries)
    assert entries[1]["file"] == "1.r1.so"
    assert entries[1]["events"] == 2 and entries[1]["class"] == "temporal"
    assert entries[1]["stateful"] is True and entries[1]["delay_max"] == 10
    # events_count is not the class signal: rule 4 counts 2 FSM slots and
    # its XML's delay_max of 0 still makes it single (review F1).
    assert entries[4]["events"] == 2 and entries[4]["class"] == "single"
    assert entries[4]["stateful"] is False
    assert entries[5]["class"] == "embedded-state" and entries[5]["delay_max"] == 0
    assert entries[5]["stateful"] is True
    # the builtin: no .so, no XML — unknown, never guessed
    assert entries[9]["file"] is None and entries[9]["class"] is None
    assert entries[9]["stateful"] is None and entries[9]["delay_max"] is None
    rules_dir = _rules_dir(tmp_path)
    assert doc["xml_sha256"] == {
        f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(rules_dir.glob("*.xml"))
    }


def test_a_re_run_is_byte_identical(tmp_path: Path) -> None:
    _classify(tmp_path)
    first = {p: p.read_bytes() for p in sorted((tmp_path / "out").rglob("*.yaml"))}
    _classify(tmp_path)
    second = {p: p.read_bytes() for p in sorted((tmp_path / "out").rglob("*.yaml"))}
    assert first == second and len(first) > 10


def test_an_orphan_so_is_reported(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    (rules_dir / "99.orphan.so").write_bytes(b"\x7fELF stray")
    write_provenance(rules_dir, DIGEST)
    outcome, _, _ = _classify(tmp_path)
    assert outcome.orphans == ("99.orphan.so",)


def test_provenance_gate_refuses_a_stale_extraction(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    (rules_dir / "1.r1.so").write_bytes(b"tampered")
    with pytest.raises(provenance.ProvenanceError, match="differ"):
        rules.classify(_adapter(), rules_dir, tmp_path / "o.yaml", tmp_path / "defs")


def test_rules_from_another_image_are_refused(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    write_provenance(rules_dir, "sha256:" + "cd" * 32, image="mmt-bench/mmt-probe:older")
    with pytest.raises(provenance.ProvenanceError, match="not the image under test"):
        rules.classify(_adapter(), rules_dir, tmp_path / "o.yaml", tmp_path / "defs")


# --- the generated defs ----------------------------------------------------------


def test_the_layer_sets(tmp_path: Path) -> None:
    _, _, defs_dir = _classify(tmp_path)
    for layer, slug in rules.LAYER_SETS:
        doc = _def(defs_dir / f"{slug}.yaml")
        assert doc["rules"] == str(tmp_path / "rules")
        expected = {
            f"{rid}.r{rid}.so" for rid, lay in LAYERS_OF.items() if lay == layer and rid != 9
        }
        assert set(doc["rule_files"]) == expected
        assert doc["provenance"]["expect_rules"] == len(expected)
        assert doc["provenance"]["from_image"] is True


def test_the_class_sets(tmp_path: Path) -> None:
    _, _, defs_dir = _classify(tmp_path)
    assert set(_def(defs_dir / "r-single.yaml")["rule_files"]) == {
        "2.r2.so",
        "4.r4.so",
        "7.r7.so",
    }
    temporal = _def(defs_dir / "r-temporal.yaml")
    assert set(temporal["rule_files"]) == {"1.r1.so", "3.r3.so", "6.r6.so", "10.r10.so"}
    assert "allow_empty" not in temporal
    embedded = _def(defs_dir / "r-embedded-state.yaml")
    assert set(embedded["rule_files"]) == {"5.r5.so", "8.r8.so"}


def test_an_empty_single_set_is_allow_empty(tmp_path: Path) -> None:
    no_single = [r for r in LISTING if r[6] != "single"]
    _, _, defs_dir = _classify(tmp_path, no_single)
    doc = _def(defs_dir / "r-single.yaml")
    assert doc["rule_files"] == []
    assert doc["allow_empty"] is True
    assert doc["provenance"]["expect_rules"] == 0


def test_an_override_reclasses_the_rule(tmp_path: Path) -> None:
    overrides = tmp_path / "overrides.yaml"
    overrides.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "kind": "rule-class-overrides",
                "tool": "mmt-probe",
                "overrides": [
                    {"id": 4, "class": "temporal", "reason": "the XML's bound lies"},
                ],
            }
        ),
        encoding="utf-8",
    )
    _, output, defs_dir = _classify(tmp_path, overrides_path=overrides)
    entries = {r["id"]: r for r in _load(output)["rules"]}
    assert entries[4]["class"] == "temporal" and entries[4]["stateful"] is True
    assert "4.r4.so" in _def(defs_dir / "r-temporal.yaml")["rule_files"]


def test_a_bad_override_is_a_classify_error(tmp_path: Path) -> None:
    overrides = tmp_path / "overrides.yaml"
    overrides.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "kind": "rule-class-overrides",
                "tool": "mmt-probe",
                "overrides": [{"id": 4, "class": "sometimes"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(rules.ClassifyError, match="entry 1"):
        _classify(tmp_path, overrides_path=overrides)


def _write_overrides(path: Path, *ids: int) -> Path:
    """A well-formed overrides file naming ``ids`` (each ``single``)."""
    path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "kind": "rule-class-overrides",
                "tool": "mmt-probe",
                "overrides": [
                    {"id": rid, "class": "single", "reason": "the detector's call was wrong"}
                    for rid in ids
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_a_stale_override_id_fails_classify(tmp_path: Path) -> None:
    # A well-formed entry whose id no classified rule carries is stale —
    # the reviewed file promises it fails, never silently drops.
    overrides = _write_overrides(tmp_path / "overrides.yaml", 999)
    with pytest.raises(rules.ClassifyError, match="999"):
        _classify(tmp_path, overrides_path=overrides)


def test_a_stale_override_id_fails_check(tmp_path: Path) -> None:
    _classify(tmp_path)
    overrides = _write_overrides(tmp_path / "overrides.yaml", 998, 999)
    with pytest.raises(rules.ClassifyError, match="998, 999"):
        _classify(tmp_path, check=True, overrides_path=overrides)


def test_an_override_on_a_classified_id_still_applies(tmp_path: Path) -> None:
    # Rule 8 is embedded-state by its XML; a valid override reclasses it.
    overrides = _write_overrides(tmp_path / "overrides.yaml", 8)
    _, output, _ = _classify(tmp_path, overrides_path=overrides)
    entries = {r["id"]: r for r in _load(output)["rules"]}
    assert entries[8]["class"] == "single" and entries[8]["stateful"] is False


def test_validate_flags_a_stale_override_id_beside_the_classification(
    tmp_path: Path,
) -> None:
    _, output, _ = _classify(tmp_path)
    overrides = _write_overrides(output.parent / rules.OVERRIDES_BASENAME, 4, 999)
    report = validate.validate_file(overrides)
    assert report.errors == ["overrides[1].id: stale 999 — not in the classification"]


def test_validate_flags_a_stale_id_on_a_kind_detected_file(tmp_path: Path) -> None:
    # No .class-overrides.yaml name: kind detection still finds the dir's
    # only classification for the staleness check.
    _, output, _ = _classify(tmp_path)
    overrides = _write_overrides(output.parent / "list.yaml", 999)
    report = validate.validate_file(overrides)
    assert report.kind == "rule class overrides"
    assert not report.ok and any("999" in e for e in report.errors)


def test_validate_accepts_a_valid_override_beside_the_classification(
    tmp_path: Path,
) -> None:
    _, output, _ = _classify(tmp_path)
    overrides = _write_overrides(output.parent / rules.OVERRIDES_BASENAME, 4, 9)
    report = validate.validate_file(overrides)
    assert report.ok, report.errors


def test_validate_overrides_without_a_classification_skips_staleness(
    tmp_path: Path,
) -> None:
    # An overrides file with no classification beside it gets shape
    # checks only — there is no inventory to prove staleness against.
    overrides = _write_overrides(tmp_path / "x.class-overrides.yaml", 999)
    report = validate.validate_file(overrides)
    assert report.ok, report.errors


def test_the_staged_xml_must_match_the_extraction(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    (rules_dir / "2.r2.xml").write_text(_rule_xml("temporal"), encoding="utf-8")
    with pytest.raises(provenance.ProvenanceError, match="rule XML differs"):
        rules.classify(_adapter(), rules_dir, tmp_path / "o.yaml", tmp_path / "defs")


def test_unrecorded_xml_is_refused(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    record = json.loads((rules_dir / "PROVENANCE.json").read_text(encoding="utf-8"))
    del record["xml_files"]  # an extraction that predates xml_files
    (rules_dir / "PROVENANCE.json").write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(provenance.ProvenanceError, match="records none"):
        rules.classify(_adapter(), rules_dir, tmp_path / "o.yaml", tmp_path / "defs")


def test_a_ruleset_hash_covers_only_the_so(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    before = Ruleset("mmt-security", rules_dir).sha256()
    (rules_dir / "1.r1.xml").write_text(_rule_xml("embedded-state"), encoding="utf-8")
    assert Ruleset("mmt-security", rules_dir).sha256() == before


def test_the_n_sweep_nests(tmp_path: Path) -> None:
    _, _, defs_dir = _classify(tmp_path)
    sets = [set(_def(defs_dir / f"r-{n}.yaml")["rule_files"]) for n in rules.SWEEP_SIZES]
    for n, sel in zip(rules.SWEEP_SIZES, sets, strict=True):
        assert len(sel) == min(n, 9)
    assert all(sets[i] <= sets[i + 1] for i in range(len(sets) - 1))


def test_each_sweep_point_keeps_layer_proportion_within_one(tmp_path: Path) -> None:
    _, _, defs_dir = _classify(tmp_path)
    staged = [r for r in LISTING if r[5]]  # the rules with a .so
    total = len(staged)
    layer_of = {f"{r[0]}.r{r[0]}.so": LAYERS_OF[r[0]] for r in staged}
    totals = {
        layer: sum(1 for r in staged if LAYERS_OF[r[0]] == layer) for layer, _ in rules.LAYER_SETS
    }
    for n in rules.SWEEP_SIZES:
        sel = _def(defs_dir / f"r-{n}.yaml")["rule_files"]
        take = min(n, total)
        for layer, expected_share in totals.items():
            have = sum(1 for f in sel if layer_of[f] == layer)
            exact = take * expected_share / total
            assert abs(have - exact) <= 1, f"r-{n} {layer}: {have} vs {exact:.2f}"


def test_every_staged_rule_gets_a_per_rule_set(tmp_path: Path) -> None:
    _, _, defs_dir = _classify(tmp_path)
    per_rule = {p.name for p in (defs_dir / "rules").glob("r-rule-*.yaml")}
    assert per_rule == {f"r-rule-{r[0]}.yaml" for r in LISTING if r[5]}
    # Rule 9 is builtin — no .so, no per-rule set.
    assert "r-rule-9.yaml" not in per_rule
    one = _def(defs_dir / "rules" / "r-rule-2.yaml")
    assert one["rule_files"] == ["2.r2.so"]
    assert one["security"]["enable"] is True


def test_sweep_order_is_deterministic_and_proportional() -> None:
    staged = [
        {"id": r[0], "file": f"{r[0]}.x.so", "layer": LAYERS_OF[r[0]], "class": r[6]}
        for r in LISTING
        if r[5]
    ]
    first = [r["id"] for r in rules.sweep_order(staged)]
    assert first == [r["id"] for r in rules.sweep_order(staged)]
    # The largest layer (L4, 4 of 9) leads; the smallest come after it.
    assert first[0] == 1
    assert len(first) == 9


# --- subset staging and provenance ------------------------------------------------


def test_prepare_stages_only_the_subset(tmp_path: Path) -> None:
    adapter = _adapter()
    rules_dir = _rules_dir(tmp_path)
    workdir = tmp_path / "work"
    subset = Ruleset("sub", rules_dir, rule_files=("1.r1.so", "3.r3.so"))
    adapter.prepare(subset, "recommended", workdir)
    assert sorted(p.name for p in (workdir / "mmt-rules").iterdir()) == [
        "1.r1.so",
        "3.r3.so",
    ]


def test_a_subset_passes_provenance(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    subset = Ruleset("sub", rules_dir, rule_files=("1.r1.so", "3.r3.so"))
    record = provenance.check(subset, ImageRef("img", DIGEST))
    assert record["from_image"] is True
    assert record["digest"] == subset.sha256()


def test_a_subset_naming_an_absent_file_is_refused(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    # "42.missing.so" is not under the dir: the extraction stays verified
    # whole, then the subset-membership check names it.
    subset = Ruleset("sub", rules_dir, rule_files=("1.r1.so", "42.missing.so"))
    with pytest.raises(provenance.ProvenanceError, match="not in the extraction"):
        provenance.check(subset, ImageRef("img", DIGEST))


def test_a_subset_fails_when_the_extraction_drifted(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    subset = Ruleset("sub", rules_dir, rule_files=("1.r1.so",))
    # A .so the subset does not name changed: the extraction no longer
    # matches its PROVENANCE.json, so even this subset is refused.
    (rules_dir / "2.r2.so").write_bytes(b"tampered")
    with pytest.raises(provenance.ProvenanceError, match="differ"):
        provenance.check(subset, ImageRef("img", DIGEST))


def test_rule_files_on_a_single_file_set_is_an_error(tmp_path: Path) -> None:
    one = tmp_path / "one.so"
    one.write_bytes(b"x")
    adapter = _adapter()
    # from_image=False skips the provenance/digest path, so prepare reaches
    # the staging guard that names the def bug.
    bad = Ruleset("bad", one, security=False, from_image=False, rule_files=("one.so",))
    with pytest.raises(InvalidValue, match="rule_files"):
        adapter.prepare(bad, "recommended", tmp_path / "w")


def test_staging_a_missing_subset_file_fails(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    adapter = _adapter()
    # from_image=False skips provenance, reaching the staging-level guard.
    subset = Ruleset(
        "sub", rules_dir, security=False, from_image=False, rule_files=("1.r1.so", "gone.so")
    )
    with pytest.raises(FileNotFoundError, match=r"gone\.so"):
        adapter.prepare(subset, "recommended", tmp_path / "w")


def test_prepare_refuses_a_missing_subset_file_via_provenance(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    adapter = _adapter()
    subset = Ruleset("sub", rules_dir, rule_files=("1.r1.so", "gone.so"))
    with pytest.raises(provenance.ProvenanceError, match=r"gone\.so"):
        adapter.prepare(subset, "recommended", tmp_path / "w")


# --- --check ---------------------------------------------------------------------


def test_check_passes_on_committed_files(tmp_path: Path) -> None:
    _classify(tmp_path)
    outcome, _, _ = _classify(tmp_path, check=True)
    assert outcome.diffs == ()


def test_check_fails_on_a_tampered_def(tmp_path: Path) -> None:
    _, _, defs_dir = _classify(tmp_path)
    target = defs_dir / "r-l4.yaml"
    target.write_text(target.read_text(encoding="utf-8") + "# tampered\n", encoding="utf-8")
    outcome, _, _ = _classify(tmp_path, check=True)
    assert any("r-l4.yaml" in diff for diff in outcome.diffs)


def test_check_fails_on_a_tampered_classification(tmp_path: Path) -> None:
    _, output, _ = _classify(tmp_path)
    doc = _load(output)
    doc["counts"]["rules"] = 99
    output.write_text(yaml.safe_dump(doc), encoding="utf-8")
    outcome, _, _ = _classify(tmp_path, check=True)
    assert any("counts" in diff for diff in outcome.diffs)


def test_check_ignores_image_id_drift(tmp_path: Path) -> None:
    _, output, _ = _classify(tmp_path)
    doc = _load(output)
    doc["image"]["id"] = "sha256:" + "ff" * 32  # a rebuilt image's id
    output.write_text(yaml.safe_dump(doc), encoding="utf-8")
    outcome, _, _ = _classify(tmp_path, check=True)
    assert outcome.diffs == ()


def test_check_ignores_ruleset_sha256_drift(tmp_path: Path) -> None:
    # The .so are per-arch: another host's build legitimately hashes
    # differently — the field is informational, not rule content (review F2).
    _, output, _ = _classify(tmp_path)
    doc = _load(output)
    doc["ruleset_sha256"] = "ee" * 32
    output.write_text(yaml.safe_dump(doc), encoding="utf-8")
    outcome, _, _ = _classify(tmp_path, check=True)
    assert outcome.diffs == ()


def test_check_fails_on_xml_drift(tmp_path: Path) -> None:
    # The XML digests are rule content: a different rules/ tree fails.
    _, output, _ = _classify(tmp_path)
    doc = _load(output)
    doc["xml_sha256"]["2.r2.xml"] = "ee" * 32
    output.write_text(yaml.safe_dump(doc), encoding="utf-8")
    outcome, _, _ = _classify(tmp_path, check=True)
    assert any("xml_sha256" in diff for diff in outcome.diffs)


def test_check_fails_on_a_class_change(tmp_path: Path) -> None:
    _, output, _ = _classify(tmp_path)
    doc = _load(output)
    doc["rules"][0]["class"] = "single"
    output.write_text(yaml.safe_dump(doc), encoding="utf-8")
    outcome, _, _ = _classify(tmp_path, check=True)
    assert any("rules" in diff for diff in outcome.diffs)


def test_check_reports_a_missing_and_a_stale_file(tmp_path: Path) -> None:
    _, _o, defs_dir = _classify(tmp_path)
    (defs_dir / "r-l4.yaml").unlink()
    stale = defs_dir / "r-999.yaml"
    stale.write_text(rules._GENERATED + "old\n", encoding="utf-8")
    hand_made = defs_dir / "hand.yaml"
    hand_made.write_text("# not generated\nkind: ruleset\n", encoding="utf-8")
    outcome, _, _ = _classify(tmp_path, check=True)
    text = "\n".join(outcome.diffs)
    assert "r-l4.yaml: missing" in text
    assert "stale" in text and "r-999.yaml" in text
    assert "hand.yaml" not in text


# --- the def schema and campaign resolution ---------------------------------------


def test_the_schema_accepts_rule_files_and_rejects_paths() -> None:
    good = {
        "schema_version": 1,
        "kind": "ruleset",
        "tool": "mmt-probe",
        "rules": "local/rulesets/mmt-security",
        "rule_files": ["1.a.so", "2.b.so"],
        "security": {"enable": True},
    }
    assert validate.ruleset_errors(good) == []
    for bad in (["sub/x.so"], ["x.so", "x.so"], ["x.txt"], "1.a.so"):
        doc = {**good, "rule_files": bad}
        assert validate.ruleset_errors(doc), bad


def test_a_classification_file_is_not_a_ruleset_def(tmp_path: Path) -> None:
    _, output, _ = _classify(tmp_path)
    data = _load(output)
    assert not validate.is_ruleset(output, data)


def test_the_classification_and_overrides_validate(tmp_path: Path) -> None:
    _, output, _ = _classify(tmp_path)
    report = validate.validate_file(output)
    assert report.kind == "rule classification" and report.ok, report.errors
    overrides = tmp_path / "x.class-overrides.yaml"
    overrides.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "kind": "rule-class-overrides",
                "tool": "mmt-probe",
                "overrides": [{"id": 4, "class": "temporal", "reason": "the XML's bound lies"}],
            }
        ),
        encoding="utf-8",
    )
    report = validate.validate_file(overrides)
    assert report.kind == "rule class overrides" and report.ok, report.errors
    doc = _load(overrides)
    doc["overrides"].append({"id": 4, "class": "single", "reason": "again"})
    overrides.write_text(yaml.safe_dump(doc), encoding="utf-8")
    report = validate.validate_file(overrides)
    assert not report.ok and any("duplicate" in e for e in report.errors)


def test_the_committed_overrides_file_loads_and_validates() -> None:
    path = Path("rulesets") / rules.OVERRIDES_BASENAME
    assert rules.load_overrides(path) == {}
    report = validate.validate_file(path)
    assert report.ok, report.errors


def _layout_with_def(
    tmp_path: Path, ident: str, def_doc: dict[str, Any], def_dir: str = "p2"
) -> dict[str, Any]:
    """A mini layout whose campaign names ``ident``, with ``def_doc`` written
    under ``rulesets/<def_dir>/<ident>.yaml``. The campaign's ``tools`` is the
    def's own tool (#89): a def scopes its ruleset to that adapter, so naming
    another would produce no cells."""
    parts = layout(
        tmp_path,
        campaign_doc(
            [{"label": "x"}],
            rulesets=[ident],
            tools=[def_doc.get("tool", "mmt-probe")],
        ),
    )
    root = parts["root"]
    (root / "rulesets" / f"{ident}.so").unlink()  # layout's auto fixture
    rules_dir = root / "local" / "rulesets" / "mmt-security"
    rules_dir.mkdir(parents=True)
    defs = root / "rulesets" / def_dir
    defs.mkdir(parents=True, exist_ok=True)
    (defs / f"{ident}.yaml").write_text(yaml.safe_dump(def_doc), encoding="utf-8")
    return parts


def test_a_bare_id_resolves_a_def_in_a_rulesets_subdir(tmp_path: Path, fake_tool: None) -> None:
    parts = _layout_with_def(
        tmp_path,
        "r-5",
        {
            "schema_version": 1,
            "kind": "ruleset",
            "tool": "mmt-probe",
            "rules": "local/rulesets/mmt-security",
            "rule_files": ["1.a.so"],
            "security": {"enable": True},
        },
    )
    (parts["root"] / "local/rulesets/mmt-security/1.a.so").write_bytes(b"one")
    loaded = matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])
    (ruleset,) = {cell.ruleset for cell in loaded.cells}
    assert isinstance(ruleset, Ruleset)
    assert ruleset.id == "r-5"
    assert ruleset.rule_files == ("1.a.so",)


def test_an_ambiguous_bare_id_is_refused(tmp_path: Path, fake_tool: None) -> None:
    doc = {
        "schema_version": 1,
        "kind": "ruleset",
        "tool": "mmt-probe",
        "rules": "local/rulesets/mmt-security",
        "rule_files": [],
        "allow_empty": True,
        "security": {"enable": True},
    }
    parts = _layout_with_def(tmp_path, "r-5", doc, def_dir="p2")
    second = parts["root"] / "rulesets" / "deep"
    second.mkdir(parents=True)
    (second / "r-5.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    with pytest.raises(matrix.CampaignError, match="ambiguous"):
        matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])


def test_rule_files_missing_under_the_rules_dir_is_refused(tmp_path: Path, fake_tool: None) -> None:
    parts = _layout_with_def(
        tmp_path,
        "sub",
        {
            "schema_version": 1,
            "kind": "ruleset",
            "tool": "mmt-probe",
            "rules": "local/rulesets/mmt-security",
            "rule_files": ["nope.so"],
            "security": {"enable": True},
        },
    )
    with pytest.raises(matrix.CampaignError, match=r"nope\.so"):
        matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])


def test_expect_rules_counts_the_subset(tmp_path: Path, fake_tool: None) -> None:
    doc: dict[str, Any] = {
        "schema_version": 1,
        "kind": "ruleset",
        "tool": "mmt-probe",
        "rules": "local/rulesets/mmt-security",
        "rule_files": ["a.so", "b.so"],
        "security": {"enable": True},
        "provenance": {"expect_rules": 3},
    }
    parts = _layout_with_def(tmp_path, "sub", doc)
    rules_dir = parts["root"] / "local" / "rulesets" / "mmt-security"
    for name in ("a.so", "b.so", "c.so"):
        (rules_dir / name).write_bytes(name.encode())
    with pytest.raises(matrix.CampaignError, match="lists 2"):
        matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])
    doc["provenance"]["expect_rules"] = 2
    (parts["root"] / "rulesets" / "p2" / "sub.yaml").write_text(
        yaml.safe_dump(doc), encoding="utf-8"
    )
    loaded = matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])
    (ruleset,) = {cell.ruleset for cell in loaded.cells}
    assert isinstance(ruleset, Ruleset)
    assert ruleset.rule_files == ("a.so", "b.so")


# --- the CLI surface ---------------------------------------------------------------


@pytest.fixture
def fake_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    """The CLI's adapter answers with the synthetic listing, no daemon."""
    from mbench.adapters import mmt_probe

    monkeypatch.setattr(
        mmt_probe,
        "MmtProbeAdapter",
        lambda image: MmtProbeAdapter(image, docker=_Docker()),
    )


def test_rules_classify_cli_writes_and_checks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fake_docker: None
) -> None:
    from mbench import cli

    rules_dir = _rules_dir(tmp_path)
    output = tmp_path / "o" / "c.yaml"
    defs_dir = tmp_path / "o" / "defs"
    argv = [
        "rules",
        "classify",
        "--rules-dir",
        str(rules_dir),
        "--image",
        REF,
        "-o",
        str(output),
        "--defs-dir",
        str(defs_dir),
    ]
    assert cli.main(argv) == 0
    out = capsys.readouterr().out
    assert "10 rules" in out and "9 staged" in out
    assert cli.main([*argv, "--check"]) == 0
    (defs_dir / "r-l4.yaml").write_text("tampered\n", encoding="utf-8")
    assert cli.main([*argv, "--check"]) == cli.EXIT_INVALID


def test_rules_classify_cli_reports_a_stale_extraction(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fake_docker: None
) -> None:
    from mbench import cli

    rules_dir = _rules_dir(tmp_path)
    (rules_dir / "1.r1.so").write_bytes(b"changed after extraction")
    status = cli.main(
        [
            "rules",
            "classify",
            "--rules-dir",
            str(rules_dir),
            "--image",
            REF,
            "-o",
            str(tmp_path / "o.yaml"),
        ]
    )
    assert status == cli.EXIT_USAGE
    assert "extraction refused" in capsys.readouterr().err


def test_classify_uses_the_real_rule_inventory(tmp_path: Path) -> None:
    # End to end through the adapter: the fake docker answers `rule_info`
    # with the synthetic listing, like the real image's own output.
    docker = _Docker()
    rules_dir = _rules_dir(tmp_path)
    output = tmp_path / "o.yaml"
    outcome = rules.classify(_adapter(docker), rules_dir, output, tmp_path / "defs")
    assert output.is_file()
    assert any("rule_info" in c for c in docker.calls), "rule_info never ran"
    assert outcome.counts["staged"] == 9


def test_a_non_numeric_rule_id_is_an_error(tmp_path: Path) -> None:
    listing = [("x", "attack", 2, ["ip"], "bad id", False, None)]
    with pytest.raises(rules.ClassifyError, match="not numeric"):
        _classify(tmp_path, listing)


def test_no_provenance_file_is_refused(tmp_path: Path) -> None:
    rules_dir = _rules_dir(tmp_path)
    (rules_dir / "PROVENANCE.json").unlink()
    with pytest.raises(provenance.ProvenanceError, match="PROVENANCE"):
        rules.classify(_adapter(), rules_dir, tmp_path / "o.yaml", tmp_path / "defs")
