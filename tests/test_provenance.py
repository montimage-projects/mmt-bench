"""The rule-set provenance check (#66): the staged ``.so`` files must come
from the image under test.

``tools/docker/mmt-probe/extract-rules.sh`` writes ``PROVENANCE.json`` beside
the rules it copies out of an mmt-probe image; ``mbench run`` and ``mbench
sweep`` verify every campaign ruleset against it before the quiet-host pause
and every container. A ruleset that is not extracted opts out with
``from_image: false``, and ``mbench validate`` cross-checks the provenance
block the run record keeps.
"""

from __future__ import annotations

import itertools
import json
import subprocess
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from campaignfiles import campaign_doc, layout, write_provenance
from fakeadapter import FakeAdapter
from sutfixtures import replay
from test_mmt_probe import RecordingDocker

from mbench import adapters, cli, matrix, provenance, runner, sweep, validate
from mbench.adapters.base import ImageRef, Ruleset, tools_record_errors
from mbench.adapters.mmt_probe import MmtProbeAdapter

DIGEST = "sha256:" + "ab" * 32
OTHER = "sha256:" + "cd" * 32
REF = f"example.invalid/probe@{DIGEST}"
CLOCK = datetime(2026, 1, 6, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def fake_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)


def _rules(tmp_path: Path, names: tuple[str, ...] = ("a.so", "b.so")) -> Path:
    rules = tmp_path / "rules"
    rules.mkdir(parents=True, exist_ok=True)
    for name in names:
        (rules / name).write_bytes(b"\x7fELF fake " + name.encode())
    return rules


def _adapter(docker: RecordingDocker | None = None) -> MmtProbeAdapter:
    return MmtProbeAdapter(REF, docker=docker or RecordingDocker())


# --- provenance.check --------------------------------------------------------


def test_the_extracted_set_passes(tmp_path: Path) -> None:
    rules = _rules(tmp_path)
    write_provenance(rules, DIGEST)
    ruleset = Ruleset("rs", rules)
    record = provenance.check(ruleset, ImageRef(REF, DIGEST))
    assert record == {
        "from_image": True,
        "image_id": DIGEST,
        "digest": ruleset.sha256(),
    }


def test_a_ruleset_with_no_provenance_file_is_refused(tmp_path: Path) -> None:
    ruleset = Ruleset("rs", _rules(tmp_path))
    with pytest.raises(provenance.ProvenanceError) as exc:
        provenance.check(ruleset, ImageRef(REF, DIGEST))
    problem = exc.value.problems[0]
    assert "PROVENANCE.json" in problem
    assert DIGEST in problem  # the image is named
    assert "extract-rules.sh" in problem  # and the fix is told


def test_rules_extracted_from_another_image_are_refused(tmp_path: Path) -> None:
    rules = _rules(tmp_path)
    write_provenance(rules, OTHER, image="mmt-bench/mmt-probe:older")
    with pytest.raises(provenance.ProvenanceError) as exc:
        provenance.check(Ruleset("rs", rules), ImageRef(REF, DIGEST))
    problem = exc.value.problems[0]
    assert "mmt-bench/mmt-probe:older" in problem  # where the rules came from
    assert OTHER in problem and DIGEST in problem
    assert "extract-rules.sh" in problem


def test_a_changed_rule_file_is_refused(tmp_path: Path) -> None:
    rules = _rules(tmp_path)
    write_provenance(rules, DIGEST)
    (rules / "a.so").write_bytes(b"changed")
    with pytest.raises(provenance.ProvenanceError, match=r"a\.so changed"):
        provenance.check(Ruleset("rs", rules), ImageRef(REF, DIGEST))


def test_a_dropped_or_added_rule_is_refused(tmp_path: Path) -> None:
    rules = _rules(tmp_path, names=("a.so", "b.so", "c.so"))
    write_provenance(rules, DIGEST)
    (rules / "c.so").unlink()
    with pytest.raises(provenance.ProvenanceError, match=r"c\.so is missing"):
        provenance.check(Ruleset("rs", rules), ImageRef(REF, DIGEST))

    rules = _rules(tmp_path / "other")
    write_provenance(rules, DIGEST)
    (rules / "c.so").write_bytes(b"new")
    with pytest.raises(provenance.ProvenanceError, match=r"c\.so was added"):
        provenance.check(Ruleset("rs", rules), ImageRef(REF, DIGEST))


def test_a_provenance_file_that_cannot_be_read_is_refused(tmp_path: Path) -> None:
    rules = _rules(tmp_path)
    (rules / "PROVENANCE.json").write_text("not json", encoding="utf-8")
    with pytest.raises(provenance.ProvenanceError, match="cannot be read"):
        provenance.check(Ruleset("rs", rules), ImageRef(REF, DIGEST))


def test_a_provenance_file_without_ids_or_digests_is_refused(tmp_path: Path) -> None:
    rules = _rules(tmp_path)
    path = write_provenance(rules, DIGEST)
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["image_id"]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(provenance.ProvenanceError, match="image id"):
        provenance.check(Ruleset("rs", rules), ImageRef(REF, DIGEST))

    data = json.loads(write_provenance(rules, DIGEST).read_text(encoding="utf-8"))
    del data["files"]
    (rules / "PROVENANCE.json").write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(provenance.ProvenanceError, match="per-file digests"):
        provenance.check(Ruleset("rs", rules), ImageRef(REF, DIGEST))


def test_a_single_file_ruleset_checks_its_own_digest(tmp_path: Path) -> None:
    rules = _rules(tmp_path)
    write_provenance(rules, DIGEST)
    single = Ruleset("one", rules / "a.so")
    record = provenance.check(single, ImageRef(REF, DIGEST))
    assert record["digest"] == single.sha256()

    # a file copied beside the extraction but not part of it is refused
    stray = rules / "stray.so"
    stray.write_bytes(b"stray")
    with pytest.raises(provenance.ProvenanceError, match=r"stray\.so is not in"):
        provenance.check(Ruleset("stray", stray), ImageRef(REF, DIGEST))

    (rules / "a.so").write_bytes(b"changed")
    with pytest.raises(provenance.ProvenanceError, match=r"a\.so changed"):
        provenance.check(Ruleset("a", rules / "a.so"), ImageRef(REF, DIGEST))


# --- the adapter's check -------------------------------------------------------


def test_prepare_refuses_a_stale_staging_before_writing(tmp_path: Path) -> None:
    adapter = _adapter()
    ruleset = Ruleset("rs", _rules(tmp_path))  # never extracted: no PROVENANCE.json
    with pytest.raises(provenance.ProvenanceError, match=r"PROVENANCE\.json"):
        adapter.prepare(ruleset, "recommended", tmp_path / "work")
    assert not (tmp_path / "work" / "mmt-probe.conf").exists()


def test_prepare_records_the_verified_block(tmp_path: Path) -> None:
    adapter = _adapter()
    ruleset = Ruleset("rs", _rules(tmp_path))
    write_provenance(ruleset.path, DIGEST)
    workdir = tmp_path / "work"
    adapter.prepare(ruleset, "recommended", workdir)
    record = adapter.tools_record()
    assert record["ruleset"]["provenance"] == {
        "from_image": True,
        "image_id": DIGEST,
        "digest": ruleset.sha256(),
    }
    assert tools_record_errors(record) == []


def test_the_opt_out_needs_no_provenance_file(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    adapter = _adapter()
    r0b = Ruleset("r0b", empty, allow_empty=True, from_image=False)
    adapter.prepare(r0b, "recommended", tmp_path / "work")
    assert adapter.tools_record()["ruleset"]["provenance"] == {"from_image": False}


def test_a_security_off_set_is_not_checked(tmp_path: Path) -> None:
    # "every security-on ruleset" (#66): R0 stages no rules at all, so even
    # a from_image set skips the file check — the record keeps the flag and
    # the image id either way.
    empty = tmp_path / "empty"
    empty.mkdir()
    adapter = _adapter()
    r0 = Ruleset("r0", empty, security=False, allow_empty=True)
    adapter.prepare(r0, "recommended", tmp_path / "work")
    block = adapter.tools_record()["ruleset"]["provenance"]
    assert block["from_image"] is True
    assert block["image_id"] == DIGEST


def test_the_default_hook_never_emits_a_schema_invalid_from_image(
    tmp_path: Path, fake_tool: None
) -> None:
    # The base hook — what a non-mmt adapter (the P5 ones, #14) inherits —
    # cannot verify an image, so it never emits from_image: true: the
    # schema wants the checked image_id and digest beside a true (#68).
    rules = _rules(tmp_path / "rs")
    adapter = FakeAdapter()
    for declared in (True, False):
        block = adapter.check_ruleset_provenance(Ruleset("rs", rules, from_image=declared))
        assert block == {"from_image": False}
    # and the emitted block stays schema-valid inside a tools record.
    record = _fake_run_record(tmp_path)
    embedded = record["sut"]
    embedded["tools"][0]["ruleset"]["provenance"] = adapter.check_ruleset_provenance(
        Ruleset("rs", rules)
    )
    assert validate.sut_errors(embedded) == []


# --- the runner's pre-pass refusal --------------------------------------------


def _probe_campaign(
    tmp_path: Path,
    rules_dir: Path,
    from_image: bool | None = None,
) -> matrix.Campaign:
    item: dict[str, Any] = {"id": "rs", "path": str(rules_dir)}
    if from_image is not None:
        item["from_image"] = from_image
    doc = campaign_doc([{"label": "x"}], tools=["mmt-probe"], rulesets=[item])
    parts = layout(tmp_path, doc)
    return matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])


def _run(
    campaign: matrix.Campaign,
    tmp_path: Path,
    docker: RecordingDocker,
    collect: Callable[[], dict[str, Any]] = replay,
    docker_run: Callable[[Sequence[str]], subprocess.CompletedProcess[bytes]] | None = None,
) -> runner.CampaignOutcome:
    return runner.run_campaign(
        campaign,
        results_dir=tmp_path / "results",
        adapters={"mmt-probe": lambda: _adapter(docker)},
        collect=collect,
        docker_run=docker_run,
        clock=lambda: CLOCK,
        out=lambda line: None,
        err=lambda line: None,
    )


def test_a_run_with_a_stale_staging_is_refused_before_any_container(
    tmp_path: Path,
) -> None:
    # The planted fault: the .so files were never extracted — no
    # PROVENANCE.json at all. The refusal lands before the quiet-host
    # pause, the tmpfs staging and every container; not even the SUT is
    # collected.
    campaign = _probe_campaign(tmp_path, _rules(tmp_path / "rs"))
    docker = RecordingDocker()
    collected: list[bool] = []
    pauses: list[list[str]] = []

    def collect() -> dict[str, Any]:
        collected.append(True)
        return replay()

    def docker_run(argv: Sequence[str]) -> subprocess.CompletedProcess[bytes]:
        pauses.append(list(argv))
        return subprocess.CompletedProcess(list(argv), 0, b"", b"")

    with pytest.raises(provenance.ProvenanceError) as exc:
        _run(campaign, tmp_path, docker, collect=collect, docker_run=docker_run)
    assert "extract-rules.sh" in exc.value.problems[0]
    # Nothing ran: no docker run/spawn (only the image inspects that resolve
    # the adapter's own image), no pause call, no collect, no results dir.
    assert docker.spawned == []
    assert all(call[:2] == ["image", "inspect"] for call in docker.calls)
    assert collected == [] and pauses == []
    assert not (tmp_path / "results").exists()


def test_a_run_with_rules_from_another_image_is_refused(tmp_path: Path) -> None:
    rules = _rules(tmp_path / "rs")
    write_provenance(rules, OTHER, image="mmt-bench/mmt-probe:older")
    campaign = _probe_campaign(tmp_path, rules)
    with pytest.raises(provenance.ProvenanceError) as exc:
        _run(campaign, tmp_path, RecordingDocker())
    problem = exc.value.problems[0]
    assert "mmt-bench/mmt-probe:older" in problem
    assert DIGEST in problem  # the image under test is named


def test_a_matching_staging_runs(tmp_path: Path) -> None:
    rules = _rules(tmp_path / "rs")
    write_provenance(rules, DIGEST)
    campaign = _probe_campaign(tmp_path, rules)
    docker = RecordingDocker()
    outcome = _run(campaign, tmp_path, docker)
    # The gate let the run through: the pass's container was spawned.
    assert docker.spawned
    record = json.loads(outcome.run_files[0].read_text(encoding="utf-8"))
    block = record["sut"]["tools"][0]["ruleset"]["provenance"]
    assert block["from_image"] is True
    assert block["image_id"] == DIGEST
    ruleset = campaign.cells[0].ruleset
    assert isinstance(ruleset, Ruleset)
    assert block["digest"] == ruleset.sha256()
    assert validate.sut_errors(record["sut"]) == []


def test_an_opted_out_campaign_ruleset_skips_the_check(tmp_path: Path) -> None:
    rules = _rules(tmp_path / "rs")  # no PROVENANCE.json — never checked
    campaign = _probe_campaign(tmp_path, rules, from_image=False)
    docker = RecordingDocker()
    outcome = _run(campaign, tmp_path, docker)
    assert docker.spawned  # the run proceeded
    record = json.loads(outcome.run_files[0].read_text(encoding="utf-8"))
    block = record["sut"]["tools"][0]["ruleset"]["provenance"]
    assert block == {"from_image": False}
    assert validate.sut_errors(record["sut"]) == []


def test_a_sweep_is_refused_the_same_way(tmp_path: Path) -> None:
    # mbench sweep delegates to run_campaign: the same refusal lands before
    # the sweep's first measured step (#66), and — like a refused mbench
    # run — the sweep writes nothing: no results dir, no SWEEP summary
    # (#68).
    doc = campaign_doc(
        [{"label": "x"}],
        tools=["mmt-probe"],
        rulesets=[{"id": "rs", "path": str(_rules(tmp_path / "rs"))}],
        threads=[1],
    )
    parts = layout(tmp_path, doc)
    with pytest.raises(provenance.ProvenanceError, match=r"PROVENANCE\.json"):
        sweep.run_sweep(
            parts["campaign_path"],
            param="threads",
            values="1,2",
            manifest_path=parts["manifest"],
            results_dir=tmp_path / "results",
            adapters={"mmt-probe": lambda: _adapter()},
            collect=replay,
            out=lambda line: None,
            err=lambda line: None,
        )
    assert not (tmp_path / "results").exists()


def test_a_refusal_mid_sweep_writes_the_interrupted_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The refusal above is the gate's zero-runs branch. The sibling: a
    # ProvenanceError that lands after a step ran — the staging changed
    # mid-sweep — is an interruption like any other, so the sweep
    # re-raises but still writes SWEEP.json/SWEEP.md over the steps that
    # ran, marked interrupted: true (#68, #70).
    rules = _rules(tmp_path / "rs")
    write_provenance(rules, DIGEST)
    doc = campaign_doc(
        [{"label": "x"}],
        tools=["mmt-probe"],
        rulesets=[{"id": "rs", "path": str(rules)}],
        threads=[1],
    )
    parts = layout(tmp_path, doc)
    docker = RecordingDocker()

    # The staging the first step's gate verified changes before the
    # second run_campaign — a re-extraction mid-sweep.
    real_run_campaign = runner.run_campaign
    calls = itertools.count()

    def tamper(campaign: matrix.Campaign, **kwargs: Any) -> runner.CampaignOutcome:
        if next(calls) == 1:
            (rules / "a.so").write_bytes(b"changed mid-sweep")
        return real_run_campaign(campaign, **kwargs)

    monkeypatch.setattr(runner, "run_campaign", tamper)
    with pytest.raises(provenance.ProvenanceError, match=r"a\.so changed"):
        sweep.run_sweep(
            parts["campaign_path"],
            param="rate",
            search="0:1000",
            # No recorded loss satisfies: the search probes a second value.
            until="loss<0",
            manifest_path=parts["manifest"],
            results_dir=tmp_path / "results",
            adapters={"mmt-probe": lambda: _adapter(docker)},
            collect=replay,
            clock=lambda: CLOCK,
            out=lambda line: None,
            err=lambda line: None,
        )

    directory = tmp_path / "results" / "2026-01-06-test-sweep-rate"
    summary = json.loads((directory / "SWEEP.json").read_text(encoding="utf-8"))
    assert summary["interrupted"] is True
    assert summary["result"] is None
    # The one step that ran is a complete result — its run file is listed
    # in the step and on disk beside the campaign's SUT record.
    assert [step["value"] for step in summary["steps"]] == [1000.0]
    step = summary["steps"][0]
    assert len(step["runs"]) == 1
    assert (directory / "runs" / step["runs"][0]).is_file()
    assert (directory / "sut.json").is_file()
    assert "interrupted" in (directory / "SWEEP.md").read_text(encoding="utf-8")
    # The interrupted summary validates like a complete one.
    for name in ("SWEEP.json", "SWEEP.md"):
        report = validate.validate_file(directory / name)
        assert report.ok, report.errors


def test_an_unreadable_staging_is_a_clean_refusal_not_a_traceback(tmp_path: Path) -> None:
    # The staged .so goes away between matrix.load and the gate: the check
    # hits FileNotFoundError — an OSError, not a ProvenanceError — and the
    # gate still refuses cleanly; nothing runs either way (#68).
    rules = _rules(tmp_path / "rs", names=("a.so",))
    write_provenance(rules, DIGEST)
    single = rules / "a.so"
    campaign = _probe_campaign(tmp_path, single)
    single.unlink()  # gone between the campaign's load and the gate
    docker = RecordingDocker()
    with pytest.raises(provenance.ProvenanceError) as exc:
        _run(campaign, tmp_path, docker)
    problem = exc.value.problems[0]
    assert "ruleset rs" in problem and "a.so" in problem
    assert docker.spawned == []  # refused before every container


def test_a_factory_failure_in_the_gate_is_rechecked_at_prepare(tmp_path: Path) -> None:
    # The gate builds one adapter per tool; a factory that raises there
    # skips the pair — not checked, but not trusted either (#70): the
    # cell retries the build and a verifying adapter's prepare re-runs
    # the same check before anything is staged, so a transient build
    # failure cannot let a stale staging reach a pass. The set below has
    # no PROVENANCE.json; the gate's build is the one that fails.
    campaign = _probe_campaign(tmp_path, _rules(tmp_path / "rs"))
    docker = RecordingDocker()
    builds = itertools.count()

    def factory() -> MmtProbeAdapter:
        if next(builds) == 0:
            raise RuntimeError("docker daemon unreachable")
        return _adapter(docker)  # the cell's retry succeeds

    outcome = runner.run_campaign(
        campaign,
        results_dir=tmp_path / "results",
        adapters={"mmt-probe": factory},
        collect=replay,
        clock=lambda: CLOCK,
        out=lambda line: None,
        err=lambda line: None,
    )
    # No refusal of the campaign and no measured pass on unverified
    # rules: prepare's own check turns the stale staging into the cell's
    # error record (#8's path), before any container ran.
    record = outcome.runs[0]
    assert record["status"] == "error"
    assert "PROVENANCE.json" in record["problems"][0]
    assert docker.spawned == []
    assert next(builds) == 2  # the gate's failed build, then the cell's


def test_mbench_run_reports_the_refusal_as_usage(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    doc = campaign_doc(
        [{"label": "x"}],
        tools=["mmt-probe"],
        rulesets=[{"id": "rs", "path": "rulesets/rs.so"}],
    )
    parts = layout(tmp_path, doc)
    (parts["root"] / "rulesets" / "rs.so").write_bytes(b"\x7fELF fake rules")

    def refused(*args: Any, **kwargs: Any) -> None:
        raise provenance.ProvenanceError(
            [
                "the staged rules for mmt-probe 'rs' are not from "
                "example.invalid/probe@sha256:abab...; re-run "
                "tools/docker/mmt-probe/extract-rules.sh for the image under test"
            ]
        )

    monkeypatch.setattr(runner, "run_campaign", refused)
    argv = ["run", str(parts["campaign_path"]), "--manifest", str(parts["manifest"])]
    assert cli.main(argv) == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "run refused" in err
    assert "extract-rules.sh" in err


# --- the record's cross-check ---------------------------------------------------


def _fake_run_record(tmp_path: Path) -> dict[str, Any]:
    """A real run record (the fake adapter), for the validate tests."""
    parts = layout(tmp_path, campaign_doc([{"label": "x"}]))
    campaign = matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])
    outcome = runner.run_campaign(
        campaign,
        results_dir=tmp_path / "results",
        adapters={"fake": FakeAdapter},
        collect=replay,
        clock=lambda: CLOCK,
        out=lambda line: None,
        err=lambda line: None,
    )
    record: dict[str, Any] = json.loads(outcome.run_files[0].read_text(encoding="utf-8"))
    return record


def test_validate_cross_checks_the_provenance_block(tmp_path: Path, fake_tool: None) -> None:
    record = _fake_run_record(tmp_path)
    embedded = record["sut"]
    assert validate.sut_errors(embedded) == []

    tools = embedded["tools"]
    digest = tools[0]["image"]["digest"]
    sha256 = tools[0]["ruleset"]["sha256"]

    # The verified block: the run's own image id and the set's digest.
    tools[0]["ruleset"]["provenance"] = {
        "from_image": True,
        "image_id": digest,
        "digest": sha256,
    }
    assert validate.sut_errors(embedded) == []

    # A hand-edit is caught: another image's id is not the run's image.
    tools[0]["ruleset"]["provenance"]["image_id"] = "sha256:" + "e" * 64
    assert any("image_id" in e for e in validate.sut_errors(embedded))

    # and a digest that no longer matches the set's sha256 is caught too.
    tools[0]["ruleset"]["provenance"] = {
        "from_image": True,
        "image_id": digest,
        "digest": "f" * 64,
    }
    assert any("digest" in e for e in validate.sut_errors(embedded))

    # A record written before #66 has no provenance block — still valid.
    del tools[0]["ruleset"]["provenance"]
    assert validate.sut_errors(embedded) == []


def test_a_from_image_block_without_its_ids_fails_the_schema(
    tmp_path: Path, fake_tool: None
) -> None:
    record = _fake_run_record(tmp_path)
    embedded = record["sut"]
    embedded["tools"][0]["ruleset"]["provenance"] = {"from_image": True}
    assert validate.sut_errors(embedded)


def test_the_from_image_description_covers_the_unchecked_cases() -> None:
    # The description overclaimed: a security-off set is not file-checked
    # and a non-verifying adapter records false for a declared set (#68).
    # Both copies of the tools item — host scope and run scope — carry
    # the same wording (test_tools_schema_is_the_committed_one pins it).
    root = validate.schema()
    descriptions = {
        item["properties"]["ruleset"]["properties"]["provenance"]["properties"]["from_image"][
            "description"
        ]
        for item in (
            root["properties"]["tools"]["anyOf"][0]["items"],
            root["allOf"][0]["then"]["properties"]["tools"]["items"],
        )
    }
    assert len(descriptions) == 1
    (description,) = descriptions
    assert "security-off" in description
    assert "does not verify" in description


# --- matrix resolution -----------------------------------------------------------


def test_a_def_defaults_to_from_image_and_can_opt_out(tmp_path: Path, fake_tool: None) -> None:
    parts = layout(tmp_path, campaign_doc([{"label": "x"}]))
    rules_dir = parts["root"] / "rulesets" / "rs-rules"
    rules_dir.mkdir()
    doc: dict[str, Any] = {
        "schema_version": 1,
        "kind": "ruleset",
        "tool": "fake",
        "rules": "rulesets/rs-rules",
        "security": {"enable": True},
        "allow_empty": True,
    }
    def_path = parts["root"] / "rulesets" / "rs.yaml"
    def_path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    campaign = matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])
    ruleset = campaign.cells[0].ruleset
    assert isinstance(ruleset, Ruleset)
    assert ruleset.from_image is True

    doc["provenance"] = {"from_image": False}
    def_path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    campaign = matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])
    ruleset = campaign.cells[0].ruleset
    assert isinstance(ruleset, Ruleset)
    assert ruleset.from_image is False


def test_a_campaign_ruleset_item_defaults_and_overrides(tmp_path: Path, fake_tool: None) -> None:
    for item, expected in (
        ({"id": "rs", "path": "rulesets/rs.so"}, True),
        ({"id": "rs", "path": "rulesets/rs.so", "from_image": False}, False),
    ):
        doc = campaign_doc([{"label": "x"}], rulesets=[item])
        parts = layout(tmp_path / str(expected), doc)
        (parts["root"] / "rulesets" / "rs.so").write_bytes(b"\x7fELF fake rules")
        campaign = matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])
        ruleset = campaign.cells[0].ruleset
        assert isinstance(ruleset, Ruleset)
        assert ruleset.from_image is expected


def test_a_non_boolean_from_image_is_a_schema_error(tmp_path: Path, fake_tool: None) -> None:
    item = {"id": "rs", "path": "rulesets/rs.so", "from_image": "yes"}
    doc = campaign_doc([{"label": "x"}], rulesets=[item])
    parts = layout(tmp_path, doc)
    (parts["root"] / "rulesets" / "rs.so").write_bytes(b"\x7fELF fake rules")
    with pytest.raises(matrix.CampaignError):
        matrix.load(parts["campaign_path"], manifest_path=parts["manifest"])

    def_doc = {
        "schema_version": 1,
        "kind": "ruleset",
        "tool": "fake",
        "rules": "rulesets/rs.so",
        "provenance": {"from_image": "yes"},
    }
    assert validate.ruleset_errors(def_doc)
