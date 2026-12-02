"""``mbench validate`` on complete and incomplete sut.json records."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from sutfixtures import GOLDEN, replay

from mbench import sut, validate
from mbench.cli import EXIT_INVALID, EXIT_OK, EXIT_USAGE, main
from mbench.metrics import proc
from mbench.report import render

ROOT = Path(__file__).resolve().parent.parent
COMMITTED_SCHEMA = ROOT / "src/mbench/schemas/sut.schema.json"


def golden() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(GOLDEN.read_text(encoding="utf-8"))
    return data


def write(tmp_path: Path, record: Any, name: str = "sut.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def test_committed_schema_is_valid_draft_2020_12() -> None:
    data = json.loads(COMMITTED_SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(data)
    assert validate.schema() == data  # the packaged copy is the committed file


def test_schema_requires_every_b4_section() -> None:
    required = set(validate.schema()["required"])
    assert {"host", "os", "nics", "container_runtime", "tools", "noise", "harness"} <= required
    assert "sut_hash" in required


def test_complete_record_exits_0(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, golden())
    assert main(["validate", str(path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert f"{path}: valid sut record (scope host" in out
    assert "unavailable needs_root" in out and "host.memory.speed" in out


def test_quiet_does_not_list_markers(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["validate", "-q", str(write(tmp_path, golden()))]) == EXIT_OK
    assert "unavailable needs_root" not in capsys.readouterr().out


def drop(record: dict[str, Any], dotted: str) -> None:
    *parents, last = dotted.split(".")
    node: Any = record
    for part in parents:
        node = node[int(part)] if part.isdigit() else node[part]
    del node[last]


MISSING = [
    "host.cpu.core_types.0.governor",
    "os.kernel.release",
    "nics.2.driver",
    "container_runtime.docker.server_version",
    "noise.vllm_stopped",
    "harness.mbench_commit",
    "host.memory.swap",
]


def test_incomplete_record_names_each_missing_field(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    record = golden()
    for dotted in MISSING:
        drop(record, dotted)
    assert main(["validate", str(write(tmp_path, record))]) == EXIT_INVALID
    out = capsys.readouterr().out
    assert "INVALID" in out
    for name in [
        "host.cpu.core_types[0].governor",
        "os.kernel.release",
        "nics[2].driver",
        "container_runtime.docker.server_version",
        "noise.vllm_stopped",
        "harness.mbench_commit",
        "host.memory.swap",
    ]:
        assert f"missing field: {name}" in out


@pytest.mark.parametrize(
    "section", ["host", "os", "nics", "container_runtime", "tools", "noise", "harness"]
)
def test_each_missing_section_is_named(section: str) -> None:
    record = golden()
    del record[section]
    assert f"missing field: {section}" in validate.sut_errors(record)


def test_marker_without_reason_is_rejected() -> None:
    record = golden()
    record["host"]["memory"]["speed"] = {"unavailable": "needs_root"}
    errors = validate.sut_errors(record)
    assert "missing field: host.memory.speed.reason" in errors


def test_wrong_type_is_named() -> None:
    record = golden()
    record["host"]["cpu"]["logical_cpus"] = "twenty"
    assert any(e.startswith("host.cpu.logical_cpus:") for e in validate.sut_errors(record))


def test_tampered_record_fails_the_hash_check() -> None:
    record = golden()
    record["os"]["kernel"]["release"] = "6.18.0-1-nvidia"
    errors = validate.sut_errors(record)
    assert len(errors) == 1 and errors[0].startswith("sut_hash:")


def test_run_scope_requires_tools_run_times_pcaps_and_limits() -> None:
    record = golden()
    record["scope"] = "run"
    errors = validate.sut_errors(record)
    joined = "\n".join(errors)
    for name in ("tools", "harness.run", "harness.pcaps", "container_runtime.limits.per_run"):
        assert any(e.startswith(f"{name}:") for e in errors), joined


def test_run_scope_record_passes_when_filled() -> None:
    record = golden()
    record["scope"] = "run"
    record["tools"] = [
        {
            "name": "mmt-probe",
            "version": "1.6.0",
            "image": {"ref": "mmt-probe", "digest": "sha256:" + "a" * 64},
            "version_strings": {"mmt-dpi": "1.10.3"},
            "build_flags": {},
            "ruleset": {"id": "R-all", "sha256": "b" * 64},
            "config": {"sha256": "c" * 64, "content": "probe.conf"},
        }
    ]
    record["harness"]["run"] = {"start": "2026-11-20T22:00:00Z", "end": "2026-11-20T22:01:00Z"}
    record["harness"]["pcaps"] = [{"name": "c-small", "sha256": "d" * 64}]
    record["container_runtime"]["limits"]["per_run"] = {
        "cpu_max": "200000 100000",
        "memory_max": "8589934592",
        "cpuset_cpus": "5",
    }
    assert validate.sut_errors(record) == []


def test_record_from_collector_validates() -> None:
    from sutfixtures import replay

    assert validate.sut_errors(replay()) == []


def test_unreadable_or_unsupported_files_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["validate", str(tmp_path / "missing.json")]) == EXIT_USAGE
    assert main(["validate", str(write(tmp_path, {"a": 1}, "other.json"))]) == EXIT_USAGE
    # a yaml that is neither a manifest nor a campaign is still unsupported
    yaml_file = tmp_path / "other.yaml"
    yaml_file.write_text("foo: bar\n", encoding="utf-8")
    assert main(["validate", str(yaml_file)]) == EXIT_USAGE


def test_a_campaign_file_is_checked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Campaign files are checked by #8 against schemas/campaign.schema.json.
    campaign = tmp_path / "smoke.yaml"
    campaign.write_text("question: x\n", encoding="utf-8")
    assert main(["validate", str(campaign)]) == EXIT_INVALID
    out = capsys.readouterr().out
    assert "INVALID" in out
    assert "missing field" in out


def test_campaign_errors_rejects_an_empty_or_descending_cpuset(tmp_path: Path) -> None:
    # The schema's pattern accepts "5-2", which parses to no cpu at all:
    # campaign_errors rejects it (review L4). "" stays valid — unpinned.
    doc: dict[str, Any] = {
        "schema_version": 1,
        "question": "q",
        "tools": ["mmt-probe"],
        "rulesets": ["rs"],
        "corpus": [{"path": "x.pcap", "sha256": "0" * 64}],
        "threads": [1],
        "cpusets": ["", "0-3"],
        "repeats": 1,
        "timeout_s": 1,
    }
    assert validate.campaign_errors(doc, manifest_path=tmp_path / "none.yaml") == []
    for cpuset in ("5-2", "0,5-2"):
        doc["cpusets"] = [cpuset]
        errors = validate.campaign_errors(doc, manifest_path=tmp_path / "none.yaml")
        assert any("cpusets[0]" in e for e in errors), cpuset


def test_a_valid_campaign_names_its_matrix(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    campaign = tmp_path / "campaigns" / "smoke.yaml"
    campaign.parent.mkdir()
    campaign.write_text(
        "\n".join(
            [
                "schema_version: 1",
                "question: does it keep up?",
                "tools: [mmt-probe]",
                "rulesets: [rs]",
                "corpus: [{path: x.pcap, sha256: '%s'}]" % ("0" * 64),
                "threads: [1, 2]",
                "cpusets: ['']",
                "repeats: 3",
                "timeout_s: 30",
            ]
        ),
        encoding="utf-8",
    )
    assert main(["validate", str(campaign)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "valid campaign" in out
    assert "2 matrix cells" in out


def test_a_yaml_manifest_is_checked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # The corpus manifest is a checked record kind since #7.
    path = tmp_path / "manifest.yaml"
    path.write_text("schema_version: 1\nentries: []\n", encoding="utf-8")
    assert main(["validate", str(path)]) == EXIT_OK
    assert "valid corpus manifest" in capsys.readouterr().out
    path.write_text("schema_version: 1\nentries: [{label: x}]\n", encoding="utf-8")
    assert main(["validate", str(path)]) == EXIT_INVALID
    assert "missing field: entries[0].path" in capsys.readouterr().out
    path.write_text("not: [closed\n", encoding="utf-8")
    assert main(["validate", str(path)]) == EXIT_INVALID
    assert "not valid YAML" in capsys.readouterr().out


def test_the_committed_corpus_manifest_validates(capsys: pytest.CaptureFixture[str]) -> None:
    manifest = ROOT / "corpus/manifest.yaml"
    assert manifest.is_file()
    assert main(["validate", str(manifest)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "valid corpus manifest" in out and "local-only" in out


# --- A ground-truth file (#26) ----------------------------------------------------


def _truth(*attacks: dict[str, Any], **top: Any) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "pcap_sha256": "ab" * 32,
        "attacks": list(attacks),
        **top,
    }


def _attack(**over: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": "a1",
        "start": 1_700_000_000.0,
        "end": 1_700_000_010.0,
        "src": "192.0.2.20",
        "dst": "198.51.100.0/24",
        "proto": "tcp",
    }
    data.update(over)
    return data


def test_a_valid_truth_file_is_checked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, _truth(_attack(), _attack(id="a2")), "x.truth.json")
    assert main(["validate", str(path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert f"{path}: valid ground truth (2 attacks, tolerance 1 s)" in out


def test_a_truth_file_is_recognised_without_the_suffix(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The content decides too: pcap_sha256 and attacks mark a truth file.
    path = write(tmp_path, _truth(_attack()), "truth.json")
    assert main(["validate", str(path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert f"{path}: valid ground truth (1 attack, tolerance 1 s)" in out


def test_the_truth_suffix_decides_the_kind(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # No schema_version: not a sut record, but a truth file by name, checked
    # as one rather than reported unsupported.
    path = tmp_path / "x.truth.json"
    path.write_text(json.dumps({"pcap_sha256": "ab" * 32, "attacks": []}), encoding="utf-8")
    assert main(["validate", str(path)]) == EXIT_INVALID
    assert "missing field: schema_version" in capsys.readouterr().out


def test_a_truth_schema_error_is_named(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data = _truth(_attack())
    del data["pcap_sha256"]
    path = write(tmp_path, data, "x.truth.json")
    assert main(["validate", str(path)]) == EXIT_INVALID
    out = capsys.readouterr().out
    assert "INVALID" in out and "missing field: pcap_sha256" in out


def test_a_truth_semantic_error_is_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # An attack that ends before it starts passes the schema, so only
    # truth.parse's own checks catch it.
    path = write(tmp_path, _truth(_attack(end=1_699_999_000.0)), "x.truth.json")
    assert main(["validate", str(path)]) == EXIT_INVALID
    out = capsys.readouterr().out
    assert "attacks[0].end: 1699999000.0 is before start" in out


def test_invalid_json_is_invalid(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "sut.json"
    path.write_text("{", encoding="utf-8")
    assert main(["validate", str(path)]) == EXIT_INVALID
    assert "not valid JSON" in capsys.readouterr().out


def test_worst_status_wins_across_files(tmp_path: Path) -> None:
    good = write(tmp_path, golden(), "good.json")
    bad_record = golden()
    del bad_record["os"]
    bad = write(tmp_path, bad_record, "bad.json")
    assert main(["validate", str(good), str(bad)]) == EXIT_INVALID
    assert main(["validate", str(bad), str(tmp_path / "missing.json")]) == EXIT_USAGE


def test_unavailable_fields_listed_match_the_record() -> None:
    record = golden()
    report_fields = {p for p, _, _ in sut.unavailable_fields(record)}
    assert "tools" in report_fields
    assert copy.deepcopy(record) == record


def test_non_utf8_file_is_unreadable_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "sut.json"
    path.write_bytes(b'{"scope": "\xff\xfe"}')
    assert main(["validate", str(path)]) == EXIT_USAGE
    captured = capsys.readouterr()
    assert f"mbench validate: {path}: unreadable: not UTF-8 text" in captured.err
    assert "Traceback" not in captured.err + captured.out


# --- A strict schema ---------------------------------------------------------------


def rehash(record: dict[str, Any]) -> dict[str, Any]:
    """``record`` with its sut_hash recomputed, so only the schema can reject it."""
    record["sut_hash"] = sut.sut_hash(record)
    return record


def put(record: dict[str, Any], dotted: str, value: Any) -> None:
    *parents, last = dotted.split(".")
    node: Any = record
    for part in parents:
        node = node[int(part)] if part.isdigit() else node[part]
    node[int(last) if last.isdigit() else last] = value


@pytest.mark.parametrize(
    ("dotted", "where"),
    [("host.serial", "host"), ("mac", "(record)"), ("nics.0.mac", "nics[0]")],
)
def test_an_unknown_field_is_rejected(dotted: str, where: str) -> None:
    record = golden()
    put(record, dotted, "02:00:00:00:00:01")
    errors = validate.sut_errors(rehash(record))
    name = dotted.rsplit(".", 1)[-1]
    assert errors == [f"{where}: Additional properties are not allowed ('{name}' was unexpected)"]


def test_an_unknown_field_inside_a_marker_is_rejected() -> None:
    record = golden()
    record["host"]["memory"]["speed"]["serial"] = "x"
    assert validate.sut_errors(rehash(record)) == [
        "host.memory.speed: Additional properties are not allowed ('serial' was unexpected)"
    ]


@pytest.mark.parametrize("scope", ["host", "run"])
@pytest.mark.parametrize(
    "per_run",
    [
        {},
        {"unavailable": "bogus"},
        {"cpuset": "5"},
        {"cpu_max": "max 100000", "memory_max": "max", "cpuset_cpus": "5", "extra": "x"},
    ],
    ids=["empty", "bogus-marker", "unknown-key", "extra-key"],
)
def test_per_run_limits_are_strict_in_both_scopes(scope: str, per_run: dict[str, Any]) -> None:
    record = golden()
    record["scope"] = scope
    record["container_runtime"]["limits"]["per_run"] = per_run
    errors = validate.sut_errors(rehash(record))
    assert any("container_runtime.limits.per_run" in e for e in errors), errors


def test_per_run_marker_is_accepted_in_host_scope_only() -> None:
    record = golden()
    marker = record["container_runtime"]["limits"]["per_run"]
    assert marker["unavailable"] == "not_applicable"
    assert validate.sut_errors(record) == []
    record["scope"] = "run"
    errors = validate.sut_errors(record)
    assert (
        "container_runtime.limits.per_run: must hold a value here, "
        "not an unavailable marker (not_applicable)"
    ) in errors


@pytest.mark.parametrize(
    "dotted",
    [
        "host.memory.hugepages.default_size_kib",
        "host.cpu.core_types.0.count",
        "nics.0.link.mtu",
        "nics.0.queues.rx",
        "noise.memory.available_kib",
        "noise.top_memory.0.rss_kib",
    ],
)
def test_negative_sizes_and_counts_are_rejected(dotted: str) -> None:
    record = golden()
    put(record, dotted, -1)
    errors = validate.sut_errors(rehash(record))
    assert any("-1 is less than the minimum of" in e for e in errors), errors


#: Fields without which two records cannot be compared: a value, or a marker
#: saying the host does not expose it, it needs root, or the tool is missing.
IDENTITY_FIELDS = [
    "os.kernel.release",
    "os.kernel.version",
    "os.distro",
    "os.cmdline",
    "host.architecture",
    "host.memory.total_kib",
    "host.cpu.core_types.0.model_name",
]


@pytest.mark.parametrize("dotted", IDENTITY_FIELDS)
@pytest.mark.parametrize("kind", ["error", "not_applicable", "redacted"])
def test_identity_fields_reject_error_and_not_applicable_markers(dotted: str, kind: str) -> None:
    record = golden()
    put(record, dotted, sut.unavailable(kind, "planted"))
    errors = validate.sut_errors(rehash(record))
    path = validate.format_path([int(p) if p.isdigit() else p for p in dotted.split(".")])
    assert errors == [f"{path}: must hold a value here, not an unavailable marker ({kind})"]


@pytest.mark.parametrize("dotted", IDENTITY_FIELDS)
def test_identity_fields_accept_a_needs_root_marker(dotted: str) -> None:
    record = golden()
    put(record, dotted, sut.unavailable("needs_root", "planted"))
    assert validate.sut_errors(rehash(record)) == []


def test_identity_values_must_not_be_empty() -> None:
    record = golden()
    record["os"]["kernel"]["release"] = ""
    record["host"]["memory"]["total_kib"] = 0
    record["host"]["cpu"]["core_types"] = []
    errors = "\n".join(validate.sut_errors(rehash(record)))
    for name in ("os.kernel.release", "host.memory.total_kib", "host.cpu.core_types"):
        assert f"{name}:" in errors


def test_nics_is_a_non_empty_list_or_a_marker() -> None:
    record = golden()
    record["nics"] = []
    assert validate.sut_errors(rehash(record)) == ["nics: [] should be non-empty"]
    record["nics"] = sut.unavailable("not_supported", "no physical network interface")
    assert validate.sut_errors(rehash(record)) == []


# --- A results directory's REPORT*.md (#9) ------------------------------------

BATCH1 = "20261122T120000Z"
BATCH2 = "20261122T120100Z"


def _results_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "results" / "2026-11-22-smoke"
    (directory / "runs").mkdir(parents=True)
    return directory


def _run_file(directory: Path, batch: str, *, gbps: float = 1.0) -> Path:
    record: dict[str, Any] = {
        "schema_version": 1,
        "batch": batch,
        "campaign": {"name": "smoke", "question": "does it run?"},
        "cell": {
            "index": 0,
            "tool": "mmt-probe",
            "ruleset": {"id": "rs"},
            "config_profile": "recommended",
            "corpus": {"label": "smoke"},
            "threads": 0,
            "cpuset": "",
            "core_type": "test",
        },
        "status": "ok",
        "problems": [],
        "passes": [
            {
                "kind": "warmup",
                "n": 0,
                "status": "ok",
                "wall_s": 0.5,
                "packets": 10,
                "bytes": 100,
                "drops": 0,
                "gbps": 2.0,
                "mpps": 1.0,
                "alerts": 0,
            },
            {
                "kind": "measured",
                "n": 1,
                "status": "ok",
                "wall_s": 0.4,
                "packets": 10,
                "bytes": 100,
                "drops": 0,
                "gbps": gbps,
                "mpps": 1.0,
                "alerts": 0,
            },
        ],
    }
    path = directory / "runs" / f"{batch}-000-cell.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def _sut_file(directory: Path, batch: str | None = None) -> Path:
    host = replay()
    path = directory / ("sut.json" if batch is None else f"sut-{batch}.json")
    path.write_text(json.dumps(host), encoding="utf-8")
    return path


def test_a_faithful_report_validates(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    directory = _results_dir(tmp_path)
    _sut_file(directory)
    _run_file(directory, BATCH1)
    report = directory / "REPORT.md"
    report.write_text(render.render_dir(directory), encoding="utf-8")
    assert main(["validate", str(report)]) == EXIT_OK
    out = capsys.readouterr().out
    assert f"valid report (batch {BATCH1}, a faithful render over 1 run file)" in out


def test_a_second_batch_report_covers_everything_before_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = _results_dir(tmp_path)
    _sut_file(directory)
    _run_file(directory, BATCH1)
    (directory / "REPORT.md").write_text(render.render_dir(directory), encoding="utf-8")
    # The second batch appends: its own sut-<batch>.json, its run file and a
    # report rendered over both batches' run files.
    _sut_file(directory, BATCH2)
    _run_file(directory, BATCH2, gbps=2.0)
    report = directory / f"REPORT-{BATCH2}.md"
    report.write_text(render.render_dir(directory), encoding="utf-8")
    assert main(["validate", str(report)]) == EXIT_OK
    out = capsys.readouterr().out
    assert f"batch {BATCH2}, a faithful render over 2 run files" in out
    # And the first batch's REPORT.md still validates against its own batch.
    assert main(["validate", str(directory / "REPORT.md")]) == EXIT_OK


def test_a_report_without_the_mpps_iqr_is_stale(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # #64: the render check expects the Mpps IQR column — a report rendered
    # before it landed is stale and fails.
    directory = _results_dir(tmp_path)
    _sut_file(directory)
    _run_file(directory, BATCH1)
    fresh = render.render_dir(directory)
    assert "| Mpps median (IQR) |" in fresh
    report = directory / "REPORT.md"
    report.write_text(fresh.replace("Mpps median (IQR)", "Mpps median"), encoding="utf-8")
    assert main(["validate", str(report)]) == EXIT_INVALID
    assert "differs from a fresh render" in capsys.readouterr().out


def test_a_stale_report_is_invalid(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    directory = _results_dir(tmp_path)
    _sut_file(directory)
    _run_file(directory, BATCH1)
    _sut_file(directory, BATCH2)
    _run_file(directory, BATCH2)
    # REPORT.md is the first batch's report; a render over both batches is
    # stale there, whatever a `mbench report` re-render would produce today.
    stale = directory / "REPORT.md"
    stale.write_text(render.render_dir(directory), encoding="utf-8")
    assert main(["validate", str(stale)]) == EXIT_INVALID
    assert "differs from a fresh render" in capsys.readouterr().out


def test_a_report_over_missing_runs_is_invalid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = _results_dir(tmp_path)
    _sut_file(directory)
    report = directory / "REPORT.md"
    report.write_text("# no runs here\n", encoding="utf-8")
    assert main(["validate", str(report)]) == EXIT_INVALID
    assert "no runs/*.json records" in capsys.readouterr().out


def test_a_report_name_outside_the_scheme_is_invalid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = _results_dir(tmp_path)
    _run_file(directory, BATCH1)
    report = directory / "REPORT-draft.md"
    report.write_text("# draft\n", encoding="utf-8")
    assert main(["validate", str(report)]) == EXIT_INVALID
    assert "REPORT.md or REPORT-<batch>.md" in capsys.readouterr().out


def test_an_other_markdown_file_is_not_a_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Only REPORT*.md is a report; another markdown file falls through to the
    # JSON reader, exactly as before #9.
    path = tmp_path / "README.md"
    path.write_text("# notes\n", encoding="utf-8")
    assert main(["validate", str(path)]) == EXIT_INVALID
    assert "not valid JSON" in capsys.readouterr().out


# --- the run record's own fields (#59) ----------------------------------------


def _run_scope_sut() -> dict[str, Any]:
    """A minimal valid run-scope SUT to embed in a run record."""
    record = golden()
    record["scope"] = "run"
    record["tools"] = [
        {
            "name": "mmt-probe",
            "version": "1.6.0",
            "image": {"ref": "mmt-probe", "digest": "sha256:" + "a" * 64},
            "version_strings": {"mmt-dpi": "1.10.3"},
            "build_flags": {},
            "ruleset": {"id": "R-all", "sha256": "b" * 64},
            "config": {"sha256": "c" * 64, "content": "probe.conf"},
        }
    ]
    record["harness"]["run"] = {"start": "2026-11-20T22:00:00Z", "end": "2026-11-20T22:01:00Z"}
    record["harness"]["pcaps"] = [{"name": "c-small", "sha256": "d" * 64}]
    record["container_runtime"]["limits"]["per_run"] = {
        "cpu_max": "200000 100000",
        "memory_max": "8589934592",
        "cpuset_cpus": "5",
    }
    return rehash(record)


def _run_record(**pass_fields: Any) -> dict[str, Any]:
    measured = {"kind": "measured", "n": 1, "status": "ok", "wall_s": 1.0}
    measured.update(pass_fields)
    return {
        "schema_version": 1,
        "cell": {"index": 0},
        "status": "ok",
        "passes": [measured],
        "sut": _run_scope_sut(),
    }


def _background() -> dict[str, Any]:
    return {
        "basis": "proc_stat+task_cpu+cpu.stat",
        "user_hz": 100,
        "window_s": 1.2,
        "window_ticks": 200,
        "resolution": 0.005,
        "resolved": True,
        "cores": {"5": 0.02, "6": 0.0},
        "max": 0.02,
        "over_limit": False,
        "tool_ticks": 40.0,
        "busy_ticks": 60,
    }


def test_a_run_record_without_background_validates(tmp_path: Path) -> None:
    path = write(tmp_path, _run_record(), "x.json")
    report = validate.validate_file(path)
    assert report.errors == []
    assert report.summary == "status ok, 1/1 measured passes ok"


def test_a_background_field_validates(tmp_path: Path) -> None:
    record = _run_record(background=_background())
    assert validate.run_errors(record) == []
    path = write(tmp_path, record, "x.json")
    assert validate.validate_file(path).errors == []


def test_a_background_marker_validates(tmp_path: Path) -> None:
    record = _run_record(
        background={
            "unavailable": "not_applicable",
            "reason": "the cell is unpinned: there are no dedicated cores to account",
        }
    )
    assert validate.run_errors(record) == []


def test_an_unresolved_background_validates() -> None:
    background = _background()
    background["window_ticks"] = 6
    background["resolution"] = 0.166667
    background["resolved"] = False
    background["max"] = None
    background["reason"] = "a window of 6 jiffies cannot resolve the 5% limit"
    record = _run_record(background=background)
    assert validate.run_errors(record) == []


def test_a_malformed_background_is_reported(tmp_path: Path) -> None:
    for bad in (
        {**_background(), "cores": {"5": "high"}},
        {**_background(), "max": 1.5},
        {k: v for k, v in _background().items() if k != "resolved"},
        {**_background(), "basis": "guesswork"},
        {"unavailable": "not_supported"},  # a marker without its reason
    ):
        errors = validate.run_errors(_run_record(background=bad))
        assert errors, f"{bad}: expected schema errors"
        assert all("passes[0].background" in e for e in errors), errors


def test_tool_ticks_beyond_the_attribution_slack_is_reported() -> None:
    # #60: the runner warns + nulls a core the attribution overshoots; a
    # record whose tool_ticks still exceeds busy_ticks + slack (~1 jiffy
    # per core) is internally inconsistent.
    background = {**_background(), "tool_ticks": 200.0}  # busy_ticks is 60
    errors = validate.run_errors(_run_record(background=background))
    assert errors and "tool_ticks" in errors[0]


def test_tool_ticks_within_the_slack_validates() -> None:
    # 60 busy ticks over a 2-core record: up to 62 tool ticks of slack
    for tool_ticks in (60.0, 62.0):
        background = {**_background(), "tool_ticks": tool_ticks}
        assert validate.run_errors(_run_record(background=background)) == [], tool_ticks
    background = {**_background(), "tool_ticks": 62.1}
    assert validate.run_errors(_run_record(background=background))


def test_a_marker_background_skips_the_consistency_check() -> None:
    record = _run_record(
        background={
            "unavailable": "error",
            "reason": "the tool's cpu was never sampled",
        }
    )
    assert validate.run_errors(record) == []


def test_a_disclosed_over_attribution_validates() -> None:
    # #61: the runner already marks the over-attributed core null with a
    # warning naming the overshoot — the record is honest, so the
    # cross-check does not stamp it invalid too.
    background = {
        **_background(),
        "cores": {"5": None, "6": 0.0},
        "max": 0.0,
        "tool_ticks": 100.0,  # busy_ticks is 60 — impossible, but disclosed
        "warnings": [
            "cpu 5: the tool's attributed 100.0 jiffies exceed the core's "
            "busy delta (30) by 70.0: the share cannot be told, the core is "
            "marked unreadable"
        ],
    }
    assert validate.run_errors(_run_record(background=background)) == []


def test_the_runner_own_over_attribution_warning_validates() -> None:
    # end to end: the record ``proc.account`` writes for an over-attributed
    # core — warning text included — passes the cross-check, which pins the
    # warning's phrasing to what validate recognises as a disclosure
    probe = proc.Probe(user_hz=100)
    snaps = [
        proc.TaskSnap(0.1, {1: proc.TaskJiffies(50, 1, 100, 0, 5)}, None),
        proc.TaskSnap(1.0, {1: proc.TaskJiffies(50, 1, 100, 100, 5)}, 1_000_000),
    ]
    rec = probe.account(
        proc.StatSnap(0.0, {5: proc.CpuJiffies(0, 0)}),
        proc.StatSnap(1.0, {5: proc.CpuJiffies(30, 170)}),
        snaps,
        [5],
    )
    assert rec["cores"] == {"5": None} and rec["warnings"]
    assert validate.run_errors(_run_record(background=rec)) == []


def test_an_excess_the_warnings_do_not_disclose_still_fails() -> None:
    # a warning about another problem does not disclose the impossible
    # tool_ticks, and neither does a warning covering only part of it
    for warnings in (
        ["cpu 5: /proc/stat counters went backwards (wrapped or reset)"],
        [
            "cpu 5: the tool's attributed 100.0 jiffies exceed the core's "
            "busy delta (30) by 70.0: the share cannot be told, the core is "
            "marked unreadable"
        ],
    ):
        background = {
            **_background(),
            "cores": {"5": None, "6": 0.0},
            "tool_ticks": 200.0,  # 140 over busy: at most 70 disclosed
            "warnings": warnings,
        }
        errors = validate.run_errors(_run_record(background=background))
        assert errors and "tool_ticks" in errors[0], warnings


def test_a_warning_for_an_absent_core_does_not_disclose() -> None:
    # a disclosure binds to a core the record itself marks null: a warning
    # naming ``cpu 7`` — no core of this record at all — explains nothing.
    background = {
        **_background(),
        "cores": {"5": None, "6": 0.0},
        "max": 0.0,
        "tool_ticks": 200.0,  # 140 over busy, undisclosed
        "warnings": [
            "cpu 7: the tool's attributed 200.0 jiffies exceed the core's "
            "busy delta (0) by 200.0: the share cannot be told, the core is "
            "marked unreadable"
        ],
    }
    errors = validate.run_errors(_run_record(background=background))
    assert errors and "tool_ticks" in errors[0]


def test_the_same_disclosure_cannot_be_counted_twice() -> None:
    # one warned core discloses its excess once: repeating the warning line
    # must not subtract it again.
    warning = (
        "cpu 5: the tool's attributed 100.0 jiffies exceed the core's "
        "busy delta (30) by 70.0: the share cannot be told, the core is "
        "marked unreadable"
    )
    background = {
        **_background(),
        "cores": {"5": None, "6": 0.0},
        "max": 0.0,
        "tool_ticks": 200.0,  # 140 over busy: the one 70-tick disclosure covers half
        "warnings": [warning, warning],
    }
    errors = validate.run_errors(_run_record(background=background))
    assert errors and "tool_ticks" in errors[0]


def test_a_warning_with_an_unparseable_excess_discloses_nothing() -> None:
    # the excess capture is tightened to the producer's ``{x:.1f}`` shape,
    # so ``by 1.2.3`` no longer matches — and ``float()`` is guarded too:
    # such a warning discloses nothing instead of crashing the validator.
    background = {
        **_background(),
        "cores": {"5": None, "6": 0.0},
        "max": 0.0,
        "tool_ticks": 200.0,
        "warnings": [
            "cpu 5: the tool's attributed 100.0 jiffies exceed the core's "
            "busy delta (30) by 1.2.3: the share cannot be told, the core "
            "is marked unreadable"
        ],
    }
    assert validate._disclosed_excess(background) == 0.0
    errors = validate.run_errors(_run_record(background=background))
    assert errors and "tool_ticks" in errors[0]


def test_a_crafted_record_is_invalid_and_the_batch_continues(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # end to end: ``mbench validate bad.json good.json`` reports the crafted
    # record invalid and still validates the rest of the batch — before the
    # fix the malformed ``by`` value escaped as a ValueError traceback.
    bad = _run_record(
        background={
            **_background(),
            "cores": {"5": None, "6": 0.0},
            "max": 0.0,
            "tool_ticks": 200.0,
            "warnings": [
                "cpu 5: the tool's attributed 100.0 jiffies exceed the core's "
                "busy delta (30) by 1.2.3: the share cannot be told, the core "
                "is marked unreadable"
            ],
        }
    )
    bad_path = write(tmp_path, bad, "bad.json")
    good_path = write(tmp_path, _run_record(), "good.json")
    assert main(["validate", str(bad_path), str(good_path)]) == EXIT_INVALID
    out = capsys.readouterr().out
    assert f"{bad_path}: INVALID" in out
    assert f"{good_path}: valid run" in out


def test_the_attribution_slack_pluralises_jiffy() -> None:
    # the message says "1 jiffy" per recorded core of slack
    two = {**_background(), "tool_ticks": 200.0}  # 2 cores -> 2 jiffies
    errors = validate.run_errors(_run_record(background=two))
    assert errors and "2 jiffies" in errors[0]
    one = {**two, "cores": {"5": 0.02}}
    errors = validate.run_errors(_run_record(background=one))
    assert errors and "1 jiffy" in errors[0]
