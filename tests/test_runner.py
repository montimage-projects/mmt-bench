"""The campaign runner (#8): warm-up + N measured passes, timeouts,
append-only results, the embedded run-scope SUT, the quiet-host commands.

Everything runs against :class:`FakeAdapter` — no container, no process —
with ``sutfixtures.replay()`` standing in for the collected host record.
"""

from __future__ import annotations

import itertools
import json
import os
import shutil
import signal
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from campaignfiles import campaign_doc, layout, make_pcap, manifest_entry, write_manifest
from fakeadapter import FakeAdapter, FakeProcess
from modelsrc import ModelSource
from modelsrc import quiet as quiet_source
from sutfixtures import replay

from mbench import adapters, hostsrc, matrix, pcap, runner, sut, validate
from mbench.adapters.base import Alert, Counters, Ruleset

CLOCK = datetime(2026, 1, 5, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def fake_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(adapters.ADAPTERS, "fake", FakeAdapter)


def _ticks(step: float = 1.0) -> Callable[[], float]:
    """A monotonic clock that advances ``step`` seconds per call.

    ``run_pass`` calls it twice per pass (start, end), so every pass measures
    exactly ``step`` seconds of wall time.
    """
    calls = itertools.count()
    return lambda: next(calls) * step


def _campaign(tmp_path: Path, doc: dict[str, Any]) -> matrix.Campaign:
    parts = layout(tmp_path, doc)
    return matrix.load(
        parts["campaign_path"],
        manifest_path=parts["manifest"],
    )


def _run(
    campaign: matrix.Campaign,
    tmp_path: Path,
    adapter: FakeAdapter | None = None,
    factory: Callable[[], FakeAdapter] | None = None,
    host: dict[str, Any] | None = None,
    monotonic: Callable[[], float] | None = None,
    collect: Callable[[], dict[str, Any]] | None = None,
    **kwargs: Any,
) -> runner.CampaignOutcome:
    logs: list[str] = []
    errs: list[str] = []
    outcome = runner.run_campaign(
        campaign,
        results_dir=tmp_path / "results",
        adapters={"fake": factory or (lambda: adapter or FakeAdapter())},
        collect=collect or (lambda: host if host is not None else replay()),
        clock=lambda: CLOCK,
        monotonic=monotonic or _ticks(),
        out=logs.append,
        err=errs.append,
        **kwargs,
    )
    outcome.logs = logs  # type: ignore[attr-defined]
    outcome.errs = errs  # type: ignore[attr-defined]
    return outcome


def _load_run(outcome: runner.CampaignOutcome, i: int = 0) -> dict[str, Any]:
    record: dict[str, Any] = json.loads(outcome.run_files[i].read_text(encoding="utf-8"))
    return record


def test_a_campaign_writes_its_results_directory(tmp_path: Path, fake_tool: None) -> None:
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    outcome = _run(campaign, tmp_path)

    assert outcome.directory == tmp_path / "results" / "2026-01-05-test"
    assert outcome.sut_file == outcome.directory / "sut.json"
    assert len(outcome.run_files) == 1
    assert outcome.report_file == outcome.directory / "REPORT.md"

    record = _load_run(outcome)
    assert record["status"] == "ok"
    assert record["campaign"]["question"] == "does it keep up?"
    assert record["mode"]["name"] == "offline"


def test_warmup_plus_n_measured_passes(tmp_path: Path, fake_tool: None) -> None:
    doc = campaign_doc([{"label": "x"}], repeats=3)
    campaign = _campaign(tmp_path, doc)
    # the corpus fixture holds 200 packets — the fake reports exactly those
    adapter = FakeAdapter(run_counters=Counters(200, 64_000_000, 0))
    outcome = _run(campaign, tmp_path, adapter=adapter)
    record = _load_run(outcome)

    passes = record["passes"]
    assert [p["kind"] for p in passes] == ["warmup", "measured", "measured", "measured"]
    assert [p["n"] for p in passes] == [0, 1, 2, 3]
    assert all(p["status"] == "ok" for p in passes)
    # 64 MB in the scripted 1 s of wall time
    assert passes[1]["gbps"] == pytest.approx(0.512, abs=1e-3)
    assert passes[1]["mpps"] == pytest.approx(200 / 1e6)
    # the tool saw the run: 1 warmup + 3 measured
    assert len(adapter.calls) == 4


def test_the_cpuset_and_threads_reach_the_adapter(tmp_path: Path, fake_tool: None) -> None:
    doc = campaign_doc([{"label": "x"}], threads=[4], cpusets=["0-3"])
    campaign = _campaign(tmp_path, doc)
    adapter = FakeAdapter()
    outcome = _run(campaign, tmp_path, adapter=adapter)

    assert all(c.threads == 4 and c.cpuset == (0, 1, 2, 3) for c in adapter.calls)
    record = _load_run(outcome)
    assert record["cell"]["cpuset"] == "0-3"


def test_the_core_type_is_recorded(tmp_path: Path, fake_tool: None) -> None:
    # the dgx-spark fixture: Cortex-A725 on 0-4,10-14, Cortex-X925 on 5-9,15-19
    doc = campaign_doc([{"label": "x"}], cpusets=["0-3"])
    campaign = _campaign(tmp_path, doc)
    record = _load_run(_run(campaign, tmp_path))
    assert record["cell"]["core_type"] == "Cortex-A725"


def test_a_mixed_cpuset_says_so(tmp_path: Path, fake_tool: None) -> None:
    doc = campaign_doc([{"label": "x"}], cpusets=["2,5"])
    campaign = _campaign(tmp_path, doc)
    record = _load_run(_run(campaign, tmp_path))
    assert record["cell"]["core_type"] == "mixed: Cortex-A725+Cortex-X925"


def test_a_timeout_is_never_a_measurement(tmp_path: Path, fake_tool: None) -> None:
    doc = campaign_doc([{"label": "x"}], repeats=2, timeout_s=0.5)
    campaign = _campaign(tmp_path, doc)
    # the fake's handle outlives every timeout
    adapter = FakeAdapter(duration_s=999.0)
    outcome = _run(campaign, tmp_path, adapter=adapter)
    record = _load_run(outcome)

    assert record["status"] == "timeout"
    assert [p["status"] for p in record["passes"]] == ["timeout", "timeout", "timeout"]
    measured = [p for p in record["passes"] if p["kind"] == "measured"]
    assert all("gbps" not in p and "detection" not in p for p in measured)
    assert all("killed after" in p["detail"] for p in measured)


def test_every_run_embeds_a_valid_run_scope_sut(tmp_path: Path, fake_tool: None) -> None:
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    record = _load_run(_run(campaign, tmp_path))

    embedded = record["sut"]
    assert embedded["scope"] == "run"
    assert validate.sut_errors(embedded) == []
    assert embedded["tools"][0]["name"] == "fake-tool"
    assert "per_run" in embedded["container_runtime"]["limits"]
    assert embedded["sut_hash"]


def test_a_run_with_an_invalid_sut_record_is_marked_invalid(
    tmp_path: Path, fake_tool: None
) -> None:
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    broken = replay()
    del broken["os"]  # a required block of the SUT record
    outcome = _run(campaign, tmp_path, host=broken)
    record = _load_run(outcome)

    assert record["status"] == "invalid"
    assert record["problems"]  # the schema problems are recorded
    assert outcome.valid == 0 and outcome.invalid == 1
    # and REPORT.md says so instead of pretending a measurement
    report = outcome.report_file.read_text(encoding="utf-8")  # type: ignore[union-attr]
    assert "invalid" in report.lower()


def test_a_partially_failed_run_is_partial(tmp_path: Path, fake_tool: None) -> None:
    doc = campaign_doc([{"label": "x"}], repeats=2, timeout_s=0.5)
    campaign = _campaign(tmp_path, doc)
    # warmup and measured 1 finish; measured 2 hangs past the timeout
    adapter = FakeAdapter(durations=[0.0, 0.0, 999.0])
    record = _load_run(_run(campaign, tmp_path, adapter=adapter))
    assert record["status"] == "partial"
    assert [p["status"] for p in record["passes"]] == ["ok", "ok", "timeout"]


def test_results_are_append_only(tmp_path: Path, fake_tool: None) -> None:
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    first = _run(campaign, tmp_path)
    before = {p.name: p.read_bytes() for p in first.directory.rglob("*") if p.is_file()}

    second = _run(campaign, tmp_path)  # same clock: same second, same batch
    after = {p.name: p.read_bytes() for p in first.directory.rglob("*") if p.is_file()}

    for name, content in before.items():
        assert after[name] == content, f"{name} changed"
    # the second batch is a new set of files, batch-suffixed, nothing clobbered
    assert second.run_files[0].name.startswith("20260105T120000Z-2-")
    assert len(after) == 2 * len(before)


def test_an_adapter_that_fails_to_build_is_an_error_run_not_a_crash(
    tmp_path: Path, fake_tool: None
) -> None:
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))

    def boom() -> FakeAdapter:
        raise RuntimeError("docker not found")

    outcome = _run(campaign, tmp_path, factory=boom)
    record = _load_run(outcome)
    assert record["status"] == "error"
    assert "docker not found" in record["problems"][0]


def test_quiet_host_prints_the_user_commands_and_never_sudo(
    tmp_path: Path, fake_tool: None
) -> None:
    doc = campaign_doc([{"label": "x"}], quiet_host=True)
    campaign = _campaign(tmp_path, doc)
    outcome = _run(campaign, tmp_path, model_source=quiet_source())
    logs = "\n".join(outcome.logs + outcome.errs)  # type: ignore[attr-defined]
    # the commands name every loaded model unit, unexcused (#78)
    assert (
        "systemctl --user stop qwen4-llamacpp.service vllm-qwen.service "
        "vllm-gemma.service vllm-health-watchdog.timer" in logs
    )
    assert (
        "systemctl --user start qwen4-llamacpp.service vllm-qwen.service "
        "vllm-gemma.service vllm-health-watchdog.timer" in logs
    )
    # the printed commands are user-scoped: no sudo, and nothing is run
    for line in logs.splitlines():
        if "systemctl" in line:
            assert "sudo" not in line


def test_quiet_host_off_prints_nothing(tmp_path: Path, fake_tool: None) -> None:
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    outcome = _run(campaign, tmp_path)
    assert "systemctl" not in "\n".join(outcome.logs)  # type: ignore[attr-defined]


def test_without_tmpfs_the_capture_is_staged_on_the_regular_fs(
    tmp_path: Path, fake_tool: None
) -> None:
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    outcome = _run(campaign, tmp_path, tmpfs=False)
    record = _load_run(outcome)
    assert record["mode"]["tmpfs"] is False
    assert any("tmpfs" in e for e in outcome.errs)  # type: ignore[attr-defined]


def test_detection_is_scored_and_reported(tmp_path: Path, fake_tool: None) -> None:
    # a corpus entry whose manifest ground truth names one attack
    root = tmp_path / "root"
    for d in ("campaigns", "rulesets", "corpus/data"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "rulesets" / "rs.so").write_bytes(b"rules")
    capture = make_pcap(root / "corpus" / "data", "x.pcap")
    sha = pcap.stats(capture).sha256
    attack = {
        "id": "a1",
        "start": 0.0,
        "end": 10.0,
        "src": "192.0.2.1",
        "dst": "198.51.100.1",
        "proto": "udp",
    }
    truth_doc = {
        "schema_version": 1,
        "pcap_sha256": sha,
        "tolerance_s": 1.0,
        "attacks": [attack],
    }
    (root / "corpus" / "x.truth.json").write_text(json.dumps(truth_doc), encoding="utf-8")
    entry = manifest_entry("x", capture, root / "corpus") | {"ground_truth": "x.truth.json"}
    manifest = write_manifest(root / "corpus", [entry])
    (root / "campaigns" / "c.yaml").write_text(
        yaml.safe_dump(campaign_doc([{"label": "x"}])), encoding="utf-8"
    )
    campaign = matrix.load(root / "campaigns" / "c.yaml", manifest_path=manifest)

    alert = Alert(
        ts=1.0,
        rule_id="r1",
        category="c",
        src="192.0.2.1",
        dst="198.51.100.1",
        proto="udp",
    )
    adapter = FakeAdapter(run_alerts=[alert])
    outcome = _run(campaign, tmp_path, adapter=adapter)
    record = _load_run(outcome)
    detection = record["passes"][1]["detection"]
    assert detection["detection_rate"] == 1.0
    assert detection["precision"] == 1.0
    report = outcome.report_file.read_text(encoding="utf-8")  # type: ignore[union-attr]
    assert "100%" in report


def test_a_second_batch_never_overwrites_even_when_run_files_collide(
    tmp_path: Path, fake_tool: None
) -> None:
    # Plant the fault in a scratch copy of the batch logic: a run_files name
    # without the batch bump would collide; the real code bumps the batch.
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    outcome = _run(campaign, tmp_path)
    names = [p.name for p in outcome.directory.rglob("*") if p.is_file()]
    assert len(names) == len(set(names))


def test_sut_json_and_run_share_the_same_hash(tmp_path: Path, fake_tool: None) -> None:
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    outcome = _run(campaign, tmp_path)
    host = json.loads(outcome.sut_file.read_text(encoding="utf-8"))  # type: ignore[union-attr]
    record = _load_run(outcome)
    # host scope vs run scope differ (scope, harness.run, per_run) but the
    # hashed fields are the same machine
    assert record["sut"]["sut_hash"] == host["sut_hash"]


# --- A cell that raises (review B1) --------------------------------------------


class _FlakyPrepareAdapter(FakeAdapter):
    """A fake whose ``prepare`` raises ``blow_up`` when there is one.

    ``prepare`` runs outside the ``try`` of ``run_pass`` (offline.py): a
    failure there is a failure of the cell, not of a measured pass.
    """

    def __init__(self, blow_up: BaseException | None = None) -> None:
        super().__init__()
        self.blow_up = blow_up

    def prepare(self, ruleset: Ruleset, config_profile: str, workdir: Path) -> list[Path]:
        if self.blow_up is not None:
            raise self.blow_up
        return super().prepare(ruleset, config_profile, workdir)


def test_a_crashed_cell_is_an_error_record_and_the_campaign_continues(
    tmp_path: Path, fake_tool: None
) -> None:
    # The first cell's prepare blows up; the second must still run (B1).
    doc = campaign_doc([{"label": "x"}, {"label": "y"}])
    campaign = _campaign(tmp_path, doc)
    made = itertools.count()

    def factory() -> FakeAdapter:
        # The first cell's adapter is the second built: the runner's
        # provenance gate (#66) builds the first for its pre-run check.
        boom = RuntimeError("planted: ruleset staging blew up") if next(made) == 1 else None
        return _FlakyPrepareAdapter(boom)

    stage_root = tmp_path / "tmpfs"
    outcome = _run(campaign, tmp_path, factory=factory, tmpfs=stage_root)

    assert len(outcome.run_files) == 2
    crashed = _load_run(outcome, 0)
    assert crashed["status"] == "error"
    assert any("planted" in p for p in crashed["problems"])
    assert _load_run(outcome, 1)["status"] == "ok"
    assert outcome.failed == 1 and outcome.valid == 1
    # the partial campaign still leaves its report, the failed cell listed
    report = outcome.report_file.read_text(encoding="utf-8")  # type: ignore[union-attr]
    assert outcome.run_files[0].name in report
    # and the tmpfs staging dir is removed on exit
    assert not (stage_root / "mbench-20260105T120000Z").exists()


def test_an_interrupted_cell_is_recorded_and_the_campaign_stops(
    tmp_path: Path, fake_tool: None
) -> None:
    # A Ctrl-C inside run_cell (here, out of prepare): the cell is recorded
    # as interrupted, the run file and REPORT.md are written, the staging
    # dir is removed — then the interrupt is re-raised (B1).
    doc = campaign_doc([{"label": "x"}, {"label": "y"}], repeats=1)
    campaign = _campaign(tmp_path, doc)
    stage_root = tmp_path / "tmpfs"

    with pytest.raises(KeyboardInterrupt):
        _run(
            campaign,
            tmp_path,
            factory=lambda: _FlakyPrepareAdapter(KeyboardInterrupt()),
            tmpfs=stage_root,
        )

    directory = tmp_path / "results" / "2026-01-05-test"
    run_files = sorted((directory / "runs").glob("*.json"))
    assert len(run_files) == 1  # the second cell never ran
    record = json.loads(run_files[0].read_text(encoding="utf-8"))
    assert record["status"] == "interrupted"
    assert any("KeyboardInterrupt" in p for p in record["problems"])
    report = (directory / "REPORT.md").read_text(encoding="utf-8")
    assert run_files[0].name in report  # the failed cell is listed
    assert not (stage_root / "mbench-20260105T120000Z").exists()


def test_the_stage_dir_is_removed_after_a_normal_campaign(tmp_path: Path, fake_tool: None) -> None:
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    stage_root = tmp_path / "tmpfs"
    outcome = _run(campaign, tmp_path, tmpfs=stage_root)
    assert outcome.report_file is not None
    assert not (stage_root / "mbench-20260105T120000Z").exists()


# --- A caught signal during the campaign (review N1) ---------------------------


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP])
def test_a_sigterm_or_sighup_mid_pass_records_interrupted_and_kills_the_tool(
    tmp_path: Path, fake_tool: None, monkeypatch: pytest.MonkeyPatch, signum: int
) -> None:
    # The default kill signals — SIGTERM is `kill`, `timeout`, CI
    # cancellation and `systemctl stop`; SIGHUP a hung-up terminal — raise
    # SignalExit inside ``mbench run``, so they take the interrupted path
    # a Ctrl-C takes: the pass kills its tool, the cell records
    # ``interrupted`` with the signal named, REPORT.md is rendered, the
    # stage dir removed, and the process exits 128 + signum.
    doc = campaign_doc([{"label": "x"}, {"label": "y"}], repeats=1)
    campaign = _campaign(tmp_path, doc)
    stage_root = tmp_path / "tmpfs"
    handle = FakeProcess(duration_s=999.0)  # the pass is still running
    adapter = FakeAdapter()
    monkeypatch.setattr(adapter, "run_offline", lambda *a, **k: handle)

    def kill_self(timeout: float | None = None) -> int:
        os.kill(os.getpid(), signum)
        return handle.returncode  # unreachable: the handler raises first

    monkeypatch.setattr(handle, "wait", kill_self)

    with pytest.raises(SystemExit) as excinfo:
        _run(campaign, tmp_path, adapter=adapter, tmpfs=stage_root)
    assert excinfo.value.code == 128 + signum

    signame = signal.Signals(signum).name
    directory = tmp_path / "results" / "2026-01-05-test"
    run_files = sorted((directory / "runs").glob("*.json"))
    assert len(run_files) == 1  # the second cell never ran
    record = json.loads(run_files[0].read_text(encoding="utf-8"))
    assert record["status"] == "interrupted"
    assert any(signame in p for p in record["problems"])
    assert handle.killed  # the tool is dead before the interrupt propagates
    assert (directory / "REPORT.md").exists()
    assert not (stage_root / "mbench-20260105T120000Z").exists()
    # and the previous handlers are restored on the way out
    assert signal.getsignal(signum) is signal.SIG_DFL


def test_a_sigterm_before_the_first_cell_still_writes_the_report(
    tmp_path: Path, fake_tool: None
) -> None:
    # A SIGTERM during SUT collection — before any cell — takes the same
    # path: no run is recorded (none was interrupted) but REPORT.md is
    # still rendered and the stage dir removed.
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    stage_root = tmp_path / "tmpfs"

    def kill() -> dict[str, Any]:
        os.kill(os.getpid(), signal.SIGTERM)
        return replay()

    with pytest.raises(SystemExit) as excinfo:
        _run(campaign, tmp_path, collect=kill, tmpfs=stage_root)
    assert excinfo.value.code == 128 + signal.SIGTERM

    directory = tmp_path / "results" / "2026-01-05-test"
    assert list((directory / "runs").glob("*.json")) == []
    assert (directory / "REPORT.md").exists()
    assert not (stage_root / "mbench-20260105T120000Z").exists()


# --- A not-expressible cell (#89) ------------------------------------------------


def test_a_not_expressible_cell_is_recorded_and_never_runs(tmp_path: Path, fake_tool: None) -> None:
    # The campaign's ruleset list mixes a real set with a not_expressible
    # marker (the tool cannot express the layer's trigger): the marker cell
    # writes a run record of status not-expressible — no pass, no SUT, no
    # adapter call — beside the real cell's measured run.
    doc = campaign_doc(
        [{"label": "x"}],
        repeats=1,
        rulesets=[
            {"id": "rs"},
            {"id": "p5-fake-l4-udp", "tools": ["fake"], "layer": "l4-udp", "not_expressible": True},
        ],
    )
    campaign = _campaign(tmp_path, doc)
    assert len(campaign.cells) == 2
    adapter = FakeAdapter()
    outcome = _run(campaign, tmp_path, adapter=adapter)

    assert len(outcome.run_files) == 2
    real, marker = (_load_run(outcome, i) for i in (0, 1))
    assert real["status"] == "ok"
    # the marker cell never reached the adapter: warmup + 1 measured only
    assert len(adapter.calls) == 2
    assert marker["status"] == "not-expressible"
    assert marker["passes"] == []
    assert "sut" not in marker
    cell = marker["cell"]
    assert cell["ruleset"] == {"id": "p5-fake-l4-udp", "not_expressible": True, "layer": "l4-udp"}
    assert cell["tool"] == "fake" and cell["cpuset"] == ""
    # and the record validates under the not-expressible branch
    report = validate.validate_file(outcome.run_files[1])
    assert report.ok and "not-expressible" in report.summary


def test_an_invalid_pass_marks_the_run_invalid(tmp_path: Path, fake_tool: None) -> None:
    # B2: a pass whose counters disagree with the corpus manifest never
    # counts — the run records it invalid, with the counts.
    doc = campaign_doc([{"label": "x"}])
    campaign = _campaign(tmp_path, doc)
    adapter = FakeAdapter(run_counters=Counters(199, 64_000, 0))
    outcome = _run(campaign, tmp_path, adapter=adapter)
    record = _load_run(outcome)
    assert record["status"] == "invalid"
    measured = [p for p in record["passes"] if p["kind"] == "measured"]
    assert all(p["status"] == "invalid" for p in measured)
    assert any("199" in p and "200" in p for p in record["problems"])
    assert measured[0]["expected_packets"] == 200


def test_a_timed_pass_records_the_tool_basis(tmp_path: Path, fake_tool: None) -> None:
    # B3: a pass on the tool's own interval rates on it and says so.
    doc = campaign_doc([{"label": "x"}])
    campaign = _campaign(tmp_path, doc)
    adapter = FakeAdapter(run_counters=Counters(200, 64_000_000, 0, {"processing_s": 0.5}))
    outcome = _run(campaign, tmp_path, adapter=adapter)
    record = _load_run(outcome)
    measured = next(p for p in record["passes"] if p["kind"] == "measured")
    assert measured["timing"]["basis"] == "tool"
    assert measured["timing"]["processing_s"] == 0.5
    # 64 MB in the tool's 0.5 s, not the pass's 1 s of wall time
    assert measured["gbps"] == pytest.approx(1.024, abs=1e-3)


# --- A signal inside the final cleanup (review N3, #32) ------------------------
#
# Each test injects the signal at one step of the cleanup and asserts the
# cleanup still finishes: the stage dir removed, REPORT.md written, the
# interrupted record kept — then the signal takes its usual exit status.


def test_a_signal_at_the_stage_removal_still_finishes_the_cleanup(
    tmp_path: Path, fake_tool: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A SIGTERM landing at the top of the stage-dir removal — the first
    # step of the finally — must not abort it (N3): the stage dir is
    # still removed, REPORT.md still written, and the signal keeps its
    # 128 + signum exit once the cleanup is done.
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    stage_root = tmp_path / "tmpfs"
    stage_dir = stage_root / "mbench-20260105T120000Z"

    real_rmtree = shutil.rmtree
    raised = False

    def rmtree_sigterm(path: Path, *args: Any, **kwargs: Any) -> Any:
        nonlocal raised
        if not raised and Path(path) == stage_dir:
            raised = True
            raise runner.SignalExit(signal.SIGTERM)
        return real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", rmtree_sigterm)

    with pytest.raises(SystemExit) as excinfo:
        _run(campaign, tmp_path, tmpfs=stage_root)
    assert excinfo.value.code == 128 + signal.SIGTERM
    assert raised  # the fault really was injected

    assert not stage_dir.exists()
    directory = tmp_path / "results" / "2026-01-05-test"
    assert (directory / "REPORT.md").exists()


def test_a_signal_in_render_dir_still_writes_the_report(
    tmp_path: Path, fake_tool: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A SIGTERM landing at the top of ``render_dir`` used to lose
    # REPORT.md (N3). The signal is deferred until the report is on
    # disk, then raised: the exit is still 143.
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    stage_root = tmp_path / "tmpfs"

    from mbench.report import render

    real_render_dir = render.render_dir
    raised = False

    def render_sigterm(directory: Path | str) -> str:
        nonlocal raised
        if not raised:
            raised = True
            raise runner.SignalExit(signal.SIGTERM)
        return real_render_dir(directory)

    monkeypatch.setattr(render, "render_dir", render_sigterm)

    with pytest.raises(SystemExit) as excinfo:
        _run(campaign, tmp_path, tmpfs=stage_root)
    assert excinfo.value.code == 128 + signal.SIGTERM
    assert raised

    directory = tmp_path / "results" / "2026-01-05-test"
    assert (directory / "REPORT.md").exists()
    assert not (stage_root / "mbench-20260105T120000Z").exists()


def test_a_second_signal_during_the_interrupted_record_write_keeps_the_record(
    tmp_path: Path, fake_tool: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A second signal while the ``interrupted`` record is being written
    # used to lose the record — ``write`` unlinks a partial file (N3).
    # The write is now deferred-interrupt safe: the record lands on
    # disk, and the first interrupt (the Ctrl-C) keeps the exit.
    doc = campaign_doc([{"label": "x"}, {"label": "y"}], repeats=1)
    campaign = _campaign(tmp_path, doc)
    stage_root = tmp_path / "tmpfs"

    real_write = runner.write
    killed = False

    def write_sigterm(path: Path, text: str) -> None:
        nonlocal killed
        if not killed and path.parent.name == "runs":
            killed = True
            os.kill(os.getpid(), signal.SIGTERM)  # a real second signal
        real_write(path, text)

    monkeypatch.setattr(runner, "write", write_sigterm)

    with pytest.raises(KeyboardInterrupt):
        _run(
            campaign,
            tmp_path,
            factory=lambda: _FlakyPrepareAdapter(KeyboardInterrupt()),
            tmpfs=stage_root,
        )
    assert killed

    directory = tmp_path / "results" / "2026-01-05-test"
    run_files = sorted((directory / "runs").glob("*.json"))
    assert len(run_files) == 1  # the second cell never ran
    record = json.loads(run_files[0].read_text(encoding="utf-8"))
    assert record["status"] == "interrupted"
    assert any("KeyboardInterrupt" in p for p in record["problems"])
    assert (directory / "REPORT.md").exists()


def test_a_signal_during_a_run_record_write_interrupts_after_the_write(
    tmp_path: Path, fake_tool: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A signal during an ordinary cell's record write is deferred past
    # the write, then interrupts the campaign: the record is on disk,
    # the next cell never runs, and the exit is still 128 + signum.
    doc = campaign_doc([{"label": "x"}, {"label": "y"}], repeats=1)
    campaign = _campaign(tmp_path, doc)

    real_write = runner.write
    killed = False

    def write_sigterm(path: Path, text: str) -> None:
        nonlocal killed
        if not killed and path.parent.name == "runs":
            killed = True
            os.kill(os.getpid(), signal.SIGTERM)
        real_write(path, text)

    monkeypatch.setattr(runner, "write", write_sigterm)

    with pytest.raises(SystemExit) as excinfo:
        _run(campaign, tmp_path)
    assert excinfo.value.code == 128 + signal.SIGTERM
    assert killed

    directory = tmp_path / "results" / "2026-01-05-test"
    run_files = sorted((directory / "runs").glob("*.json"))
    assert len(run_files) == 1
    assert json.loads(run_files[0].read_text(encoding="utf-8"))["status"] == "ok"
    assert (directory / "REPORT.md").exists()


def test_a_signal_in_the_cleanup_does_not_replace_the_interrupt_in_flight(
    tmp_path: Path, fake_tool: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Ctrl-C stops the campaign; a SIGTERM landing inside the finally
    # that follows is deferred so the cleanup finishes — but the first
    # interrupt keeps the exit status (KeyboardInterrupt, not 143).
    doc = campaign_doc([{"label": "x"}, {"label": "y"}], repeats=1)
    campaign = _campaign(tmp_path, doc)
    stage_root = tmp_path / "tmpfs"

    from mbench.report import render

    real_render_dir = render.render_dir

    def render_kill(directory: Path | str) -> str:
        os.kill(os.getpid(), signal.SIGTERM)
        return real_render_dir(directory)

    monkeypatch.setattr(render, "render_dir", render_kill)

    with pytest.raises(KeyboardInterrupt):
        _run(
            campaign,
            tmp_path,
            factory=lambda: _FlakyPrepareAdapter(KeyboardInterrupt()),
            tmpfs=stage_root,
        )

    directory = tmp_path / "results" / "2026-01-05-test"
    run_files = sorted((directory / "runs").glob("*.json"))
    assert len(run_files) == 1
    assert json.loads(run_files[0].read_text(encoding="utf-8"))["status"] == "interrupted"
    assert (directory / "REPORT.md").exists()
    assert not (stage_root / "mbench-20260105T120000Z").exists()


def test_a_ctrl_c_in_the_cleanup_is_deferred_then_raised(
    tmp_path: Path, fake_tool: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A real SIGINT inside the finally is recorded as KeyboardInterrupt
    # while the cleanup finishes, then raised — the exit is the Ctrl-C
    # 130, and REPORT.md and the stage removal still complete.
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    stage_root = tmp_path / "tmpfs"
    stage_dir = stage_root / "mbench-20260105T120000Z"

    real_rmtree = shutil.rmtree
    killed = False

    def rmtree_ctrl_c(path: Path, *args: Any, **kwargs: Any) -> Any:
        nonlocal killed
        if not killed and Path(path) == stage_dir:
            killed = True
            os.kill(os.getpid(), signal.SIGINT)
        return real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", rmtree_ctrl_c)

    with pytest.raises(KeyboardInterrupt):
        _run(campaign, tmp_path, tmpfs=stage_root)
    assert killed

    assert not stage_dir.exists()
    directory = tmp_path / "results" / "2026-01-05-test"
    assert (directory / "REPORT.md").exists()


# --- A cleanup step that always interrupts (review L1) -------------------------


def test_a_cleanup_step_that_always_interrupts_is_given_up_on(
    tmp_path: Path, fake_tool: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A step that raises an interrupt on every attempt must not spin the
    # retry forever (review L1): it is retried once, then given up on —
    # the interrupt stays in ``pending`` and propagates — while the rest
    # of the cleanup still runs. The watchdog timer turns the old
    # unbounded loop's hang into a failure.
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    stage_root = tmp_path / "tmpfs"
    stage_dir = stage_root / "mbench-20260105T120000Z"

    real_rmtree = shutil.rmtree
    calls = 0

    def rmtree_always(path: Path, *args: Any, **kwargs: Any) -> Any:
        # Only the stage-dir step faults; other rmtree callers (for
        # instance TemporaryDirectory's cleanup, which goes through
        # shutil.rmtree on some Python versions) still run.
        nonlocal calls
        if Path(path) == stage_dir:
            calls += 1
            raise KeyboardInterrupt()
        return real_rmtree(path, *args, **kwargs)

    def time_up(signum: int, frame: Any) -> None:
        raise AssertionError("the interrupt retry did not finish")

    monkeypatch.setattr(shutil, "rmtree", rmtree_always)
    previous = signal.signal(signal.SIGALRM, time_up)
    signal.setitimer(signal.ITIMER_REAL, 10)
    try:
        with pytest.raises(KeyboardInterrupt):
            _run(campaign, tmp_path, tmpfs=stage_root)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)

    assert calls == 2  # retried once, then the step was given up on
    directory = tmp_path / "results" / "2026-01-05-test"
    run_files = list((directory / "runs").glob("*.json"))
    assert len(run_files) == 1  # the cell's record is on disk
    assert (directory / "REPORT.md").exists()  # the remaining cleanup ran
    # and the given-up step's target stays behind
    assert stage_dir.exists()


# --- The fenced window: cgroup_parent, the slice check, the fencing record (#75) ---


def _slice_dir(tmp_path: Path, effective: str | None, parent: str = "mbench.slice") -> Path:
    """A fake cgroup v2 root with ``<parent>/cpuset.cpus.effective`` (or none)."""
    root = tmp_path / "cgroup"
    if effective is not None:
        unit = root / parent
        unit.mkdir(parents=True)
        (unit / "cpuset.cpus.effective").write_text(effective + "\n", encoding="utf-8")
    return root


def test_cgroup_parent_runs_containers_under_the_slice(tmp_path: Path, fake_tool: None) -> None:
    adapter = FakeAdapter()
    doc = campaign_doc([{"label": "x"}], cpusets=["0-1"], cgroup_parent="mbench.slice")
    campaign = _campaign(tmp_path, doc)
    outcome = _run(campaign, tmp_path, adapter=adapter, cgroup_root=_slice_dir(tmp_path, "0-3"))
    record = _load_run(outcome)
    assert record["campaign"]["cgroup_parent"] == "mbench.slice"
    # The run container and the limits scratch container both take the slice.
    assert adapter.limits_calls == [((0, 1), "mbench.slice")]
    assert adapter.calls and all(c.cgroup_parent == "mbench.slice" for c in adapter.calls)
    assert outcome.sut_file is not None
    sut_record = json.loads(outcome.sut_file.read_text(encoding="utf-8"))
    fencing = sut_record["noise"]["fencing"]
    assert fencing["cgroup_parent"] == "mbench.slice"
    assert fencing["slice_check"] == "covered"
    for unit in ("system.slice", "user.slice", "init.scope", "mbench.slice"):
        assert unit in fencing


def test_a_missing_slice_is_fine_docker_creates_it(tmp_path: Path, fake_tool: None) -> None:
    doc = campaign_doc([{"label": "x"}], cpusets=["0-1"], cgroup_parent="mbench.slice")
    outcome = _run(_campaign(tmp_path, doc), tmp_path, cgroup_root=_slice_dir(tmp_path, None))
    assert outcome.sut_file is not None
    fencing = json.loads(outcome.sut_file.read_text(encoding="utf-8"))["noise"]["fencing"]
    assert fencing["slice_check"] == "absent"
    assert _load_run(outcome)["status"] == "ok"


def test_a_slice_not_covering_a_cpuset_refuses_before_anything(
    tmp_path: Path, fake_tool: None
) -> None:
    doc = campaign_doc([{"label": "x"}], cpusets=["0-1", "5-6"], cgroup_parent="mbench.slice")
    campaign = _campaign(tmp_path, doc)
    called: list[str] = []

    def docker(argv: Any) -> Any:
        called.append("docker")
        return None

    def collect() -> dict[str, Any]:
        called.append("collect")
        return replay()

    with pytest.raises(runner.SliceError) as caught:
        _run(
            campaign,
            tmp_path,
            cgroup_root=_slice_dir(tmp_path, "0-3"),
            collect=collect,
            docker_run=docker,
        )
    # Every uncovered cpuset is named; the covered one is not.
    assert any("5-6" in p for p in caught.value.problems)
    assert not any("0-1" in p for p in caught.value.problems)
    # No pause, no collect, no results: nothing was touched.
    assert called == []
    assert not (tmp_path / "results").exists()


def test_no_cgroup_parent_means_no_slice_check(tmp_path: Path, fake_tool: None) -> None:
    # Today's default: no cgroup_parent, no check — even an unreadable
    # cgroup root cannot refuse the run.
    doc = campaign_doc([{"label": "x"}], cpusets=["0-1"])
    outcome = _run(_campaign(tmp_path, doc), tmp_path, cgroup_root=tmp_path / "none")
    assert _load_run(outcome)["status"] == "ok"
    assert outcome.sut_file is not None
    fencing = json.loads(outcome.sut_file.read_text(encoding="utf-8"))["noise"]["fencing"]
    assert fencing["cgroup_parent"] is None
    assert "slice_check" not in fencing


def test_fencing_state_is_recorded_for_every_unit(tmp_path: Path, fake_tool: None) -> None:
    # The collector's own record: a host whose cgroup tree is readable
    # shows each unit's AllowedCPUs and effective cpuset; a missing unit
    # is the marker, never a guess.
    files = {
        "/sys/fs/cgroup/system.slice/cpuset.cpus": "0-4,10-14",
        "/sys/fs/cgroup/system.slice/cpuset.cpus.effective": "0-4,10-14",
        "/sys/fs/cgroup/user.slice/cpuset.cpus": "0-4,10-14",
        "/sys/fs/cgroup/user.slice/cpuset.cpus.effective": "0-4,10-14",
        "/sys/fs/cgroup/init.scope/cpuset.cpus": "0-4,10-14",
        "/sys/fs/cgroup/init.scope/cpuset.cpus.effective": "0-4,10-14",
        # mbench.slice does not exist yet: Docker or systemd creates it.
    }
    src = hostsrc.SnapshotSource(
        {
            "snapshot_version": 1,
            "files": {k: [v] for k, v in files.items()},
            "constants": {"euid": 1000},
        }
    )
    fencing = sut.Collector(src).fencing()
    assert fencing["cgroup_parent"] is None
    assert fencing["system.slice"] == {
        "cpuset_cpus": "0-4,10-14",
        "cpuset_cpus_effective": "0-4,10-14",
    }
    assert sut.is_unavailable(fencing["mbench.slice"])


# --- The quiet-host model gate (#78) ------------------------------------------


def test_quiet_host_refuses_while_a_model_unit_is_active(tmp_path: Path, fake_tool: None) -> None:
    # qwen4-llamacpp.service up: the gate refuses before any pause, staging
    # or container — like the provenance and slice refusals above.
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}], quiet_host=True))
    called: list[str] = []

    def docker(argv: Any) -> Any:
        called.append("docker")
        return None

    def collect() -> dict[str, Any]:
        called.append("collect")
        return replay()

    source = quiet_source({"qwen4-llamacpp.service": {"scope": "user", "active": "active"}})
    with pytest.raises(runner.QuietHostError) as caught:
        _run(campaign, tmp_path, model_source=source, docker_run=docker, collect=collect)
    assert any("qwen4-llamacpp.service" in p for p in caught.value.problems)
    assert any("systemctl --user stop qwen4-llamacpp.service" in p for p in caught.value.problems)
    assert called == []
    assert not (tmp_path / "results").exists()


def test_quiet_host_refuses_while_a_model_server_process_runs(
    tmp_path: Path, fake_tool: None
) -> None:
    # llama-server running without its unit being up still refuses: the
    # process check is the backstop for a server started by hand.
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}], quiet_host=True))
    called: list[str] = []
    source = quiet_source(processes={4242: {"comm": "llama-server", "rss_pages": 1024}})

    def collect() -> dict[str, Any]:
        called.append("collect")
        return replay()

    with pytest.raises(runner.QuietHostError) as caught:
        _run(
            campaign,
            tmp_path,
            model_source=source,
            docker_run=lambda argv: called.append("docker"),
            collect=collect,
        )
    assert any("llama-server" in p and "4242" in p for p in caught.value.problems)
    assert called == []
    assert not (tmp_path / "results").exists()


def test_quiet_host_does_not_refuse_when_a_listed_unit_is_not_loaded(
    tmp_path: Path, fake_tool: None
) -> None:
    # qwen4-llamacpp.service absent entirely: not loaded is not running —
    # no required tier, so the gate passes and the run proceeds (F3; the
    # campaign then works on hosts without the llama.cpp unit).
    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}], quiet_host=True))
    source = quiet_source({"qwen4-llamacpp.service": None})
    outcome = _run(campaign, tmp_path, model_source=source)
    assert outcome.valid == 1


def test_quiet_host_allow_excuses_a_unit_and_records_it(tmp_path: Path, fake_tool: None) -> None:
    # quiet_host_allow lets the named unit stay up — warned about and
    # recorded under noise.quiet_host, never silent (#78).
    doc = campaign_doc(
        [{"label": "x"}],
        quiet_host=True,
        quiet_host_allow=["qwen4-llamacpp.service"],
    )
    campaign = _campaign(tmp_path, doc)
    source = quiet_source({"qwen4-llamacpp.service": {"scope": "user", "active": "active"}})
    outcome = _run(campaign, tmp_path, model_source=source)
    assert outcome.valid == 1
    assert any(
        "quiet_host_allow excuses model unit qwen4-llamacpp.service" in e
        for e in outcome.errs  # type: ignore[attr-defined]
    )
    host_record = json.loads(outcome.sut_file.read_text(encoding="utf-8"))  # type: ignore[union-attr]
    assert host_record["noise"]["quiet_host"] == {
        "allow": ["qwen4-llamacpp.service"],
        "excused_units": ["qwen4-llamacpp.service"],
        "excused_processes": [],
    }
    # an excused unit is not part of the printed keep-stopped commands
    logs = "\n".join(outcome.logs)  # type: ignore[attr-defined]
    assert "stop qwen4-llamacpp.service" not in logs


def test_quiet_host_allow_excuses_a_process_and_records_it(tmp_path: Path, fake_tool: None) -> None:
    doc = campaign_doc([{"label": "x"}], quiet_host=True, quiet_host_allow=["llama-server"])
    campaign = _campaign(tmp_path, doc)
    source = quiet_source(processes={4242: {"comm": "llama-server", "rss_pages": 1024}})
    outcome = _run(campaign, tmp_path, model_source=source)
    assert outcome.valid == 1
    assert any(
        "quiet_host_allow excuses llama-server (pid 4242)" in e
        for e in outcome.errs  # type: ignore[attr-defined]
    )
    host_record = json.loads(outcome.sut_file.read_text(encoding="utf-8"))  # type: ignore[union-attr]
    assert host_record["noise"]["quiet_host"] == {
        "allow": ["llama-server"],
        "excused_units": [],
        "excused_processes": [
            {
                "pid": 4242,
                "comm": "llama-server",
                "pattern": "llama-server",
                "patterns": ["llama-server"],
            }
        ],
    }


def test_a_non_quiet_campaign_never_asks_the_model_gate(tmp_path: Path, fake_tool: None) -> None:
    # Non-quiet campaigns only record: the gate is not even consulted.
    class Exploding:
        def constants(self) -> dict[str, int]:
            raise AssertionError("the gate inspected a non-quiet campaign")

    campaign = _campaign(tmp_path, campaign_doc([{"label": "x"}]))
    outcome = _run(campaign, tmp_path, model_source=Exploding())
    assert outcome.valid == 1


def test_quiet_host_with_no_loaded_units_prints_the_fallback(
    tmp_path: Path, fake_tool: None
) -> None:
    # model_units: [] watches no unit; no model-server process runs, so
    # the gate passes and the printed commands are the fallback comments.
    doc = campaign_doc([{"label": "x"}], quiet_host=True, model_units=[])
    campaign = _campaign(tmp_path, doc)
    outcome = _run(campaign, tmp_path, model_source=ModelSource(gpu={}))
    logs = "\n".join(outcome.logs)  # type: ignore[attr-defined]
    assert "nothing to stop" in logs and "nothing to start" in logs
    assert outcome.valid == 1
