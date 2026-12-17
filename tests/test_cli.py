"""The ``mbench`` entry point and its subcommands.

``sut`` and ``validate`` are implemented (#4): see test_sut_cli.py.
``corpus`` is implemented (#7): see test_corpus.py.
``run`` and ``report`` are implemented (#8): see test_runner.py and
test_report.py. ``sweep`` is implemented (#17): see test_sweep.py.
``rules`` is implemented (#80): see test_rules.py.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from campaignfiles import campaign_doc, layout
from fakeadapter import FakeAdapter

from mbench import __version__, adapters
from mbench.cli import EXIT_NOT_IMPLEMENTED, SUBCOMMANDS, Subcommand, main

EXPECTED = {"sut", "corpus", "run", "sweep", "rules", "report", "validate"}
EXPECTED_ISSUES = {
    "sut": 4,
    "corpus": 7,
    "run": 8,
    "sweep": 17,
    "rules": 80,
    "report": 8,
    "validate": 4,
}
IMPLEMENTED = {"sut", "corpus", "run", "sweep", "rules", "report", "validate"}
STUBS = [s for s in SUBCOMMANDS if s.name not in IMPLEMENTED]


def test_subcommands_are_the_planned_seven() -> None:
    assert {s.name for s in SUBCOMMANDS} == EXPECTED
    assert {s.name: s.issue for s in SUBCOMMANDS} == EXPECTED_ISSUES
    assert {s.name for s in SUBCOMMANDS if s.implemented} == IMPLEMENTED


def test_help_lists_every_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for name in EXPECTED:
        assert name in out


@pytest.mark.parametrize("sub", STUBS, ids=lambda s: s.name)
def test_stub_exits_non_zero_naming_its_issue(
    sub: Subcommand, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([sub.name]) == EXIT_NOT_IMPLEMENTED
    assert EXIT_NOT_IMPLEMENTED != 0
    err = capsys.readouterr().err
    assert f"mbench {sub.name}: not implemented yet (#{sub.issue})" in err


def test_unknown_option_without_subcommand_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--frobnicate"])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "argv",
    [
        ["--bogus", "sut"],
        ["--bogus", "sweep", "campaigns/smoke.yaml"],
        ["-x", "validate", "sut.json"],
        ["sut", "--bogus"],  # an implemented subcommand parses strictly
        ["validate"],  # validate needs a path
    ],
)
def test_unknown_option_before_subcommand_is_a_usage_error(argv: list[str]) -> None:
    # Only the subcommand's own arguments reach the stub; an unknown global
    # option is still argparse's usage error, not "not implemented".
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2


def test_no_subcommand_prints_help_and_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    assert "usage: mbench" in capsys.readouterr().err


def test_unknown_subcommand_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["frobnicate"])
    assert exc.value.code == 2


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"mbench {__version__}"


def test_module_entry_point() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "mbench", "sweep"], capture_output=True, text=True, check=False
    )
    # Implemented: no arguments is an argparse usage error, not the stub.
    assert proc.returncode == 2
    assert "--param" in proc.stderr


def test_console_script_installed_by_uv_sync() -> None:
    # ``uv sync`` installs the ``mbench`` script next to the venv's interpreter.
    exe = Path(sys.executable).parent / "mbench"
    assert exe.is_file(), f"missing console script {exe}"
    proc = subprocess.run([str(exe), "--help"], capture_output=True, text=True, check=False)
    assert proc.returncode == 0
    for name in EXPECTED:
        assert name in proc.stdout


# --- mbench run --image TOOL=REF (#84) -----------------------------------------


class _ImageAdapter(FakeAdapter):
    """A fake that takes the image ref first, like the real adapters."""

    def __init__(self, image: str = "fake:default") -> None:
        super().__init__()
        self.ref = image


def test_run_image_bad_form_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    # ``TOOL=REF`` — an item without `=`, or with an empty side, is
    # refused before the campaign is even read (``c.yaml`` may not exist).
    for item in ("bare-ref", "=only-ref", "mmt-probe=", "mmt-probe = x"):
        assert main(["run", "c.yaml", "--image", item]) == 2
        assert "TOOL=REF" in capsys.readouterr().err


def test_run_image_unknown_tool_is_a_usage_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["run", "c.yaml", "--image", "no-such-tool=x"]) == 2
    err = capsys.readouterr().err
    assert "no-such-tool" in err and "not a tool under test" in err


def test_run_image_one_override_per_tool(capsys: pytest.CaptureFixture[str]) -> None:
    argv = ["run", "c.yaml", "--image", "mmt-probe=a", "--image", "mmt-probe=b"]
    assert main(argv) == 2
    assert "twice" in capsys.readouterr().err


def test_run_image_must_name_a_cell_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # ``mmt-probe`` is a known tool but this campaign runs only ``fake``
    # cells — an override recorded without effect is refused (#84).
    monkeypatch.setitem(adapters.ADAPTERS, "fake", _ImageAdapter)
    parts = layout(tmp_path, campaign_doc([{"label": "x"}]))
    argv = [
        "run",
        str(parts["campaign_path"]),
        "--manifest",
        str(parts["manifest"]),
        "--image",
        "mmt-probe=x",
    ]
    assert main(argv) == 2
    assert "no cell" in capsys.readouterr().err


def test_run_image_override_lands_in_the_campaign_meta(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The happy path without docker: a registered fake tool takes the
    # override through ``image_factories``; the run record's campaign
    # meta carries it.
    monkeypatch.setitem(adapters.ADAPTERS, "fake", _ImageAdapter)
    parts = layout(tmp_path, campaign_doc([{"label": "x"}]))
    results = tmp_path / "results"
    argv = [
        "run",
        str(parts["campaign_path"]),
        "--manifest",
        str(parts["manifest"]),
        "--results",
        str(results),
        "--image",
        "fake=registry.invalid/fake:1",
    ]
    assert main(argv) == 0
    run = json.loads(next(iter(results.rglob("runs/*.json"))).read_text(encoding="utf-8"))
    assert run["campaign"]["image_overrides"] == {"fake": "registry.invalid/fake:1"}
    assert run["status"] == "ok"


def test_parse_image_overrides_and_factories(monkeypatch: pytest.MonkeyPatch) -> None:
    # The helpers without the CLI: parse maps the repeatable items, the
    # factories map binds each override into a zero-arg adapter factory.
    monkeypatch.setitem(adapters.ADAPTERS, "fake", _ImageAdapter)
    assert adapters.parse_image_overrides([]) == {}
    overrides = adapters.parse_image_overrides(["fake=x", "mmt-probe=y"])
    assert overrides == {"fake": "x", "mmt-probe": "y"}

    factories = adapters.image_factories({"fake": "x"})
    assert set(factories) == set(adapters.ADAPTERS)
    made = factories["fake"]()
    assert isinstance(made, _ImageAdapter)
    assert made.ref == "x"
    # A tool without an override keeps the stock factory object.
    assert factories["mmt-probe"] is adapters.ADAPTERS["mmt-probe"]


# --- mbench run --dry-run and the local/ results rule (#89) ----------------------


def _two_tool_campaign(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """A fake + fake2 campaign mixing a real ruleset and a marker item."""
    monkeypatch.setitem(adapters.ADAPTERS, "fake", _ImageAdapter)
    monkeypatch.setitem(adapters.ADAPTERS, "fake2", _ImageAdapter)
    doc = campaign_doc(
        [{"label": "x"}],
        tools=["fake", "fake2"],
        rulesets=[
            {"id": "rs", "tools": ["fake"]},
            {
                "id": "p5-fake2-l2-eth",
                "tools": ["fake2"],
                "layer": "l2-eth",
                "not_expressible": True,
            },
            {"id": "rs2", "tools": ["fake2"]},
        ],
    )
    return layout(tmp_path, doc)


def test_run_dry_run_lists_every_cell_and_runs_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    parts = _two_tool_campaign(tmp_path, monkeypatch)
    argv = [
        "run",
        str(parts["campaign_path"]),
        "--manifest",
        str(parts["manifest"]),
        "--results",
        str(tmp_path / "results"),
        "--dry-run",
    ]
    assert main(argv) == 0
    captured = capsys.readouterr()
    out, err = captured.out, captured.err
    lines = [line for line in out.splitlines() if line.startswith("cell")]
    # fake x rs + fake2's not-expressible cell + fake2 x rs2 (ruleset order)
    assert len(lines) == 3
    assert "not-expressible" in lines[1] and "p5-fake2-l2-eth" in lines[1]
    assert "3 cells" in err
    assert not (tmp_path / "results").exists()  # nothing was run


def test_run_multi_tool_results_redirect_to_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A two-tool run is a tool-comparison campaign: its results stay out of
    # git under local/results — a plain --results root is redirected; one
    # already under local/ is honoured as given (the P5 pilot's
    # local/p5-pilot, #89).
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    parts = _two_tool_campaign(tmp_path, monkeypatch)
    argv = [
        "run",
        str(parts["campaign_path"]),
        "--manifest",
        str(parts["manifest"]),
    ]
    assert main([*argv, "--results", str(work / "results")]) == 0
    assert "local/results" in capsys.readouterr().err
    assert list((work / "local" / "results").rglob("runs/*.json"))
    capsys.readouterr()
    assert main([*argv, "--results", str(work / "local" / "pilot")]) == 0
    assert list((work / "local" / "pilot").rglob("runs/*.json"))
