"""Rule-set provenance (#66): the staged rules must come from the image under test.

``tools/docker/mmt-probe/extract-rules.sh`` writes ``PROVENANCE.json`` next
to the ``.so`` rules it copies out of the probe image: the image's id, its
``io.montimage.mmt-security.commit`` label, the copied set's digest — one
sorted ``<sha256>  <name>`` line per file, the same lines the rule set's
hash (:func:`mbench.adapters.base.tree_sha256`) hashes — and each file's
own sha256.

Before any pass — before the runner pauses anything or starts a container —
``mbench run`` and ``mbench sweep`` check every security-on ruleset whose
rules come from the image under test: the provenance file exists, its
image id equals the image id the adapter resolved for the run, and the
staged rule files' digest equals the recorded one. A miss refuses the run
with a message naming the image and saying to run ``extract-rules.sh``
again for it.

A ruleset whose rules do not come from an image opts out:
``provenance.from_image: false`` in its ``rulesets/<id>.yaml`` definition,
or ``from_image: false`` on the campaign's ruleset item — the R0 and R0b
sets (``allow_empty``), a hand-made directory, or a single ``.so`` staged
for per-rule work — so the check never blocks them by accident. Either
way the flag lands in the run's tools record under ``ruleset.provenance``,
and ``mbench validate`` cross-checks it against the record's image.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from mbench.adapters.base import (
    DIGEST_PATTERN,
    PROVENANCE_FILE,
    ImageRef,
    Json,
    Ruleset,
)

__all__ = [
    "EXTRACT_COMMAND",
    "PROVENANCE_FILE",
    "ProvenanceError",
    "check",
    "check_xml",
    "provenance_path",
    "xml_digests",
]

#: The command every refusal message names (#66).
EXTRACT_COMMAND = "tools/docker/mmt-probe/extract-rules.sh"

_FILE_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ProvenanceError(ValueError):
    """A run refused: the staged rule files do not come from the image under test.

    ``problems`` lists every ruleset that failed the check; each problem
    says what mismatched, names the image under test and says to run
    ``extract-rules.sh`` again for it.
    """

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


def provenance_path(ruleset: Ruleset) -> Path:
    """Where :data:`PROVENANCE_FILE` sits for a ruleset: inside a directory
    rule set, beside a single-file one."""
    base = ruleset.path if ruleset.path.is_dir() else ruleset.path.parent
    return base / PROVENANCE_FILE


def _hint(image: ImageRef) -> str:
    """The fix every refusal message ends with: re-extract for this image."""
    return f"run {EXTRACT_COMMAND} again for the image under test ({image.ref}, {image.digest})"


def _so_digests(directory: Path) -> dict[str, str]:
    """``name -> sha256`` of a directory's ``.so`` files — the staged set."""
    return {
        item.name: hashlib.sha256(item.read_bytes()).hexdigest()
        for item in directory.glob("*.so")
        if item.is_file() and not item.is_symlink()
    }


def xml_digests(ruleset: Ruleset) -> dict[str, str]:
    """``name -> sha256`` of the ``.xml`` rule sources beside a ruleset's
    ``.so`` files — the extraction keeps them in the same dir, and
    ``PROVENANCE.json``'s ``xml_files`` records their digests (#80 review).
    An empty dict means the extraction has no XML (an old ``extract`` or a
    non-image set): classes then record unknown, never a guess."""
    directory = ruleset.path if ruleset.path.is_dir() else ruleset.path.parent
    return {
        item.name: hashlib.sha256(item.read_bytes()).hexdigest()
        for item in sorted(directory.glob("*.xml"))
        if item.is_file() and not item.is_symlink()
    }


def check_xml(
    ruleset: Ruleset, recorded: Mapping[str, Json] | None, staged: Mapping[str, str]
) -> None:
    """The staged rule XML must be exactly the XML the extraction recorded.

    ``recorded`` is the ``xml_files`` map ``extract-rules.sh`` wrote —
    ``None`` for an extraction that predates it. An absent record only
    passes when the staged dir has no XML either; any XML on either side
    that the other does not have, or a changed file, refuses the
    classification so the recorded digests never describe other XML.
    """
    if recorded is None:
        if staged:
            raise ProvenanceError(
                [
                    f"ruleset {ruleset.id}: the staged rules hold XML "
                    f"({len(staged)} files) but {PROVENANCE_FILE} records none — "
                    f"re-run {EXTRACT_COMMAND} so the extraction records them"
                ]
            )
        return
    if not isinstance(recorded, Mapping) or dict(staged) != dict(recorded):
        diff = _first_diff(dict(staged), recorded if isinstance(recorded, Mapping) else {})
        raise ProvenanceError(
            [
                f"ruleset {ruleset.id}: the staged rule XML differs from the "
                f"extraction{diff} — re-run {EXTRACT_COMMAND} so the "
                f"extraction records them"
            ]
        )


def _first_diff(staged: Mapping[str, str], recorded: Mapping[str, Json]) -> str:
    """The first difference between the staged ``.so`` set and the recorded
    one, phrased for the refusal message ("" when there is none)."""
    for name in sorted(set(staged) | set(recorded)):
        if name not in recorded:
            return f": {name} was added after the extraction"
        if name not in staged:
            return f": {name} is missing from the staged rules"
        if staged[name] != recorded[name]:
            return f": {name} changed ({staged[name]} != {recorded[name]})"
    return ""


def _load(path: Path, ruleset: Ruleset, hint: str) -> Mapping[str, Json]:
    """``PROVENANCE.json`` as a mapping, or a refusal naming why it is unreadable."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ProvenanceError(
            [f"ruleset {ruleset.id}: {path} cannot be read ({exc}) — {hint}"]
        ) from None
    if not isinstance(data, Mapping):
        raise ProvenanceError([f"ruleset {ruleset.id}: {path} is not a JSON object — {hint}"])
    return data


def check(ruleset: Ruleset, image: ImageRef) -> dict[str, Json]:
    """Verify ``ruleset``'s staged files came from ``image``; return the record.

    ``PROVENANCE.json`` must sit beside the rules, name ``image``'s digest
    as its source, and match the staged files' digests — the whole ``.so``
    set for a directory ruleset (the recorded per-file map and the set's
    digest), the file's own sha256 for a single-file one. Anything else
    raises :class:`ProvenanceError`; the returned ``{from_image, image_id,
    digest}`` block is what the tools record's ``ruleset.provenance``
    carries.
    """
    path = provenance_path(ruleset)
    hint = _hint(image)
    if not path.is_file():
        raise ProvenanceError(
            [
                f"ruleset {ruleset.id}: no {PROVENANCE_FILE} beside the staged "
                f"rules ({path}) — {hint}"
            ]
        )
    data = _load(path, ruleset, hint)
    image_id = data.get("image_id")
    if not isinstance(image_id, str) or not DIGEST_PATTERN.match(image_id):
        raise ProvenanceError(
            [f"ruleset {ruleset.id}: {path} records no image id ({image_id!r}) — {hint}"]
        )
    if image_id != image.digest:
        raise ProvenanceError(
            [
                f"ruleset {ruleset.id}: the staged rules were extracted from "
                f"{data.get('image') or 'another image'} ({image_id}), not the "
                f"image under test ({image.ref}, {image.digest}) — {hint}"
            ]
        )
    files = data.get("files")
    if not isinstance(files, Mapping) or not all(
        isinstance(name, str) and isinstance(digest, str) and _FILE_SHA256.match(digest)
        for name, digest in files.items()
    ):
        raise ProvenanceError(
            [f"ruleset {ruleset.id}: {path} records no per-file digests — {hint}"]
        )
    if ruleset.path.is_dir():
        staged = _so_digests(ruleset.path)
        if staged != dict(files):
            raise ProvenanceError(
                [
                    f"ruleset {ruleset.id}: the staged rules differ from the "
                    f"extraction{_first_diff(staged, files)} — {hint}"
                ]
            )
        if ruleset.rule_files is not None:
            # A subset set (#80): the extraction above is verified whole, so
            # each named file's digest already matches; what can still fail
            # is naming a file the extraction does not hold. The set's own
            # sha256 covers the named files alone, not the recorded
            # whole-set digest.
            missing = [name for name in ruleset.rule_files if name not in staged]
            if missing:
                raise ProvenanceError(
                    [
                        f"ruleset {ruleset.id}: {', '.join(missing)} is not in "
                        f"the extraction {path} records — {hint}"
                    ]
                )
        elif ruleset.sha256() != data.get("ruleset_sha256"):
            raise ProvenanceError(
                [
                    f"ruleset {ruleset.id}: the rule set's digest changed "
                    f"({ruleset.sha256()} != {data.get('ruleset_sha256')}) — {hint}"
                ]
            )
    else:
        recorded = files.get(ruleset.path.name)
        have = hashlib.sha256(ruleset.path.read_bytes()).hexdigest()
        if recorded is None:
            raise ProvenanceError(
                [
                    f"ruleset {ruleset.id}: {ruleset.path.name} is not in the "
                    f"extraction {path} records — {hint}"
                ]
            )
        if recorded != have:
            raise ProvenanceError(
                [
                    f"ruleset {ruleset.id}: {ruleset.path.name} changed since "
                    f"the extraction ({have} != {recorded}) — {hint}"
                ]
            )
    return {"from_image": True, "image_id": image_id, "digest": ruleset.sha256()}
