"""Read-only access to a pinned commit of a local git checkout (#82).

``mbench corpus import`` takes its sources as ``<repo>@<commit>:<dir>`` —
a local clone, the full 40-hex commit it pins, and a directory inside the
commit's tree. Every read goes through ``git ls-tree``/``git show`` on the
pinned commit: the working tree and the index are never read, so a dirty
checkout cannot leak into a corpus. A missing repository, commit or path
is a :class:`SourceError`, always raised before the first capture byte is
written.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

#: The commit pin: the full sha, never a branch or tag name — a name can
#: move and would silently change the corpus.
PIN_RE = re.compile(r"^[0-9a-f]{40}$")


class SourceError(ValueError):
    """A ``--from`` spec that cannot be resolved: bad syntax, missing
    repository, missing commit or missing path."""


@dataclass(frozen=True)
class Source:
    """A ``<repo>@<commit>:<dir>`` import source, verified to resolve."""

    repo: Path
    commit: str
    path: str  # the directory inside the commit's tree ("" = tree root)

    @property
    def name(self) -> str:
        """The repository's directory name — what manifests record."""
        return self.repo.resolve().name

    def describe(self) -> str:
        """The provenance string, e.g. ``mmt-security@<sha>:check/pcap``."""
        return f"{self.name}@{self.commit}:{self.path}"


def _git(repo: Path, *args: str) -> bytes:
    """A ``git -C repo`` read-only plumbing call; its failure is a SourceError."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            check=False,
            timeout=120,
        )
    except OSError as exc:
        raise SourceError(f"{repo}: cannot run git: {exc}") from None
    if proc.returncode != 0:
        detail = proc.stderr.decode(errors="replace").strip().splitlines()
        raise SourceError(f"{repo}: git {' '.join(args[:1])}: {detail[-1] if detail else 'failed'}")
    return proc.stdout


def parse(spec: str) -> Source:
    """Parse and verify ``<repo>@<commit>:<dir>``.

    ``<dir>`` may be empty (the commit's tree root) or use ``repo@commit``
    shorthand is refused: the path part is required so a spec never
    silently means the whole tree.
    """
    match = re.match(r"^(.*)@([0-9a-f]{40}):(.*)$", spec)
    if match is None:
        head, _, tail = spec.partition("@")
        if not tail or not head:
            raise SourceError(
                f"{spec!r}: expected <repo>@<commit>:<dir> — the commit must be the full 40-hex sha"
            )
        pin, sep, _ = tail.partition(":")
        if not PIN_RE.fullmatch(pin):
            raise SourceError(
                f"{spec!r}: expected <repo>@<commit>:<dir> — "
                f"{pin!r} is not a full 40-hex commit sha"
                + ("" if sep else ", and the path after ':' is missing")
            )
        raise SourceError(
            f"{spec!r}: expected <repo>@<commit>:<dir> — the path after ':' is missing"
        )
    repo, commit, path = match.group(1), match.group(2), match.group(3)
    resolved = Path(repo).resolve()
    if not resolved.is_dir():
        raise SourceError(f"{repo}: no such directory")
    # ``rev-parse --verify`` proves the pin is a commit object the clone
    # actually holds; a missing commit fails here, before anything else.
    _git(resolved, "rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}")
    path = path.strip("/")
    if path:
        tree = _git(resolved, "ls-tree", "-d", commit, "--", path)
        if not tree.strip():
            raise SourceError(f"{spec!r}: no such directory at {commit[:12]}: {path}")
    return Source(resolved, commit, path)


def ls_files(source: Source, suffixes: tuple[str, ...]) -> list[str]:
    """The basenames of the blobs under ``source.path`` matching ``suffixes``.

    Directories are skipped (an import source is a flat capture directory),
    and the order is ``git ls-tree``'s — byte order, hence deterministic.
    """
    args = ["ls-tree", "--name-only", source.commit]
    if source.path:
        args += ["--", source.path + "/"]
    out = _git(source.repo, *args)
    names = []
    for line in out.decode().splitlines():
        name = line.rsplit("/", 1)[-1]
        if name.lower().endswith(suffixes):
            names.append(name)
    return names


def read(source: Source, name: str) -> bytes:
    """The bytes of ``source.path/name`` at the pinned commit."""
    path = f"{source.path}/{name}" if source.path else name
    return _git(source.repo, "show", f"{source.commit}:{path}")


def exists(source: Source, name: str) -> bool:
    """Whether ``source.path/name`` is a blob at the pinned commit."""
    path = f"{source.path}/{name}" if source.path else name
    proc = subprocess.run(
        ["git", "-C", str(source.repo), "cat-file", "-e", f"{source.commit}:{path}"],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0
