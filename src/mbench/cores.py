"""Core-type topology: which CPUs are which core type (issue #10, plan §B5; #57).

dgx-spark is heterogeneous — 10 Cortex-X925 and 10 Cortex-A725. LGram is
heterogeneous the Intel way — 4 P-cores with two SMT threads each and 8
E-cores — and every CPU reports the *same* model name, so the class comes
from sysfs: ``/sys/devices/cpu_core/cpus`` (P) and
``/sys/devices/cpu_atom/cpus`` (E). A committed campaign file never names
CPU numbers: a ``core:<fragment>`` cpuset item is resolved at load time
against the host's own topology — the same ``lscpu -p=CPU,MODELNAME`` the
SUT collector reads, plus the sysfs cpu classes — so the pinning the run
records is the pinning the record documents. The core *type* is safe to
commit; the numbers are a property of the host the campaign runs on.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from mbench import hostsrc, sut

#: A symbolic cpuset item: ``core:x925`` selects every CPU of the one core
#: type whose model name contains the fragment (case-insensitive);
#: ``core:x925@3`` selects the first 3 of them, in cpu-number order — the
#: form a cell uses when the question is literally "on n cores of a type".
#: On a hybrid host ``core:p``/``core:e`` name the sysfs cpu classes, and
#: ``core:p1t``/``core:e1t`` keep one hardware thread per physical core.
SELECTOR = re.compile(r"^core:([a-z0-9][a-z0-9._-]*)(?:@([0-9]+))?$")

#: Where the kernel publishes the hybrid cpu classes (Intel). Neither file
#: exists on a uniform host, which then records no class at all.
KIND_FILES = {"p": "/sys/devices/cpu_core/cpus", "e": "/sys/devices/cpu_atom/cpus"}


@dataclass(frozen=True)
class Topology:
    """The host's core topology a ``core:`` selector resolves against.

    ``models``: ``{model name: its sorted cpus}`` — dgx-spark's two Cortex
    types, LGram's single i7-1360P. ``kinds``: ``{"p": cpus, "e": cpus}``
    from the sysfs cpu classes — how a hybrid host splits one model name
    by class (empty where the class files do not exist). ``siblings``:
    ``{cpu: its same-class hardware-thread group}`` from
    ``topology/thread_siblings_list``, so ``core:p1t`` can keep one
    thread per physical core.
    """

    models: Mapping[str, tuple[int, ...]]
    kinds: Mapping[str, tuple[int, ...]] = field(default_factory=dict)
    siblings: Mapping[int, tuple[int, ...]] = field(default_factory=dict)


def by_model(models: Mapping[int, str]) -> dict[str, tuple[int, ...]]:
    """``{model name: its sorted cpus}``, the inverse of :func:`sut.parse_lscpu_models`."""
    grouped: dict[str, list[int]] = {}
    for cpu, name in models.items():
        grouped.setdefault(name, []).append(cpu)
    return {name: tuple(sorted(cpus)) for name, cpus in grouped.items()}


def live(source: hostsrc.Source | None = None) -> Topology:
    """The host's :class:`Topology`: the lscpu model names plus the sysfs classes."""
    src = source if source is not None else hostsrc.LiveSource()
    result = src.run(["lscpu", "-p=CPU,MODELNAME"])
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit status {result.returncode}"
        raise RuntimeError(f"lscpu -p=CPU,MODELNAME failed: {detail}")
    kinds: dict[str, tuple[int, ...]] = {}
    for kind, path in KIND_FILES.items():
        try:
            cpus = tuple(sut.parse_cpulist(src.read(path).strip()))
        except OSError:
            continue  # no class file: a uniform host
        if cpus:
            kinds[kind] = cpus
    siblings: dict[int, tuple[int, ...]] = {}
    for cpus in kinds.values():
        members = set(cpus)
        for n in cpus:
            path = f"/sys/devices/system/cpu/cpu{n}/topology/thread_siblings_list"
            try:
                group = tuple(c for c in sut.parse_cpulist(src.read(path).strip()) if c in members)
            except OSError:
                continue
            siblings[n] = group or (n,)
    return Topology(
        models=by_model(sut.parse_lscpu_models(result.stdout)),
        kinds=kinds,
        siblings=siblings,
    )


def selector(item: str) -> str | None:
    """The fragment of a ``core:<fragment>[@<n>]`` cpuset item, else ``None``."""
    match = SELECTOR.match(item)
    return match.group(1) if match else None


def resolve(item: str, topology: Topology | Mapping[str, tuple[int, ...]]) -> tuple[int, ...]:
    """The cpus a ``core:<fragment>[@<n>]`` cpuset selects.

    On a host whose sysfs cpu classes are known, the reserved names select
    them: ``core:p``/``core:e`` the class's cpus, ``core:p1t``/``core:e1t``
    one hardware thread per physical core (the first cpu of each sibling
    group; without sibling data a ``1t`` select keeps the whole class).
    Otherwise the fragment matches a core type as a case-insensitive
    substring of its model name (``x925`` → ``Cortex-X925``). ``@<n>``
    keeps only the first ``n`` of the selection — deterministic (the
    sorted order), so two runs of one campaign pin the same cores. Raises
    :class:`LookupError` when no type matches, or several do, or ``n`` is
    0 or more than the selection has — a cpuset that might pin the wrong
    cores is never guessed.
    """
    match = SELECTOR.match(item)
    assert match is not None, f"not a core: selector: {item!r}"
    fragment, count = match.group(1), match.group(2)
    if isinstance(topology, Topology):
        models, kinds, siblings = topology.models, topology.kinds, topology.siblings
    else:
        models, kinds, siblings = topology, {}, {}
    name, one_thread = fragment, False
    if fragment.endswith("1t") and fragment[:-2] in KIND_FILES:
        name, one_thread = fragment[:-2], True
    if name in kinds:
        label = fragment
        cpus = _one_thread(kinds[name], siblings) if one_thread else kinds[name]
    else:
        matches = [(n, c) for n, c in models.items() if fragment.lower() in n.lower()]
        if not matches:
            known = ", ".join(sorted(models)) or "(none)"
            raise LookupError(f"cpusets: {item!r}: no core type matches (known: {known})")
        if len(matches) > 1:
            names = ", ".join(sorted(n for n, _ in matches))
            raise LookupError(f"cpusets: {item!r}: ambiguous core type ({names})")
        label, cpus = matches[0]
    if count is None:
        return cpus
    n = int(count)
    if n == 0:
        raise LookupError(f"cpusets: {item!r}: @0 selects no cpu")
    if n > len(cpus):
        raise LookupError(
            f"cpusets: {item!r}: {label} has {len(cpus)} cpu(s), "
            f"cannot select {n} (cpus: {sut.format_cpulist(cpus)})"
        )
    return cpus[:n]


def _one_thread(cpus: tuple[int, ...], siblings: Mapping[int, tuple[int, ...]]) -> tuple[int, ...]:
    """The first cpu of each sibling group: one hardware thread per physical core."""
    picked: list[int] = []
    seen: set[int] = set()
    for n in cpus:
        group = siblings.get(n, (n,))
        if any(m in seen for m in group):
            continue
        picked.append(n)
        seen.update(group)
    return tuple(picked)
