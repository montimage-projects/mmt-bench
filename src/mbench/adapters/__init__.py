"""Adapters: one per tool under test, behind one interface.

``ADAPTERS`` maps the tool name a campaign lists (``tools: [mmt-probe]``) to
its adapter class; the runner (#8) instantiates one per run cell. The P5
tools (Suricata, Snort 3, Zeek) join mmt-probe here; a test registers its
fake here.

``mbench run --image TOOL=REF`` overrides one tool's adapter image for a
run (#84): :func:`parse_image_overrides` validates the flag's
``TOOL=REF`` items and :func:`image_factories` binds them into the
``adapters`` map ``runner.run_campaign`` takes.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from functools import partial
from typing import Protocol, cast

from mbench.adapters.base import Adapter, InvalidValue
from mbench.adapters.mmt_probe import MmtProbeAdapter
from mbench.adapters.snort3 import Snort3Adapter
from mbench.adapters.suricata import SuricataAdapter
from mbench.adapters.zeek import ZeekAdapter

#: Tool name -> adapter class, resolved by ``mbench run``.
ADAPTERS: dict[str, type[Adapter]] = {
    "mmt-probe": MmtProbeAdapter,
    "snort3": Snort3Adapter,
    "suricata": SuricataAdapter,
    "zeek": ZeekAdapter,
}


def parse_image_overrides(
    items: Sequence[str],
    registry: Mapping[str, type[Adapter]] = ADAPTERS,
) -> dict[str, str]:
    """``mbench run --image TOOL=REF`` entries, validated: ``{tool: ref}`` (#84).

    Each item pins the image ``tool``'s cells run on instead of the
    adapter class's default. A malformed item (no ``=``, an empty or
    space-padded side), a repeated tool or a tool no adapter is
    registered for is refused; the ref itself is checked when the
    adapter resolves it (a tag needs the daemon, a ``name@sha256:``
    reference stands alone).
    """
    overrides: dict[str, str] = {}
    for item in items:
        tool, sep, ref = item.partition("=")
        if not sep or not tool or tool != tool.strip() or not ref or ref != ref.strip():
            raise InvalidValue(f"image override {item!r}: not TOOL=REF")
        if tool not in registry:
            raise InvalidValue(
                f"image override {item!r}: {tool!r} is not a tool under test "
                f"({', '.join(sorted(registry))})"
            )
        if tool in overrides:
            raise InvalidValue(f"image override {item!r}: {tool} is overridden twice")
        overrides[tool] = ref
    return overrides


class _ImageCtor(Protocol):
    """The constructor shape ``--image`` binds: the image ref first.

    Every adapter class takes the image reference as its first
    constructor argument (``MmtProbeAdapter(image)``; the P5 adapters
    follow the same convention so the flag covers them too).
    """

    def __call__(self, image: str) -> Adapter: ...


def image_factories(
    overrides: Mapping[str, str],
    registry: Mapping[str, type[Adapter]] = ADAPTERS,
) -> dict[str, Callable[[], Adapter]]:
    """``run_campaign``'s ``adapters`` map with each override's image bound.

    Every registered tool maps to a zero-argument factory, as the runner
    calls it; an overridden tool's factory builds the adapter on the
    given ref, the rest on their defaults. ``overrides`` is validated
    against ``registry`` again — keys that did not come from
    :func:`parse_image_overrides` are refused the same way.
    """
    factories: dict[str, Callable[[], Adapter]] = dict(registry)
    for tool, ref in overrides.items():
        if tool not in registry:
            raise InvalidValue(
                f"image override {tool!r}: not a tool under test ({', '.join(sorted(registry))})"
            )
        factories[tool] = partial(cast(_ImageCtor, registry[tool]), ref)
    return factories
