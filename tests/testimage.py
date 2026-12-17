"""The image tag the Docker-marked tests build and run (#84).

A test run must never create or replace
:data:`mbench.adapters.mmt_probe.DEFAULT_IMAGE`
(``mmt-bench/mmt-probe:local``): that tag is the image measurements run
on, and published results pin its id. The tests therefore resolve their
own tag — ``MBENCH_TEST_IMAGE`` when set, the test-only ``TEST_IMAGE``
otherwise — and build it only when absent.
"""

from __future__ import annotations

import os

from mbench.adapters.base import InvalidValue
from mbench.adapters.mmt_probe import DEFAULT_IMAGE, Docker, MmtProbeAdapter

#: The tag the Docker tests use when ``MBENCH_TEST_IMAGE`` is unset — a
#: test-only tag, never the measurement tag.
TEST_IMAGE = "mmt-bench/mmt-probe:test"


def image_tag() -> str:
    """The image tag the Docker-marked tests build and run.

    ``MBENCH_TEST_IMAGE`` wins: CI or a developer picks the tag —
    ``:local`` included, but only as an explicit choice. Without it the
    test-only default applies, and a default equal to ``DEFAULT_IMAGE``
    is a bug, refused loudly so the tag measurements pin stays the
    harness's alone (#84).
    """
    explicit = os.environ.get("MBENCH_TEST_IMAGE")
    if explicit:
        return explicit
    if TEST_IMAGE == DEFAULT_IMAGE:
        raise RuntimeError(
            "the default test image must differ from the measurement tag "
            f"{DEFAULT_IMAGE}; set MBENCH_TEST_IMAGE to pick a tag"
        )
    return TEST_IMAGE


def probe_adapter(image: str, docker: Docker) -> MmtProbeAdapter:
    """The probe adapter on ``image``, building that tag first when absent.

    Only a tag the daemon cannot resolve — the ``InvalidValue`` the
    inspect's non-digest answer raises — gets a build; any other failure
    (a missing docker CLI, a malformed ref) is the test's to fail on.
    """
    try:
        return MmtProbeAdapter(image, docker=docker)
    except InvalidValue:
        MmtProbeAdapter.build(image, docker=docker)
        return MmtProbeAdapter(image, docker=docker)
