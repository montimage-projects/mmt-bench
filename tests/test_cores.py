"""``mbench.cores`` (#10): ``core:<fragment>`` cpusets resolved from lscpu.

The topology is the sanitised dgx-spark snapshot (Cortex-A725 on the even
cluster, Cortex-X925 on the odd): a committed campaign names the core
*type*, and the resolution — and the recorded cpulist — is derived on the
host the campaign runs on. ``core:p``/``core:e`` (#57) resolve the same
way on a hybrid Intel host, from the sysfs cpu classes.
"""

from __future__ import annotations

import pytest
from sutfixtures import command_stdout, source

from mbench import cores, hostsrc, sut

MODELS = sut.parse_lscpu_models(command_stdout("lscpu", "-p=CPU,MODELNAME"))
TOPOLOGY = cores.by_model(MODELS)

#: LGram (#57): 4 P-cores x 2 SMT threads (0-7), 8 E-cores (8-15); every cpu
#: reports the same model name, so P vs E comes from the sysfs cpu classes.
LGRAM = cores.Topology(
    models={"13th Gen Intel(R) Core(TM) i7-1360P": tuple(range(16))},
    kinds={"p": tuple(range(8)), "e": tuple(range(8, 16))},
    siblings={n: (n - n % 2, n - n % 2 + 1) if n < 8 else (n,) for n in range(16)},
)


def test_the_fixture_topology_is_the_two_core_types() -> None:
    assert TOPOLOGY == {
        "Cortex-A725": (0, 1, 2, 3, 4, 10, 11, 12, 13, 14),
        "Cortex-X925": (5, 6, 7, 8, 9, 15, 16, 17, 18, 19),
    }


def test_live_reads_the_same_lscpu_the_sut_reads() -> None:
    topo = cores.live(source())
    assert topo.models == TOPOLOGY
    assert topo.kinds == {}  # no cpu_core/cpu_atom classes on dgx-spark


def test_live_records_models_kinds_and_sibling_groups() -> None:
    files = {
        "/sys/devices/cpu_core/cpus": ["0-2"],
        "/sys/devices/cpu_atom/cpus": ["8-9"],
    }
    stdout = "".join(f"{n},Model X\n" for n in (0, 1, 2, 8, 9))
    for n, siblings in ((0, "0-1"), (1, "0-1"), (2, "2-3"), (8, "8"), (9, "9")):
        files[f"/sys/devices/system/cpu/cpu{n}/topology/thread_siblings_list"] = [siblings]
    data = {
        "snapshot_version": 1,
        "constants": {},
        "files": files,
        "dirs": {},
        "links": {},
        "commands": {
            '["lscpu", "-p=CPU,MODELNAME"]': [{"returncode": 0, "stdout": stdout, "stderr": ""}]
        },
    }
    topo = cores.live(hostsrc.SnapshotSource(data))
    assert topo.models == {"Model X": (0, 1, 2, 8, 9)}
    assert topo.kinds == {"p": (0, 1, 2), "e": (8, 9)}
    # cpu2's recorded "2-3" list crosses the class boundary: only the
    # in-class sibling stays.
    assert topo.siblings == {0: (0, 1), 1: (0, 1), 2: (2,), 8: (8,), 9: (9,)}


def test_a_fragment_picks_its_core_type() -> None:
    assert cores.resolve("core:x925", TOPOLOGY) == TOPOLOGY["Cortex-X925"]
    # the fragment is lower-case; matching the model name is case-insensitive
    assert cores.resolve("core:a725", TOPOLOGY) == TOPOLOGY["Cortex-A725"]
    assert cores.resolve("core:cortex-a", TOPOLOGY) == TOPOLOGY["Cortex-A725"]


def test_a_plain_cpulist_is_not_a_selector() -> None:
    assert cores.selector("0-3") is None
    assert cores.selector("") is None
    assert cores.selector("core:x925") == "x925"


def test_a_fragment_matching_nothing_is_an_error() -> None:
    with pytest.raises(LookupError, match="no core type matches"):
        cores.resolve("core:i9", TOPOLOGY)


def test_an_ambiguous_fragment_is_an_error() -> None:
    # "cortex" names both types: never guess which cores a campaign pins.
    with pytest.raises(LookupError, match="ambiguous"):
        cores.resolve("core:cortex", TOPOLOGY)


def test_a_fragment_needs_a_topology() -> None:
    with pytest.raises(LookupError):
        cores.resolve("core:x925", {})


def test_at_n_keeps_the_first_n_cpus_of_the_type() -> None:
    # M1: core:x925@1 pins exactly one CPU of the type — the headline cell's
    # "one X925 core". The order is the sorted cpu numbers, deterministic.
    assert cores.resolve("core:x925@1", TOPOLOGY) == (5,)
    assert cores.resolve("core:x925@3", TOPOLOGY) == (5, 6, 7)
    assert cores.resolve("core:a725@10", TOPOLOGY) == TOPOLOGY["Cortex-A725"]


def test_at_zero_or_over_the_type_is_an_error() -> None:
    with pytest.raises(LookupError, match="@0"):
        cores.resolve("core:x925@0", TOPOLOGY)
    with pytest.raises(LookupError, match="cannot select 11"):
        cores.resolve("core:x925@11", TOPOLOGY)


def test_at_n_still_rejects_an_ambiguous_fragment() -> None:
    with pytest.raises(LookupError, match="ambiguous"):
        cores.resolve("core:cortex@2", TOPOLOGY)


# --- the symbolic P/E selectors (#57) --------------------------------------------


def test_kind_selectors_pick_the_sysfs_classes() -> None:
    # every cpu reports the same model name on the hybrid laptop: p/e come
    # from /sys/devices/cpu_core and cpu_atom, not the fragment match.
    assert cores.resolve("core:p", LGRAM) == tuple(range(8))
    assert cores.resolve("core:e", LGRAM) == tuple(range(8, 16))


def test_the_1t_variants_keep_one_hardware_thread_per_physical_core() -> None:
    # P-cores pair their hyperthreads 0-1, 2-3, 4-5, 6-7: p1t keeps the
    # first of each sibling pair so the cell never shares a physical core.
    assert cores.resolve("core:p1t", LGRAM) == (0, 2, 4, 6)
    assert cores.resolve("core:p1t@2", LGRAM) == (0, 2)
    # E-cores have no siblings: e1t is the whole class.
    assert cores.resolve("core:e1t", LGRAM) == tuple(range(8, 16))


def test_at_n_applies_to_kind_selectors() -> None:
    assert cores.resolve("core:p@1", LGRAM) == (0,)
    assert cores.resolve("core:e@4", LGRAM) == (8, 9, 10, 11)


def test_a_kind_selector_needs_the_class_files() -> None:
    # dgx-spark has no cpu_core/cpu_atom: the reserved names raise, they
    # never fall through to the fragment match (review M1).
    with pytest.raises(LookupError, match="p class is not known"):
        cores.resolve("core:p", TOPOLOGY)
    with pytest.raises(LookupError, match="e class is not known"):
        cores.resolve("core:e", TOPOLOGY)
    with pytest.raises(LookupError, match="e class is not known"):
        cores.resolve("core:e1t", TOPOLOGY)


def test_a_uniform_intel_host_never_widens_a_class_selector() -> None:
    # A uniform Intel host ("e" and "p" are substrings of the model name):
    # the class names are reserved and raise instead of selecting all cpus.
    uniform = cores.Topology(
        models={"Intel(R) Core(TM) i7-9700K": tuple(range(8))}, kinds={}, siblings={}
    )
    for item in ("core:p", "core:e", "core:p1t", "core:e1t"):
        with pytest.raises(LookupError, match="class is not known"):
            cores.resolve(item, uniform)
    # while the model fragment still resolves the whole uniform host.
    assert cores.resolve("core:9700k", uniform) == tuple(range(8))


def test_a_class_absent_from_partial_class_data_raises() -> None:
    # kinds known for p but not e: core:e raises like core:e1t — the same
    # question answered one way (review M1).
    partial = cores.Topology(
        models={"M": tuple(range(16))},
        kinds={"p": tuple(range(8))},
        siblings={n: (n - n % 2, n - n % 2 + 1) for n in range(8)},
    )
    assert cores.resolve("core:p", partial) == tuple(range(8))
    with pytest.raises(LookupError, match="e class is not known"):
        cores.resolve("core:e", partial)
    with pytest.raises(LookupError, match="e class is not known"):
        cores.resolve("core:e1t", partial)


def test_a_model_fragment_still_resolves_on_a_hybrid_host() -> None:
    assert cores.resolve("core:1360p", LGRAM) == tuple(range(16))


def test_a_1t_select_needs_the_whole_class_sibling_data() -> None:
    # kinds known, siblings not recorded: a 1t select cannot prove one
    # thread per physical core and raises rather than risk two threads of
    # one physical core (review L4).
    topology = cores.Topology(
        models={"M": tuple(range(16))},
        kinds={"p": tuple(range(8))},
        siblings={},
    )
    with pytest.raises(LookupError, match="thread_siblings_list"):
        cores.resolve("core:p1t", topology)
    # the plain class select does not need sibling data.
    assert cores.resolve("core:p", topology) == tuple(range(8))


def test_a_1t_select_raises_on_a_partial_sibling_list() -> None:
    # cpu2 and cpu3 lost their topology files — they are one physical core,
    # and a silent (n,) fallback would pin both of its threads (review L4).
    siblings = {n: (n - n % 2, n - n % 2 + 1) for n in (0, 1, 4, 5, 6, 7)}
    topology = cores.Topology(
        models={"M": tuple(range(16))},
        kinds={"p": tuple(range(8))},
        siblings=siblings,
    )
    with pytest.raises(LookupError, match="2-3"):
        cores.resolve("core:p1t", topology)
