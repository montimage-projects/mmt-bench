# p1-headline: How many Gbit/s can mmt-probe with all 95 rules process on one X925 core on a benign mix?

> **Question:** How many Gbit/s can mmt-probe with all 95 rules process on one X925 core on a benign mix?
> **Verdict:** On this SUT, **mmt-probe** (recommended, 1 thread(s), Cortex-X925) reached a median **1.122 Gbit/s**, 93.75% CI 1.11-1.132 (0.405 Mpps) on `c-benign` — the cell the campaign's verdict names.

mode `offline` · repeats 5 · timeout 2400.0 s · quiet host requested

SUT `sha256:90d793738a3b738118eae410d2c1556b27ed65c99e1640418d967c66b93c9594`

## Setup

| field | value |
| --- | --- |
| host | sut |
| architecture | aarch64 |
| machine | ? ? |
| cpu | Cortex-A725 x10 (cpus 0-4,10-14, performance), Cortex-X925 x10 (cpus 5-9,15-19, performance) |
| memory | 119.7 GiB |
| nics | enP2p1s0f0np0, enP2p1s0f1np1, enP7s7, enp1s0f0np0, enp1s0f1np1, wlP9s9 |
| distro | {"id": "ubuntu", "version_id": "24.04", "pretty_name": "Ubuntu 24.04.4 LTS"} |
| kernel | 6.17.0-1032-nvidia (#32-Ubuntu SMP PREEMPT_DYNAMIC Wed Aug 19 17:40:46 UTC 2026) |
| docker | 29.2.1 |
| vllm stopped | True |

## Results — Cortex-A725

| corpus | tool | ruleset | profile | threads | cpuset | core type | passes ok | Gbit/s median (IQR) | Mpps median (IQR) | cycles/pkt | CV % | background | detection | run |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| c-benign | mmt-probe | r-all | recommended | 1 | 0 | Cortex-A725 | 5/5 | 0.514 (0.0067) | 0.186 (0.0025) | 1.565e+04 (224.1) | 1.2% | — | — | `20261202T105652Z-013-mmt-probe-c-benign-r-all-recommended-t1-c0.json` |
| c-benign | mmt-probe | r-all | recommended | 2 | 0-3 | Cortex-A725 | 5/5 | 0.6392 (0.0043) | 0.231 (0.0016) | 1.897e+04 (1407) | 0.6% | — | — | `20261202T105652Z-015-mmt-probe-c-benign-r-all-recommended-t2-c0-3.json` |
| c-benign | mmt-probe | r-all | recommended | 4 | 0-4,10 | Cortex-A725 | 5/5 | 0.6633 (0.0046) | 0.239 (0.0017) | 2.317e+04 (1965) | 1.4% | — | — | `20261202T105652Z-017-mmt-probe-c-benign-r-all-recommended-t4-c0-4_10.json` |
| c-benign | mmt-probe | r-all | recommended | 8 | 0-4,10-14 | Cortex-A725 | 5/5 | 0.8416 (0.0117) | 0.304 (0.0043) | 2.621e+04 (5591) | 1.0% | — | — | `20261202T105652Z-019-mmt-probe-c-benign-r-all-recommended-t8-c0-4_10-14.json` |
| c-benign | mmt-probe | r0 | recommended | 0 | 0 | Cortex-A725 | 5/5 | 5.207 (0.0495) | 1.88 (0.0179) | 1744 (108.8) | 0.5% | — | — | `20261202T105652Z-001-mmt-probe-c-benign-r0-recommended-t0-c0.json` |
| c-benign | mmt-probe | r0b | recommended | 0 | 0 | Cortex-A725 | 5/5 | 4.512 (0.015) | 1.63 (0.0054) | 1951 (46.12) | 1.3% | — | — | `20261202T105652Z-007-mmt-probe-c-benign-r0b-recommended-t0-c0.json` |
| c-large | mmt-probe | r-all | recommended | 1 | 0 | Cortex-A725 | 5/5 | 0.9434 (0.0295) | 0.0786 (0.0025) | 3.933e+04 (1164) | 1.7% | — | — | `20261202T105652Z-029-mmt-probe-c-large-r-all-recommended-t1-c0.json` |
| c-large | mmt-probe | r-all | recommended | 2 | 0-3 | Cortex-A725 | 5/5 | 1.504 (0.0291) | 0.125 (0.0024) | 5.579e+04 (2984) | 1.4% | — | — | `20261202T105652Z-031-mmt-probe-c-large-r-all-recommended-t2-c0-3.json` |
| c-large | mmt-probe | r-all | recommended | 4 | 0-4,10 | Cortex-A725 | 5/5 | 2.455 (0.0192) | 0.205 (0.0016) | 6.012e+04 (2178) | 0.5% | — | — | `20261202T105652Z-033-mmt-probe-c-large-r-all-recommended-t4-c0-4_10.json` |
| c-large | mmt-probe | r-all | recommended | 8 | 0-4,10-14 | Cortex-A725 | 5/5 | 2.949 (0.1397) | 0.246 (0.0116) | 7.04e+04 (9530) | 6.6% ⚠ rerun | — | — | `20261202T105652Z-035-mmt-probe-c-large-r-all-recommended-t8-c0-4_10-14.json` |
| c-large | mmt-probe | r0 | recommended | 0 | 0 | Cortex-A725 | 5/5 | 13.25 (0.5527) | 1.1 (0.0461) | 3501 (39.46) | 2.1% | — | — | `20261202T105652Z-005-mmt-probe-c-large-r0-recommended-t0-c0.json` |
| c-large | mmt-probe | r0b | recommended | 0 | 0 | Cortex-A725 | 5/5 | 12.34 (0.0929) | 1.03 (0.0078) | 3743 (365.3) | 1.5% | — | — | `20261202T105652Z-011-mmt-probe-c-large-r0b-recommended-t0-c0.json` |
| c-small | mmt-probe | r-all | recommended | 1 | 0 | Cortex-A725 | 5/5 | 0.0477 (0.0001) | 0.0931 (0.0002) | 3.008e+04 (70.77) | 0.4% | — | — | `20261202T105652Z-021-mmt-probe-c-small-r-all-recommended-t1-c0.json` |
| c-small | mmt-probe | r-all | recommended | 2 | 0-3 | Cortex-A725 | 5/5 | 0.0768 (0.0004) | 0.15 (0.0008) | 4.108e+04 (155) | 0.9% | — | — | `20261202T105652Z-023-mmt-probe-c-small-r-all-recommended-t2-c0-3.json` |
| c-small | mmt-probe | r-all | recommended | 4 | 0-4,10 | Cortex-A725 | 5/5 | 0.145 (0.0002) | 0.283 (0.0004) | 4.097e+04 (869) | 0.2% | — | — | `20261202T105652Z-025-mmt-probe-c-small-r-all-recommended-t4-c0-4_10.json` |
| c-small | mmt-probe | r-all | recommended | 8 | 0-4,10-14 | Cortex-A725 | 5/5 | 0.2874 (0.0117) | 0.561 (0.0228) | 3.473e+04 (1165) | 4.6% | — | — | `20261202T105652Z-027-mmt-probe-c-small-r-all-recommended-t8-c0-4_10-14.json` |
| c-small | mmt-probe | r0 | recommended | 0 | 0 | Cortex-A725 | 5/5 | 1.622 (0.0061) | 3.17 (0.012) | 987.1 (31.28) | 3.0% | — | — | `20261202T105652Z-003-mmt-probe-c-small-r0-recommended-t0-c0.json` |
| c-small | mmt-probe | r0b | recommended | 0 | 0 | Cortex-A725 | 5/5 | 1.315 (0.0079) | 2.57 (0.0154) | 1201 (24.02) | 0.9% | — | — | `20261202T105652Z-009-mmt-probe-c-small-r0b-recommended-t0-c0.json` |

## Results — Cortex-X925

| corpus | tool | ruleset | profile | threads | cpuset | core type | passes ok | Gbit/s median (IQR) | Mpps median (IQR) | cycles/pkt | CV % | background | detection | run |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| c-benign | mmt-probe | r-all | recommended | 1 | 5 | Cortex-X925 | 5/5 | 1.122 (0.0105) | 0.405 (0.0038) | 1.03e+04 (113.6) | 0.8% | — | — | `20261202T105652Z-012-mmt-probe-c-benign-r-all-recommended-t1-c5.json` |
| c-benign | mmt-probe | r-all | recommended | 2 | 5-8 | Cortex-X925 | 5/5 | 1.37 (0.0046) | 0.495 (0.0016) | 1.195e+04 (335.7) | 0.4% | — | — | `20261202T105652Z-014-mmt-probe-c-benign-r-all-recommended-t2-c5-8.json` |
| c-benign | mmt-probe | r-all | recommended | 4 | 5-9,15 | Cortex-X925 | 5/5 | 1.415 (0.0002) | 0.511 (0.0001) | 1.584e+04 (1360) | 1.0% | — | — | `20261202T105652Z-016-mmt-probe-c-benign-r-all-recommended-t4-c5-9_15.json` |
| c-benign | mmt-probe | r-all | recommended | 8 | 5-9,15-19 | Cortex-X925 | 5/5 | 1.704 (0.023) | 0.615 (0.0083) | 1.726e+04 (3469) | 2.9% | — | — | `20261202T105652Z-018-mmt-probe-c-benign-r-all-recommended-t8-c5-9_15-19.json` |
| c-benign | mmt-probe | r0 | recommended | 0 | 5 | Cortex-X925 | 5/5 | 9.925 (0.1302) | 3.58 (0.047) | 1317 (59.52) | 0.9% | — | — | `20261202T105652Z-000-mmt-probe-c-benign-r0-recommended-t0-c5.json` |
| c-benign | mmt-probe | r0b | recommended | 0 | 5 | Cortex-X925 | 5/5 | 9.016 (0.0321) | 3.26 (0.0116) | 1439 (80.76) | 0.7% | — | — | `20261202T105652Z-006-mmt-probe-c-benign-r0b-recommended-t0-c5.json` |
| c-large | mmt-probe | r-all | recommended | 1 | 5 | Cortex-X925 | 5/5 | 1.85 (0.0355) | 0.154 (0.003) | 2.869e+04 (1476) | 1.5% | — | — | `20261202T105652Z-028-mmt-probe-c-large-r-all-recommended-t1-c5.json` |
| c-large | mmt-probe | r-all | recommended | 2 | 5-8 | Cortex-X925 | 5/5 | 2.946 (0.1623) | 0.245 (0.0135) | 4.201e+04 (4748) | 3.1% | — | — | `20261202T105652Z-030-mmt-probe-c-large-r-all-recommended-t2-c5-8.json` |
| c-large | mmt-probe | r-all | recommended | 4 | 5-9,15 | Cortex-X925 | 5/5 | 4.748 (0.0437) | 0.396 (0.0037) | 4.454e+04 (73.48) | 0.9% | — | — | `20261202T105652Z-032-mmt-probe-c-large-r-all-recommended-t4-c5-9_15.json` |
| c-large | mmt-probe | r-all | recommended | 8 | 5-9,15-19 | Cortex-X925 | 5/5 | 5.905 (0.1572) | 0.492 (0.0131) | 5.312e+04 (3895) | 10.4% ⚠ rerun | — | — | `20261202T105652Z-034-mmt-probe-c-large-r-all-recommended-t8-c5-9_15-19.json` |
| c-large | mmt-probe | r0 | recommended | 0 | 5 | Cortex-X925 | 5/5 | 21.07 (0.0176) | 1.76 (0.0014) | 3366 (115.6) | 2.4% | — | — | `20261202T105652Z-004-mmt-probe-c-large-r0-recommended-t0-c5.json` |
| c-large | mmt-probe | r0b | recommended | 0 | 5 | Cortex-X925 | 5/5 | 19.95 (0.1251) | 1.66 (0.0104) | 3540 (269.7) | 2.6% | — | — | `20261202T105652Z-010-mmt-probe-c-large-r0b-recommended-t0-c5.json` |
| c-small | mmt-probe | r-all | recommended | 1 | 5 | Cortex-X925 | 5/5 | 0.1052 (0.0013) | 0.205 (0.0027) | 1.918e+04 (332.2) | 0.9% | — | — | `20261202T105652Z-020-mmt-probe-c-small-r-all-recommended-t1-c5.json` |
| c-small | mmt-probe | r-all | recommended | 2 | 5-8 | Cortex-X925 | 5/5 | 0.1519 (0.0039) | 0.297 (0.0076) | 2.876e+04 (455) | 1.7% | — | — | `20261202T105652Z-022-mmt-probe-c-small-r-all-recommended-t2-c5-8.json` |
| c-small | mmt-probe | r-all | recommended | 4 | 5-9,15 | Cortex-X925 | 5/5 | 0.3053 (0.0034) | 0.596 (0.0065) | 2.642e+04 (855.6) | 2.9% | — | — | `20261202T105652Z-024-mmt-probe-c-small-r-all-recommended-t4-c5-9_15.json` |
| c-small | mmt-probe | r-all | recommended | 8 | 5-9,15-19 | Cortex-X925 | 5/5 | 0.6664 (0.0037) | 1.3 (0.0073) | 2.2e+04 (1241) | 2.2% | — | — | `20261202T105652Z-026-mmt-probe-c-small-r-all-recommended-t8-c5-9_15-19.json` |
| c-small | mmt-probe | r0 | recommended | 0 | 5 | Cortex-X925 | 5/5 | 3.107 (0.0315) | 6.07 (0.0614) | 757 (11.56) | 0.8% | — | — | `20261202T105652Z-002-mmt-probe-c-small-r0-recommended-t0-c5.json` |
| c-small | mmt-probe | r0b | recommended | 0 | 5 | Cortex-X925 | 5/5 | 2.648 (0.017) | 5.17 (0.0331) | 856.5 (28.82) | 1.3% | — | — | `20261202T105652Z-008-mmt-probe-c-small-r0b-recommended-t0-c5.json` |

Median over the measured passes of each run; the warm-up pass is never counted. A cell flagged ⚠ rerun has a coefficient of variation over 5% (methodology: rerun before comparing). The verdict's Gbit/s interval is the order-statistic confidence interval for the median with its exact level at n ≥ 5 measured passes, else the range, labelled (methodology). Bytes are captured bytes — the pcap's incl_len, Ethernet header included, no wire overhead — and Gbit/s and Mpps divide them by the tool's own processing interval where it reports one (each pass's timing.basis says which). The background column is the largest background share a measured pass saw on its pinned cores — the /proc/stat jiffies burned there by anything but the tool — and `⚠ >5%` flags a cell over the methodology's 5 % background limit: rerun it before comparing. A pass too short to resolve the limit shows —, never a clean 0 % (each pass's background record says why).

- cycles/pkt counts the whole pinned cpuset (`perf stat -a -C`): cycles burned on the cell's cores by the tool and anything else scheduled there
