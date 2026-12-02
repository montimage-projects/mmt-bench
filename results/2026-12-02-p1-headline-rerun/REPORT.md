# p1-headline-rerun: How many Gbit/s can mmt-probe with all 95 rules process on one X925 core on a benign mix?

> **Question:** How many Gbit/s can mmt-probe with all 95 rules process on one X925 core on a benign mix?
> **Verdict:** On this SUT, **mmt-probe** (recommended, 8 thread(s), Cortex-X925) reached a median **5.189 Gbit/s**, 93.75% CI 4.867-6.346 (0.432 Mpps) on `c-large` — the cell the campaign's verdict names.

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
| c-large | mmt-probe | r-all | recommended | 8 | 0-4,10-14 | Cortex-A725 | 5/5 | 2.788 (0.1271) | 0.232 (0.0106) | 7.115e+04 (1.144e+04) | 4.8% | — | — | `20261202T110516Z-001-mmt-probe-c-large-r-all-recommended-t8-c0-4_10-14.json` |

## Results — Cortex-X925

| corpus | tool | ruleset | profile | threads | cpuset | core type | passes ok | Gbit/s median (IQR) | Mpps median (IQR) | cycles/pkt | CV % | background | detection | run |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| c-large | mmt-probe | r-all | recommended | 8 | 5-9,15-19 | Cortex-X925 | 5/5 | 5.189 (0.1489) | 0.432 (0.0124) | 5.462e+04 (1.275e+04) | 10.5% ⚠ rerun | — | — | `20261202T110516Z-000-mmt-probe-c-large-r-all-recommended-t8-c5-9_15-19.json` |

Median over the measured passes of each run; the warm-up pass is never counted. A cell flagged ⚠ rerun has a coefficient of variation over 5% (methodology: rerun before comparing). The verdict's Gbit/s interval is the order-statistic confidence interval for the median with its exact level at n ≥ 5 measured passes, else the range, labelled (methodology). Bytes are captured bytes — the pcap's incl_len, Ethernet header included, no wire overhead — and Gbit/s and Mpps divide them by the tool's own processing interval where it reports one (each pass's timing.basis says which). The background column is the largest background share a measured pass saw on its pinned cores — the /proc/stat jiffies burned there by anything but the tool — and `⚠ >5%` flags a cell over the methodology's 5 % background limit: rerun it before comparing. A pass too short to resolve the limit shows —, never a clean 0 % (each pass's background record says why).

- cycles/pkt counts the whole pinned cpuset (`perf stat -a -C`): cycles burned on the cell's cores by the tool and anything else scheduled there
