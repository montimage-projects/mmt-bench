# p1-headline, 2026-12-02: notes to REPORT.md (#10)

These notes add to `REPORT.md`, which `mbench report` generated. The numbers come from `runs/*.json`, from `../2026-12-02-p1-headline-rerun/`, and from the run's local logs.

Both `REPORT.md` files were re-rendered with `mbench report` at bench commit `81121ad` before publishing. That is a re-render from the same run records, not a new run. The harness had since gained a "background" column (#59, PR #60, then #61/#62), and `mbench validate` checks a report against a fresh render. The only change is that column and its footnote. It shows — for every cell because these runs predate per-core accounting, so they have no background record; the footnote's "too short to resolve" does not apply here. The run records are unchanged.

## Run

- Bench commit: `703514f` (main, #58). `sut.json` records the tree as dirty (`mbench_dirty: true`) only because of the uncommitted local-only `c-benign` entries in `corpus/manifest.yaml`, which never go into git. It ran in one quiet window, 2026-12-02 10:56:52Z to 11:04:22Z, with the rerun at about 11:05Z.
- vLLM was stopped for the whole window: `vllm-qwen.service` and `vllm-health-watchdog.timer` were inactive. `sut.json` records `vllm stopped: True`.
- Host settings:
  - CPU governor `performance`;
  - `perf_event_paranoid` 4, with `perf-mbench` holding `cap_perfmon`;
  - perf counts cycles over the cell's pinned cpuset (`perf stat -a -C`).
- 36/36 cells valid, 0 invalid, 0 failed. Each cell ran 1 warm-up pass and then 5 measured passes. No pass dropped a packet.
- In both measured windows the runner paused the production stack's `mmt-probe` container (`docker pause`, never stop) and unpaused it in its `finally` (#57/#58). The container was `Up (healthy)` afterwards. Luong approved this pause on 2026-12-02.

## Headline

The headline is the C-benign cell: R-all, 1 thread, one Cortex-X925 core (cpu 5).

- Median 1.122 Gbit/s, 93.75 % CI 1.11–1.132, 0.405 Mpps.
- About 10,300 cycles per packet (IQR 114), IPC about 4.75, CV 0.8 %.

C-small and C-large are synthetic. They show how the engine scales and give the per-packet-size bounds; they are not the headline.

## Corpora

- `c-benign` is the anonymised 1-hour local-only capture of the SUT's own traffic, filtered to `ip or ip6 or arp`.
  - sha256 `7a2a76bde191a6c98ba525dd86ae378f0c5f4f11b3cb57d3830ec9369e62ba89`, 501,384 packets.
  - The capture is never committed or published; it is named here by label and sha256 only.
- Its unfiltered parent `c-benign-all` has sha256 `dd085a46ffa4bdf143774dd125aa330868c3fb23ac9314a1e98455b925736738` and 508,584 packets.
  - The filter drops 7,200 frames: 3,600 of EtherType 0x7373, 3,599 STP and 1 of 0x88e1.
  - The anonymisation is `tcprewrite --seed`. It is not prefix-preserving (not crypto-PAn), and the seed is kept out of every record.
- `c-benign` holds 2 malformed IPv6 packets. Every pass processed all 501,384 packets with 0 drops, so they are in the count.
- `c-small` has 1,000,000 packets and `c-large` has 100,000, both synthetic (manifest entries; sha256 in each run record).

## Rulesets and threads

- R0 runs with security off, R0b with the engine on and no rules, and R-all with the pinned image's 94 rules: 96 shipped, minus DICOM 206 and 212, which are disabled. The campaign question says "95 rules"; the count actually loaded is 94.
- R0 and R0b run only at thread-nb 0, the main-thread pipeline. They are baselines, and not part of the thread scaling.
- On C-benign with one X925 core, R-all is about 8.8 times slower than R0 (9.93 → 1.122 Gbit/s). The engine with no rules costs about 9 % (9.93 → 9.02).

## Timing: what a pass measures

- Gbit/s and Mpps divide the captured bytes and packets by the tool's own processing interval (`timing.basis: tool`, `processing_s`).
- Container start-up, the rule load and teardown are excluded from that interval. They appear in `wall_s`, and `overhead_s` is their difference, about 0.19–0.34 s per pass (0.185–0.341 s).
- Passes are short. The median `processing_s` for each cell is listed below, in seconds, with the range over the 5 measured passes:

| corpus | rules | threads | core | processing_s median (range) | wall_s median | alerts per pass |
| --- | --- | --- | --- | --- | --- | --- |
| c-benign | r0 | 0 | X925 | 0.14 (0.14–0.14) | 0.35 | 0 |
| c-benign | r0 | 0 | A725 | 0.27 (0.27–0.27) | 0.49 | 0 |
| c-small | r0 | 0 | X925 | 0.16 (0.16–0.17) | 0.40 | 0 |
| c-small | r0 | 0 | A725 | 0.32 (0.31–0.34) | 0.55 | 0 |
| c-large | r0 | 0 | X925 | 0.06 (0.05–0.06) | 0.30 | 0 |
| c-large | r0 | 0 | A725 | 0.09 (0.09–0.09) | 0.30 | 0 |
| c-benign | r0b | 0 | X925 | 0.15 (0.15–0.15) | 0.40 | 0 |
| c-benign | r0b | 0 | A725 | 0.31 (0.30–0.32) | 0.55 | 0 |
| c-small | r0b | 0 | X925 | 0.19 (0.19–0.20) | 0.40 | 0 |
| c-small | r0b | 0 | A725 | 0.39 (0.39–0.39) | 0.65 | 0 |
| c-large | r0b | 0 | X925 | 0.06 (0.06–0.06) | 0.30 | 0 |
| c-large | r0b | 0 | A725 | 0.10 (0.10–0.10) | 0.35 | 0 |
| c-benign | r-all | 1 | X925 | 1.24 (1.23–1.25) | 1.55 | 1 |
| c-benign | r-all | 1 | A725 | 2.70 (2.66–2.74) | 3.00 | 1 |
| c-benign | r-all | 2 | X925 | 1.01 (1.00–1.02) | 1.30 | 1–3 |
| c-benign | r-all | 2 | A725 | 2.17 (2.16–2.19) | 2.50 | 0–2 |
| c-benign | r-all | 4 | X925 | 0.98 (0.98–1.00) | 1.30 | 0 |
| c-benign | r-all | 4 | A725 | 2.09 (2.08–2.15) | 2.40 | 0–1 |
| c-benign | r-all | 8 | X925 | 0.81 (0.81–0.87) | 1.10 | 0–1 |
| c-benign | r-all | 8 | A725 | 1.65 (1.62–1.66) | 1.95 | 0 |
| c-small | r-all | 1 | X925 | 4.87 (4.80–4.91) | 5.16 | 0 |
| c-small | r-all | 1 | A725 | 10.74 (10.72–10.84) | 11.03 | 0 |
| c-small | r-all | 2 | X925 | 3.37 (3.29–3.43) | 3.66 | 0 |
| c-small | r-all | 2 | A725 | 6.67 (6.59–6.77) | 6.96 | 0 |
| c-small | r-all | 4 | X925 | 1.68 (1.61–1.74) | 2.00 | 0 |
| c-small | r-all | 4 | A725 | 3.53 (3.52–3.54) | 3.85 | 0 |
| c-small | r-all | 8 | X925 | 0.77 (0.74–0.79) | 1.05 | 0 |
| c-small | r-all | 8 | A725 | 1.78 (1.69–1.91) | 2.10 | 0 |
| c-large | r-all | 1 | X925 | 0.65 (0.63–0.65) | 0.95 | 0 |
| c-large | r-all | 1 | A725 | 1.27 (1.27–1.31) | 1.60 | 0 |
| c-large | r-all | 2 | X925 | 0.41 (0.39–0.42) | 0.70 | 0 |
| c-large | r-all | 2 | A725 | 0.80 (0.78–0.81) | 1.10 | 0 |
| c-large | r-all | 4 | X925 | 0.25 (0.25–0.26) | 0.55 | 0 |
| c-large | r-all | 4 | A725 | 0.49 (0.48–0.49) | 0.80 | 0 |
| c-large | r-all | 8 | X925 | 0.20 (0.19–0.26) | 0.50 | 0 |
| c-large | r-all | 8 | A725 | 0.41 (0.36–0.43) | 0.69 | 0 |

- Over all measured passes, processing time ranges from 0.053 s to 10.84 s. C-small and C-large R-all passes last 0.19–10.84 s, and the R0 and R0b passes 0.053–0.39 s.
- At these lengths, a few tens of milliseconds of scheduling noise moves a sub-second pass by several percent. That is the likely cause of the two flagged cells below.

## Variation and the rerun

- 34 of 36 cells have a CV of 5 % or less.
- Two cells were over 5 %, both C-large with R-all at 8 threads, and were rerun once in the same window (`../2026-12-02-p1-headline-rerun/`):
  - A725: 6.6 % → 4.8 % on the rerun (2.788 Gbit/s); usable.
  - X925: 10.4 % → 10.5 % on the rerun (5.189 Gbit/s; first run 5.905). Still unstable. Treat it as noisy; do not compare it.
    - Its passes take about 0.2 s, the shortest R-all passes in the matrix.

## Alerts on C-benign

- With R-all, a C-benign pass raises 0 to 3 alerts. At 1 thread every pass raises exactly 1. With 2, 4 and 8 threads the count varies from pass to pass.
- Throughput is unaffected. The variation is reported here and is not judged as detection: C-benign has no ground truth.

## Background load

- The methodology asks to flag cells with more than 5 % background on their cores. This run cannot answer that cleanly:
  - `mpstat -P ALL 5` samples every 5 s, while most passes last under 2 s;
  - the harness itself works on the unpinned cores, so those cores are no clean reference.
- What was measured:
  - Host-wide busy time over the window was 11–18 %. The 19 production containers stayed up (the mmt stack, two kind clusters, MongoDB instances) and are unpinned; `sut.json` counts 18 running, because Docker leaves the paused `mmt-probe` out of that count. The production `mmt-probe` container was paused.
  - On the cores a cell did not pin, mean busy time was 5.5–23 %, harness included.
- Reading it:
  - Background on the pinned cores cannot be ruled out, so every cell should be read as possibly carrying some background.
  - Run-to-run variation is low (34/36 cells at a CV of 5 % or less), and the headline's median cycles per packet (10,301) match the 2026-11-28 dry run (10,216).
- A cleaner answer needs per-core accounting during each pass. The harness has it since #59 (PR #60, then #61/#62): each measured pass now records the background share of its pinned cores. This run predates it.
