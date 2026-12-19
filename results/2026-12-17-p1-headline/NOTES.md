# p1-headline, 2026-12-17: notes to REPORT.md (#101)

These notes add to `REPORT.md`, which `mbench report` generated. The numbers
come from `runs/*.json` and from the run's local logs.

## Run

- Run 2026-12-17T22:00:02Z–22:08:37Z (23:00–23:09 CET), bench commit
  `4ad1225`: 36/36 runs valid, 5/5 measured passes ok each.
  - `sut.json` records the tree as dirty (`mbench_dirty: true`) only because
    of the uncommitted local-only `c-benign` entries in `corpus/manifest.yaml`,
    which never go into git.
- Image `mmt-bench/mmt-probe:local` = sha256:a61ec72f4352, rebuilt from main
  at 22:30 with the same modules as 2026-12-05:
  - mmt-security 129ce57c;
  - mmt-probe 5e6ca03;
  - mmt-dpi 1.10.3.

  The rules were extracted from that image, and `mbench rules classify
  --check` passed. The 2026-12-05 image (sha256:ea287821) no longer exists.
- **New series.** The generated `mmt-probe.conf` now sets
  `security.max-instances = 100000` (mmt-probe's shipped value); 2026-12-05
  used 16384. Compare with earlier P1 runs only with that in mind.
- Host during the window:
  - the model units (`qwen4-llamacpp`, `ollama-nimble`,
    `vllm-health-watchdog.timer`) were stopped at 23:00:01, and no GPU
    compute process ran during the window;
  - they were restarted after the window, at 23:20;
  - load average 4.42 at start, from the 22:30 image builds;
  - the cores were not fenced (no cpuset isolation; that needs root): quiet,
    not isolated.
  - The production stack's containers kept running; the harness does not touch
    them.

## Single-thread cells with all rules (clean: every pass under the 5 % per-core background limit)

The `sut_hash` differs from 2026-12-05 (`00cea29c…` against `90d79373…`).
Only the state of the wired 10GBASE-T port (`enP7s7`, not under test)
differs: its link was up then and has been down since 2026-12-11, so the
host runs on Wi-Fi, and one of its IRQ affinities moved. The production
mmt-probe captures on this port, so it saw no traffic during this run; the
runner also paused it during measured passes. The hardware, kernel and OS
are identical, so the comparisons below are made across that NIC-state
change only.

Gbit/s, median of 5 passes:

| cell | 2026-12-05 | 2026-12-17 | change | background |
| --- | --- | --- | --- | --- |
| C-benign X925 (headline) | 1.026 | 1.013 | −1.3 % | 1.8 % |
| C-benign A725 | 0.4644 | 0.464 | −0.1 % | 1.6 % |
| C-small X925 | 0.0901 | 0.0899 | −0.2 % | 1.7 % |
| C-small A725 | 0.0435 | 0.044 | +1.1 % | 0.3 % |
| C-large X925 | 1.533 | 1.577 | +2.9 % | 2.3 % |
| C-large A725 | 0.7952 | 0.7727 | −2.8 % | 3.0 % |

The headline is 1.013 Gbit/s, 93.75 % CI 1.006–1.026 (0.366 Mpps). The
single-thread cells are within ±3 % of 2026-12-05: raising max-instances to
100000 did not change single-thread throughput measurably on these corpora.

## Not comparable

- All 12 R0 and R0b (security off, engine on without rules) cells exceed the
  5 % background limit (6–30 %).
  - The C-large R0 cells are 13 % (X925, 19.33 against 22.29 Gbit/s) and
    8 % (A725) below 2026-12-05. Their passes last 0.06–0.1 s, too short to
    measure on an unfenced host.
  - The other four R0 cells are within ±2 % of 2026-12-05.
- 17 of the 18 multi-core cells (t2, t4, t8) exceed the background limit; only
  C-small t2 on the A725 cores stays under it. The two C-large t8 cells also
  have a CV over 5 % (`⚠ rerun`).
- `REPORT.md` flags every one of these cells (`⚠ >5%`, `⚠ rerun`).

## Pass lengths

Each measured pass is one read of the capture. 26 of the 36 cells have a
median pass under 2 s, from 0.06 s (C-large R0, X925) to 1.85 s; the headline
cell's is 1.37 s. Short passes make the background share and the CV noisy.

## Follow-up

- A fenced rerun:
  - the cores fenced as in `docs/methodology.md` (root commands, run by Luong);
  - with `replay` (#100) on the short corpora, so every pass lasts at least
    about 2 s.
- C-benign keeps replay 1 (Luong, 2026-12-18).
