# p1-headline, 2026-12-05: notes to REPORT.md (#74)

These notes add to `REPORT.md`, which `mbench report` generated. The numbers
come from `runs/*.json` and from the run's local logs.

## Run

- Run 2026-12-05T23:00:31Z–23:08:55Z (2026-12-06 00:00–00:09 CET), bench commit
  `c0a7681`: 36/36 runs valid. `sut.json` records the tree as dirty
  (`mbench_dirty: true`) only because of the uncommitted local-only `c-benign`
  entries in `corpus/manifest.yaml`, which never go into git.
- Image `mmt-bench/mmt-probe:local` = sha256:ea287821e5a4:
  - mmt-security 129ce57c (fork main, with the rule 27 fix,
    [montimage-projects/mmt-security#75](https://github.com/montimage-projects/mmt-security/pull/75));
  - mmt-probe 5e6ca03;
  - mmt-dpi 1.10.3.
- The 94 rules were extracted from that image, and the provenance gate (#66)
  accepted them.
- This run measures the newer modules, not the pins of the 2026-12-02 P1.
- Host during the window:
  - load average 2.38 at start, 3.95 at end;
  - the production log store at a mean of 48 % of one core, max 125 %;
  - vLLM (`vllm-qwen.service`) inactive at start and end; REPORT.md's
    `vllm stopped | False` is only because `vllm-health-watchdog.timer`
    stayed active;
  - the production stack's `mmt-probe` container was paused for the window
    (`docker pause`, never stop) and unpaused after, running and healthy.

## Quiet-window gate

Before the full run, the six R0 (security off) t0 cells ran as their own
campaign. The run went ahead only if they were within about 3 % of 2026-12-02
(median |drift| ≤ 3 %, no cell more than 8 % slower).

- Gate result: median |drift| 1.6 %, worst slowdown 1.8 %.
- R0 drift in the full run, against 2026-12-02:

| R0 cell | X925 | A725 |
| --- | --- | --- |
| C-benign | −0.2 % | −0.4 % |
| C-small | −1.6 % | −0.6 % |
| C-large | +5.8 % | +2.4 % |

The 2026-12-02 C-large R0 cells look slow: a later quiet run with the
same 2026-12-02 image (not published) measured them faster, and this
run's C-large R0 is +5.8 % / +2.4 % above them.

## Single-thread cells with all rules (clean: every pass under the 5 % per-core background limit)

Gbit/s, median of 5 passes:

| cell | 2026-12-02 | 2026-12-05 | change | cycles/pkt |
| --- | --- | --- | --- | --- |
| C-benign X925 (headline) | 1.122 | 1.026 | −8.5 % | 10.3k → 11.2k |
| C-benign A725 | 0.514 | 0.464 | −9.6 % | 15.7k → 17.4k |
| C-small X925 | 0.1052 | 0.0901 | −14.4 % | 19.2k → 22.3k |
| C-small A725 | 0.0477 | 0.0435 | −8.8 % | 30.1k → 33.1k |
| C-large X925 | 1.85 | 1.533 | −17.1 % | 28.7k → 33.7k |
| C-large A725 | 0.943 | 0.795 | −15.7 % | 39.3k → 45.0k |

## Multi-core cells (t2, t4, t8)

They are 6–25 % slower than 2026-12-02. They are not clean: all 18
multi-core cells (t2/t4/t8 × 3 corpora × 2 core types) have 3 or more
measured passes over the 5 % background limit, and the cores are not
isolated (#75 tracks the fencing fix).

## Reading

- The rule 27 regression of mmt-security 1efc149 is fixed by
  [montimage-projects/mmt-security#75](https://github.com/montimage-projects/mmt-security/pull/75);
  [montimage-projects/mmt-security#74](https://github.com/montimage-projects/mmt-security/issues/74)
  gives its size.
- The remaining single-thread loss against 2026-12-02 is attributed to
  mmt-security between the two pins, tracked on the fork as
  [montimage-projects/mmt-security#76](https://github.com/montimage-projects/mmt-security/issues/76)
  (which links mmt-bench #74 and #75):
  - most of it is in libmmt_security2 between 19be37c and 129ce57c (the
    alignment fixes 8636a48 / b9929c1);
  - a small part is the cost of rule 27's payload check.
- The probe side was neutral in the 2026-12-04 A/B.
- This reading is an inference from the A/B and the review; this run did not
  isolate it.

The 2026-12-03 and 2026-12-04 runs are not published and are not comparable
measurements: the first mixed the new binary with the old rule files, and the
second ran under host contention.
