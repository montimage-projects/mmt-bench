# results

Campaign results, append-only: `results/<date>-<campaign>/{runs/*.json, sut.json,
REPORT.md}`. A result directory is never overwritten. Written by `mbench run` (#8).

Every run embeds its full SUT record (`mbench sut`, #4); a run without a complete
record is invalid and excluded from every table (#8).

A tool-comparison report (mmt vs Suricata vs Snort) is not committed: it stays
under the git-ignored `local/` until it passes the licence and fairness review
(AGENTS.md, design decision 1).

## Published results

Results stay local by default. A campaign's directory is committed only when
Luong decides to publish it, and only after a host-identifier scan of every file
(no MAC or IP addresses, machine-id, UUIDs, serials, home paths or keys; the SUT
record names the host `sut`). Each published directory has its own line in
`.gitignore`. Local-only corpora, such as the private `c-benign` capture, appear
only by label and sha256.

- `2026-12-02-p1-headline/`: the P1 headline (#10), 36 cells on the SUT's
  Cortex-X925 and Cortex-A725 cores, vLLM stopped. `NOTES.md` adds what
  `REPORT.md` does not show: pass lengths, corpora, the rerun, caveats.
- `2026-12-02-p1-headline-rerun/`: the one rerun of the two cells whose CV was
  over 5 % (C-large, R-all, 8 threads), in the same quiet window.
- `2026-12-05-p1-headline/`: the P1 headline on the newer modules (#74), 36
  cells on the same SUT. `NOTES.md` adds the R0 quiet-window gate, the clean
  single-thread cells, and why the multi-core cells are flagged not clean.
- `2026-12-17-p1-headline/`: the P1 headline with `security.max-instances`
  100000 (#101), a new series on the same SUT and modules. `NOTES.md` adds the
  comparison with 2026-12-05, the cells that are not comparable, and the pass
  lengths.

Published 2026-12-02, 2026-12-06 and 2026-12-18 (Luong).
