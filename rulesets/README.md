# rulesets

Rule-set definitions per tool (#10). A `rulesets/<id>.yaml` file *describes*
a rule set; the rules themselves — the compiled `.so` files — are never
committed. A campaign names them by id:

```yaml
rulesets: [r0, r0b, r-all]
```

| id | rules | `security.enable` | what it measures |
| --- | --- | --- | --- |
| `r0` | none (`rulesets/empty/`) | `false` | mmt-probe without mmt-security |
| `r0b` | none (`rulesets/empty/`) | `true` | the engine's fixed cost, zero rules |
| `r-all` | the pinned image's 94 rules | `true` | the full security workload |

A definition file holds `tool`, `rules` (the `.so` file or directory,
relative to the repo root), `security.enable`, `allow_empty`, and
`provenance` (source, expected rule count, the extraction command, and
`from_image`). The schema is `src/mbench/schemas/ruleset.schema.json`;
`mbench validate rulesets/<id>.yaml` checks it.

`from_image` (default `true`) declares the rules were extracted from the
image under test: before any pass the run verifies the staging against the
`PROVENANCE.json` the extraction wrote — present, for the same image, with
the same rule-file digests — and is refused otherwise (#66). Set
`provenance.from_image: false` (or `from_image: false` on the campaign's
ruleset item) for a set that is not image-extracted: `r0`/`r0b`'s empty
dir, a hand-made directory, a single `.so` staged for per-rule work.

## The upstream snap-len crash, fixed in the fork

Upstream mmt-probe v1.6.5 (`1e00441a`, the commit the image built before
#42) **segfaults** when the generated config sets `snap-len = 0`: the pcap
worker ring overflows on frames of every size (the review saw it as
`worker_on_start → dpi_alloc_init → file_output_alloc_init` on r0/r0b and
as `__fread_chk ← libpcap` on C-large — the same upstream bug at different
unwind points). The main-thread pipeline (`thread-nb = 0`) does not hit
it. The fork the image now builds (`montimage-projects/mmt-probe`
`main` @ `5e6ca033`) fixes it — the ring elements are sized
by the effective snap length; the published P1 run's image pinned the
same fix at `7f4710d`, the pre-merge `intact-new-features` tip — and
the adapter still writes
`snap-len = 65535`, the explicit full-frame choice that is safe on either
source. r0/r0b run cleanly at every thread count; the campaigns keep them
at t0 anyway as the main-thread baselines.

## R-all is 94 `.so` files, and the engine says 95

Upstream mmt-security (v1.2.20) has 95 XML rules; the pinned fork adds
`57.syn_flood_rate`, so it carries 96. The image the published P1 run
records pin builds `montimage-projects/mmt-security` at
`19be37cbcbe7ab716a8fbc4bcd062c41ea41e7e9`, where DICOM rules 206 and 212
are disabled — `aeacbe0428` moved them out of `rules/` into
`rules/properties_all/` ("false positives on benign traffic"), so they are
never built. It ships **94** `.so` files. The engine's log still says
`verifying 95 rules`: its count includes **rule 84** — "SYNful Knock
implant answer" — a builtin compiled into mmt-security, not a `.so`
(`probe rule_info` over the extracted rules lists it among the 95). So the
P1 headline's "all 95 rules" is what the image actually verifies: the 94
extracted `.so` rules plus the engine's builtin.

## Producing the rules

```sh
tools/docker/mmt-probe/extract-rules.sh   # image's rules -> local/rulesets/mmt-security
```

`local/` is git-ignored; a run's tools record pins the staged rule set by
sha256 (`tree_sha256` over the `.so` files, `PROVENANCE.json` excluded).
`matrix.load` refuses to run `r-all` until the extracted dir holds exactly
the `expect_rules` count, and `mbench run` refuses until `PROVENANCE.json`
matches the image under test — so re-run the script after every rebuild
(#66).
