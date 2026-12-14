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

## The P2 rule sets (`rulesets/p2/`, generated)

`mbench rules classify` reads the image's `rule_info` over the extracted
rules and writes `mmt-security.classification.yaml` — every rule's id,
`.so` file, category, layer, protocol attributes, event count and
description — plus the rule-set definitions under `p2/` that a P2
campaign names by bare id:

| id | rules | what it measures |
| --- | --- | --- |
| `r-l23` | 25 | link/network-layer rules (arp, icmp, …) |
| `r-l4` | 27 | transport-layer rules (tcp, udp, sctp, …) |
| `r-l7-web` | 8 | web/application rules (http, dtls, http2, …) |
| `r-l7-dicom` | 28 | the DICOM protocol rules |
| `r-l7-5g` | 6 | the 5G rules (ngap, nas_5g, sctp_data, …) |
| `r-single` | 0 | single-event rules (empty on this image) |
| `r-temporal` | 94 | multi-event (`events_count` > 1) rules |
| `r-1`/`r-5`/`r-10`/`r-25`/`r-50` | 1..50 | a nested layer-proportional sweep |
| `r-rule-<id>` (`p2/rules/`) | 1 | one rule alone, for per-rule cost |

Each generated def sets `rule_files` — the subset of `r-all`'s `.so`
files it stages — and `expect_rules` counts the subset. The sweep is
nested, `r-1` ⊂ `r-5` ⊂ `r-10` ⊂ `r-25` ⊂ `r-50` ⊂ `r-all`: one global
priority order is built by Sainte-Laguë apportionment over the layer
counts (each next slot goes to the layer with the highest
`count/(2·taken+1)`, ties by layer name, numeric id inside a layer), and
`r-N` takes its first N rules — house-monotone, so the Alabama paradox
cannot break nesting, and each `r-N` stays within ±1 rule of exact layer
proportion. Rule 84 is classified like any rule but ships no `.so`, so
it has no per-rule set and is not in any `rule_files` (#80).

How a rule classifies: its **layer** is the deepest of its protocol
attributes — the names `rule_info` lists under `variables` — mapped by
the adapter's `_LAYER_*` tables (link/network, transport, or the L7
families web, DICOM and 5G). It is **stateful** when `events_count` > 1:
a rule the engine evaluates across several events, versus a single-event
match. On this image every rule is temporal, so `r-single` is empty and
carries `allow_empty: true` like `r0`/`r0b` — the engine-on zero-rule
point for the single-event slice.

The generated files are never edited by hand: `mbench rules classify`
rewrites them from the image, and `--check` — which the smoke job runs
after the extraction — fails when a committed file differs from a fresh
generation, so a rules update in a rebuilt image is caught before any
run.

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
