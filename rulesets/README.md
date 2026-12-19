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
`.so` file, category, layer, protocol attributes, event count, XML
`delay_max`, class and description — plus the rule-set definitions under
`p2/` that a P2 campaign names by bare id:

| id | rules | what it measures |
| --- | --- | --- |
| `r-l23` | 25 | link/network-layer rules (arp, icmp, …) |
| `r-l4` | 27 | transport-layer rules (tcp, udp, sctp, …) |
| `r-l7-web` | 8 | web/application rules (http, dtls, http2, …) |
| `r-l7-dicom` | 28 | the DICOM protocol rules |
| `r-l7-5g` | 6 | the 5G rules (ngap, nas_5g, sctp_data, …) |
| `r-single` | 50 | simple rules: `delay_max` 0, no cross-packet state |
| `r-temporal` | 25 | complex rules: a `delay_max` bound above zero |
| `r-embedded-state` | 19 | `delay_max` 0 but the embedded C keeps state |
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
families web, DICOM and 5G). Its **class** comes from its XML, not
`events_count` — that field counts the compiled FSM's event slots, so
`events_count > 1` marked all 95 rules temporal (review F1). The image
ships each rule's XML source under `/opt/mmt/security/rules-xml` and the
extraction keeps it beside the `.so`, digested in `PROVENANCE.json`.
`delay_max` is the maximum over every `<property>`/`<operator>`'s bound:

- `temporal` — some bound above zero: mmt-security's *complex rule*
  (`doc/rule.md`), whose FSM instances correlate events across packets.
- `embedded-state` — `delay_max` 0 but `<embedded_functions>` keep
  mutable cross-packet state: a non-const `static`/`__thread` variable
  assigned outside `on_load`/`on_unload`, or `meta.utime` window logic.
- `single` — neither: the engine's *simple rule*, verified per packet.

`stateful` is `class != "single"`; without XML a rule records unknown,
never a guess. The builtin rule 84 has no XML (it is compiled into
mmt-security), so it is classified from a documented constant — single,
it checks fields of one packet. Cases the deterministic detector gets
wrong are corrected in `mmt-security.class-overrides.yaml`, a reviewed
file of `{id, class, reason}` entries (empty on this image: the detector
matches the manual review exactly — 25 temporal, 19 embedded-state, 51
single including builtin 84).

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
sha256 (the `.so` files' digest lines — the `.xml` sources and
`PROVENANCE.json` excluded).
`matrix.load` refuses to run `r-all` until the extracted dir holds exactly
the `expect_rules` count, and `mbench run` refuses until `PROVENANCE.json`
matches the image under test — so re-run the script after every rebuild
(#66).

## Zeek rule sets (#87)

Zeek rules are committed `.zeek` scripts, not image extracts: a zeek
ruleset's `rules` path holds the scripts the adapter stages into the run's
`zeek-scripts/` and passes to `zeek` after the generated prelude. Their
`provenance.from_image` is always `false` — there is nothing in the image
to verify against — and `rule_files` does not apply (it names `.so`
subsets, an mmt-probe concept).

| id | rules | `security.enable` | what it measures |
| --- | --- | --- | --- |
| `zeek-syn-payload` | `rulesets/zeek-syn-payload/` | `true` | the smoke-test script: one `Mbench::Tcp_Syn_With_Payload` notice per TCP SYN carrying payload |
| `zeek-r0` | `rulesets/empty/` | `false` | no detection scripts — the prelude-only baseline |

A zeek rule's id is the `Notice::Type` the script declares (its module
qualifier included), its protocols the event handlers it defines; an alert
is a `notice.log` row with endpoints — a notice without endpoints is
operational, not a detection.

## The P5 layer rules (`rulesets/p5-layers/`, #88)

One detection trigger per network layer — l2-eth, l3-ip, l4-tcp, l4-udp,
l7-http — expressed in each of the four tools: `mmt.xml`, `suricata.rules`,
`snort.rules` (Snort 3), `zeek.zeek`. `p5-layers/mapping.yaml` maps every
layer's trigger to its per-tool file, or to `not-expressible` with the
reason and its evidence when a tool's syntax cannot say it — a different
trigger is never substituted (17/20 cells expressible: l2-eth is
not-expressible for suricata *and* snort3, l4-udp for mmt-probe).
`mbench validate rulesets/p5-layers/mapping.yaml` checks the mapping and
that every named rule file exists.

One not-expressible cell keeps its unusable rule text beside the mapping
for a future pin: `l2-eth/suricata.rules.9x` (`alert arp` arrives with
Suricata 9.0 — commit 232276a, ticket #8313; the pinned 8.0.9 rejects it),
named `.9x` so nothing globbing `*.rules` stages it. The `l7-http` snort
rule is port-agnostic (`service:http` + `http_uri`): it needs a profile
that binds http_inspect to the http service — the shipped snort.lua (the
adapter's `recommended` profile) does via `wizard = default_wizard` plus
the `service = 'http'` binder entry; a minimal profile must keep both,
port bindings alone covering only the ports they name.

The trigger parameters live once in `src/mbench/corpus.py` (the `LAYER_*`
constants); the `c-layers` corpus and these rules read the same values, and
`tests/test_p5_layers.py` checks they stay in sync — and, when docker and
the pinned images are present, loads every expressible rule file in its
tool image (`snort -c snort.lua -R`, `suricata -T -S --init-errors-fatal`,
`zeek -a`, `compile_rule`) so a rule that does not parse fails in CI.
`mbench corpus gen c-layers` writes the `-match`/`-nomatch` corpus pair
each layer's rules are proved against.

The mmt rules compile to `.so` with the toolchain of the pinned probe
image, extended by a scratch image that adds what `compile_rule` needs —
gcc, libc6-dev and the include trees — at the same pins:

```sh
docker build -f tools/docker/rule-compile/Dockerfile \
  --build-arg BASE=mmt-bench/mmt-probe:local -t mmt-bench/mmt-probe:f88 .
tools/docker/rule-compile/compile-layer-rules.sh   # -> local/p5-layers/<layer>.so
```

`local/` is git-ignored like the extracted rules.

## The P3 synthetic rules (`r-syn-*`, #106)

`r-syn-1k` and `r-syn-10k` are mmt-security's own scale-test rules: 1000
and 10000 copies of the same property — `C4_Analyse_03f`, "HTTP using a
port different from 80 and 8080" (a `THEN` of `http.method != ''` with
`tcp.dest_port ∉ {80,8080}`, then any packet) — each with a distinct
`property_id`, generated by mmt-security's `test/gen_xml_HTTP_rules.sh`
at the pinned commit `129ce57c` and compiled by the pinned toolchain
image above. It is how upstream sizes its own perf tests
(`test/script/rules/2.simple.http.*`). The sets are nested: `r-syn-10k`
stages both `.so` files, the first of which is `r-syn-1k`'s whole set —
the 1k→10k delta is added rules, not a different property.

| id | rules | what it measures |
| --- | --- | --- |
| `r-syn-1k` | 1000 (`2.simple.http.1_1000.so`) | the small end of the rule-size axis |
| `r-syn-10k` | 10000 (that file + `2.simple.http.1001_10000.so`) | the large end |

They are never committed. The script reads the generator with `git
show` — the module checkout is never written — runs everything inside
the toolchain container, writes `local/rulesets/mmt-security-syn/`
(git-ignored) and records the `.xml`/`.so` digests in the committed
`rulesets/mmt-security-syn.sha256`; `--check` rebuilds and diffs:

```sh
tools/docker/rule-compile/compile-syn-rules.sh --repo <mmt-security checkout> [--check]
```

`compile_rule -c` stamps the generated C with the build wall-clock three
times (the header comment, `version.created_date`, `BUILD_INFO "date"`);
the script normalises all three before gcc so a rebuild is
byte-identical — the pinned image makes the compiler deterministic and
the clock was the only nondeterminism. `expect_rules` counts the staged
`.so` files (1 and 2), not the rules inside them; the engine's own count
is what the probe log prints (`verifying 1000` / `verifying 10000`).

The rules evaluate against HTTP traffic and fire only where HTTP is off
ports 80/8080: on `c-l7` — whose HTTP is all port-80 — they cost
per-packet evaluation but never alert; on `c-attack` the `10.http.port`
unit (HTTP on port 5000) fires every rule, ~10 alerts per rule per pass
(10k alerts for r-syn-1k, 100k for r-syn-10k on one pass). The
`p3-rules` campaign measures them on `c-attack`.
