# campaigns

One YAML file per campaign, each stating one question
([schema](../src/mbench/schemas/campaign.schema.json), checked by
`mbench validate campaigns/<x>.yaml`). `mbench run` expands the campaign's
matrix — tools × rulesets × config profiles × corpus × threads × cpusets —
into one run per cell, writes `results/<date>-<campaign>/` (append-only) and
renders `REPORT.md`. See [docs/design.md](../docs/design.md) §B1 and
[docs/methodology.md](../docs/methodology.md).

```yaml
schema_version: 1
question: does mmt-probe keep line rate on the small-packet set?
tools: [mmt-probe]                # adapter names (mmt-probe, suricata); >1 tool -> local/results
rulesets: [default]               # rulesets/<id>/, rulesets/<id>.so, or {id, path, threads?}
config_profiles: [recommended]    # default; the fair-comparison rule wants both:
                                  #   mmt-probe recommended+tuned; suricata, snort3, zeek recommended+minimal
corpus: [{label: c-small}]        # a manifest label, or {path, sha256, truth?, name?};
                                  #   replay: N (default 1) loops the capture N times per
                                  #   pass so the fastest cell's pass lasts ~2 s (#53)
threads: [0, 1, 2]                # 0: the capture thread does the work
cpusets: ["", "0-3"]              # cpulists, core:<type>[@n] selectors, or {cpuset, threads?}
repeats: 5                        # measured passes per cell, after one warm-up
timeout_s: 30                     # a longer pass is killed, recorded timeout — must also
                                  #   cover a replayed pass's N-times length (#53)
quiet_host: false                 # true: refuse while a model unit/server is up + pause the stack probe
verdict_cell:                     # optional: which cell the verdict answers on
  ruleset: default                #   (default: the fastest measured cell)
  corpus: c-small
  threads: 1
  cpuset: "core:x925@1"           # selectors resolve like cpusets items
```

A ruleset entry's `threads: [...]` keeps the rule set out of the thread
counts it does not name (P1 runs r0/r0b at `thread-nb 0` only — the
main-thread pipeline). A `cpusets` item's `threads` likewise scopes its
cpuset to those counts (P1 pins `core:x925@1` for t0/t1 and `@N+2` for
tN, leaving the probe's reader and output threads room). `verdict_cell`
names the cell the report's verdict answers on — every field must match
a cell's record, else the campaign fails to load; absent, the verdict
names the fastest measured cell.

A `{path, sha256}` corpus entry pins a local capture — including a private one
— by its hash; results name it only by `name` (or the file's stem) and sha256,
never by its path. A `label` entry resolves through `corpus/manifest.yaml`
(`--manifest` selects another) and checks the file against the manifest's pin.

A corpus item's `replay: N` (default 1, #53) runs each pass over the capture
looped N times: the runner builds the looped pcap once per batch on the
tmpfs, shifts every loop's timestamps so they stay monotonic with a gap
longer than every tool's flow/session timeout — each loop is scored from
fresh flow state — and moves loop *k*'s L3 endpoints by
k·`LOOP_TUPLE_SHIFT` (checksums recomputed) so no two loops share a
5-tuple; ports and payloads are never touched. Expected
packets, the declared unreported gap and the ground truth scale by N; the
run record keeps N, the base corpus's sha256 and the looped capture's
sha256. A measured pass should last about 2 s: the report flags every cell
whose median is under it, so N is sized from the fastest cell's pass and
`timeout_s` must cover the replayed length. Size the looped file for the
tmpfs too — it is staged once per batch under `mbench-<batch>` and removed
with it.

`quiet_host: true` first refuses the run — before any pause, staging or
container — while a listed model unit is active (`model_units:`, default
`qwen4-llamacpp.service` plus the vLLM units; a unit not loaded on the
host is fine) or a model-server process runs (the name patterns —
`llama-server`, `vllm`, `VLLM::EngineCore`, `ollama`, `tabbyAPI`,
`exllama` — plus the GPU-context rule: any pid in
`nvidia-smi --query-compute-apps` the bench does not own). The refusal
names each unit and process, and prints the loaded units' stop/start
commands for Luong to run — the harness never runs them and never uses
sudo. `quiet_host_allow:` excuses a named unit or a matched pattern —
recorded under `noise.quiet_host`, never silent.

It also `docker pause`s the central stack's `mmt-probe` container before the
cells run — the one production container the harness may touch — and unpauses
it in the campaign's `finally`, interrupt paths included (#57); a probe that
was already paused is left as it was.

`mbench report <results-dir>` re-renders `REPORT.md` (append-only, or `-o -`
to stdout).

`mbench sweep <campaign> --param <p> --values v1,v2,...` (#17) re-runs the
campaign as a one-axis matrix with the `p` dimension set to the listed
values — `threads` (counts), `ruleset` (ids under `rulesets/`), `corpus`
(manifest labels) or `rate` (the offered replay rate of the online mode,
recorded as `cell.rate`). For `--param corpus` a value is a label: one
the file's own `corpus` list declares keeps the declared item — its
`replay` included (#106) — and one it does not becomes `{label: v}`
(replay 1). `--search lo:hi --until <metric><op><value>`
instead probes `rate` in a binary search — hi first, then the bracket's
midpoint — for the highest offered rate satisfying the condition, until
`--tolerance` (default 0) or `--max-steps` (default 16) stops it; the
metrics are a step's ok measured passes: `loss` (drops/packets), `gbps`,
`mpps`, `packets`, `bytes`, `drops`, `alerts`, `detection_rate`,
`precision`. Results go under `results/<date>-<campaign>-sweep-<param>/`:
every step is a full run batch (sut, runs, report, append-only), and
`SWEEP.json`/`SWEEP.md` summarise the steps — checked by `mbench validate`.

## The P2 corpora (#82)

P2 campaigns score detection on the imported/mixed corpus entries
(`corpus/manifest.yaml`, rebuilt per its README): `c-attack` (mmt-security
`check/pcap` with `check/expect` truth), the benign `c-l7`, and the three
`c-mix-*` tiers (`c-attack` units injected into `c-small` at ~0.1 %/1 %/10 %
real packet share).

## The P2 campaigns (#103)

Four campaigns answer the issue's cost question, all mmt-probe-only at
`recommended`, thread-nb 1 on `core:x925@1`, `repeats: 5`,
`quiet_host: true`:

- `p2-sets.yaml` — the rule-set ladder over `c-small` and `c-l7`: the
  r0/r0b controls, the layer sets (`r-l23`, `r-l4`, `r-l7-web`,
  `r-l7-dicom`, `r-l7-5g`), the class sets (`r-single`, `r-temporal`,
  `r-embedded-state`) and `r-all` — 22 cells. The report deltas each
  set against r0b on the same corpus.
- `p2-rules.yaml` — `r0b` and all 94 generated `r-rule-<id>` sets alone
  on `c-small` — 95 cells, ranked against the R0b noise floor.
- `p2-density.yaml` — `r-all` on `c-small` (k=0), `c-mix-0_1`,
  `c-mix-1`, `c-mix-10` and `c-attack` — 5 cells; TP/FN/FP and the
  detection rate per tier next to Mpps/Gbit/s.
- `p2-nsweep.yaml` — the rule-count curve, run through `mbench sweep`
  over the generated nested prefixes of r-all (7 cells, one run batch):

  ```sh
  uv run mbench sweep campaigns/p2-nsweep.yaml \
    --param ruleset --values r0b,r-1,r-5,r-10,r-25,r-50,r-all
  ```

Expected fenced wall time with `repeats: 5` (six passes a cell,
warm-up included), at this host's measured rates (P1 2026-12-17 and
the P2 pilot): sets ~55–70 min, per-rule ~55–60 min, density ~5 min,
sweep ~19–20 min — roughly 2.2–2.5 h in all, inside the issue's
budget, so no split is needed.
`replay:` on each corpus item is sized so the fastest cell's measured
pass lasts ~2 s (#53); each file's header gives the sizing.

The `p2-*-pilot.yaml` twins run the same matrices non-quiet at
`repeats: 1` and `replay: 2` — a pipeline check under
`local/p2-pilot/`, never a result. The N-sweep pilot goes through
`mbench sweep` the same way (`--values` substitutes the ruleset list):

```sh
uv run mbench sweep campaigns/p2-nsweep-pilot.yaml \
  --param ruleset --values r0b,r-1,r-5,r-10,r-25,r-50,r-all \
  --results local/p2-pilot
```

## The P3 campaigns (#106)

Two campaigns answer the scale questions, all mmt-probe-only at
`recommended`, thread-nb 1 on `core:x925@1`, `repeats: 5`,
`quiet_host: true`:

- `p3-flows.yaml` — the flow-count sweep: `r0b` and `r-all` over the
  `c-flows-{1k,10k,100k,1m}` corpora (N concurrently open flows,
  round-robin interleaved — corpus/README). Run through `mbench sweep`
  over the corpus labels — each value keeps the item the file declares
  for it, so its `replay` rides along (8 cells, one run batch):

  ```sh
  uv run mbench sweep campaigns/p3-flows.yaml \
    --param corpus --values c-flows-1k,c-flows-10k,c-flows-100k,c-flows-1m
  ```

- `p3-rules.yaml` — the rule-set-size ladder: `r0b`, `r-all` and the
  generated synthetic sets `r-syn-1k`/`r-syn-10k` on `c-attack`, whose
  `10.http.port` unit fires every synthetic rule — 4 cells. The report
  reads peak RSS, Mpps and Gbit/s per rule-set size against the r0b
  floor.

Expected fenced wall time (six passes a cell, warm-up included): flows
~40–60 min, rules ~5–10 min — the `p3-flows` r-all cells dominate, and
`r-syn-10k`'s alert-heavy passes bound `p3-rules`. Each file's header
gives the `replay` sizing; `p3-rules`' r0b floor pass stays under ~2 s
by design (the corpus is inherently small and the syn sets' alert
volume bounds the loop count).

The `p3-*-pilot.yaml` twins run the same matrices non-quiet at
`repeats: 1` and `replay: 2` — a pipeline check under
`local/p3-pilot/`, never a result:

```sh
uv run mbench sweep campaigns/p3-flows-pilot.yaml \
  --param corpus --values c-flows-1k,c-flows-10k,c-flows-100k,c-flows-1m \
  --results local/p3-pilot
uv run mbench run campaigns/p3-rules-pilot.yaml --results local/p3-pilot
```

## p5-layers.yaml (#89)

The layers campaign: what does one layer rule cost each tool — and does it
alert the truth? `mbench run campaigns/p5-layers.yaml --dry-run` lists the
200 cells (176 runs + 24 `not-expressible` records): the four tools over
their per-tool `none` and layer rulesets (`rulesets/p5-layers/defs/` — a
def's `tool` field scopes it to its adapter), the profile pairs
(`recommended` + `tuned` for mmt-probe, `recommended` + `minimal` for the
rest), the four corpora (`c-layers-match`, `c-layers-nomatch`, `c-small`,
`c-l7`), t1 on `core:x925@1`. A `not_expressible: true` ruleset item (a
(tool, layer) the mapping declares unexpressible — mmt's l4-udp,
suricata's and snort3's l2-eth) makes cells that never run: the dry run
and the report list them as `not-expressible`.

The mmt-probe defs point at `local/p5-layers/mmt/<layer>.so` — the
committed `rulesets/p5-layers/<layer>/mmt.xml` sources compiled by the
rule-compile image — and the `none` defs at the empty
`local/p5-layers/none/`; both are git-ignored and built before the run.
`p5-layers-pilot.yaml` is the same matrix non-quiet at `repeats: 1` — a
pipeline check under `local/p5-pilot/`, never a result.

## smoke.yaml (#9)

The 10-s smoke campaign: two offline cells, mmt-probe on the generated
`smoke` and `smoke-large` corpus entries — the second keeps the
`snap-len = 65535` fix (review B1) under test on 1500-B frames. It checks
the pipeline end to end — SUT record, ruleset, capture, passes, `REPORT.md`
— on any host, including a CI runner; its numbers are a pipeline check,
not results. On each host:

```sh
docker build -t mmt-bench/mmt-probe:local tools/docker/mmt-probe
uv run mbench corpus gen c-small --seed 0 --packets 20000 --flows 64 --label smoke --data-in-syn 4
uv run mbench corpus gen c-large --seed 0 --packets 500 --flows 8 --label smoke-large --data-in-syn 4
tools/docker/mmt-probe/extract-rules.sh   # the image's rules -> local/rulesets/
uv run mbench run campaigns/smoke.yaml
dir=$(ls -dt results/*-smoke | head -1)   # the newest smoke results dir
uv run mbench validate "$dir"/sut*.json "$dir"/runs/*.json "$dir"/REPORT*.md
python3 tools/ci/check_smoke_result.py "$dir"   # runs ok, truth's alerts, rate 1.0
```

The ruleset is a single `.so` of the image's mmt-security set: the compiled
rules are architecture-specific build artefacts, staged under the
git-ignored `local/` by `extract-rules.sh`, never committed. One rule keeps
a pass under a second; the image's full set costs more than the 10-s budget
of init per pass. The `smoke` corpus entry is deterministic
(`mbench corpus gen`, seed 0): the same bytes on every host, generated into
`corpus/data/` and never committed. Its first packets (currently 4) are
TCP SYNs carrying payload — the trigger of the ruleset's `13.datainSYN.so`
— and `gen` writes their ground truth as `data/smoke.truth.json` (one
attack per packet), so every measured pass must report one alert per attack
and detection rate 1.0: the smoke proves the alert path end to end, not
only throughput plumbing.
The smoke CI job (`.github/workflows/ci.yml`) runs the same steps on every
pull request and push to `main` and uploads the results directory as an
artefact — never a commit.

The pytest Docker tests use their own tag (`MBENCH_TEST_IMAGE`, default
`mmt-bench/mmt-probe:test`) — only the `docker build` line above creates
`mmt-bench/mmt-probe:local` (#84). Their campaign runs get the tag
through `mbench run --image TOOL=REF` — a repeatable, per-tool image
override recorded in the campaign meta — or `run_campaign`'s `adapters=`
map when they drive the runner in-process.

## smoke-zeek.yaml (#87)

The zeek twin of `smoke.yaml`: the zeek adapter offline on the generated
`smoke` and `smoke-large` entries, on both config profiles —
`recommended` is Zeek's default site policy (`zeek -r <pcap> local`),
`minimal` is bare mode (`zeek -b`, only the prelude's logging/notice/stats
frameworks plus the script). The ruleset is the committed
`rulesets/zeek-syn-payload/` script — one `Mbench::Tcp_Syn_With_Payload`
notice per TCP SYN carrying payload — so a pass must report one alert per
attack and detection rate 1.0, and `tools/ci/check_smoke_result.py` gates
the results dir the same way. On each host:

```sh
docker build -t mmt-bench/zeek:local tools/docker/zeek
uv run mbench corpus gen c-small --seed 0 --packets 20000 --flows 64 --label smoke --data-in-syn 4
uv run mbench corpus gen c-large --seed 0 --packets 500 --flows 8 --label smoke-large --data-in-syn 4
uv run mbench run campaigns/smoke-zeek.yaml --results local/zeek-smoke
```

Results stay under `local/` (git-ignored): a two-tool comparison is out of
git until the licence and fairness review (decision 1).
