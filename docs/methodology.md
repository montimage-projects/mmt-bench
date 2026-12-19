# Methodology

How mmt-bench measures a network security engine, and what makes a run count.
It is the measurement part of the design: plan §B5 (methodology) and the
fair-comparison rules of §B1, with the decisions of epic #1 applied. See
[design.md](design.md) for the whole design.

## A run without a complete SUT record is invalid

Every run carries the full system-under-test (SUT) record of design §B4:
host, OS, NICs, container runtime, tools under test, background noise and
harness, plus a `sut_hash`. `mbench sut` collects it (#4), and the runner embeds
it in each run (#8).

- A run without a complete record is **invalid**. It is excluded from every
  table, and the report lists it as invalid.
- A field that cannot be read without root is recorded with the reason it is
  unreadable. It is never dropped.
- `sut_hash` covers the hardware and OS parts only. Runs are compared only
  when their `sut_hash` matches, and the report flags any mismatch.

## Fair comparison

These rules apply to every campaign:

- **The same pcaps**, identified by sha256.
- **The same cores, pinned** (see [Pinning](#pinning)).
- **Each tool at two configs**: its documented recommended config and a second
  config. Both are recorded, config file included. One profile scheme for
  every tool (`CONFIG_PROFILES` in `adapters/base.py`):
  - `recommended`: the tool's own documented config (every adapter).
  - `tuned`: mmt-probe's second profile, larger buffers and caches (the P1
    meaning, unchanged).
  - `minimal`: a P5 tool's second profile, stripped to what the ruleset needs.
    Suricata (#85) switches off every app-layer parser the ruleset's protocols
    do not need, Snort 3 (#86) keeps only the inspectors the rules need, and
    Zeek (#87) runs bare mode (`zeek -b`, no `base/` scripts).

  Each adapter accepts only its own pair and refuses the other profiles.
- **Rule sets matched by attack coverage**, never by rule count alone. The
  coverage-matched sets map the attacks mmt detects to the equivalent rules of
  each tool (`rulesets/mapping.yaml`).
- **Detection is measured with the throughput every time** (see
  [Correctness gate](#correctness-gate)). A fast run that misses attacks does
  not count.

One campaign answers one question, and its report gives a verdict on it.

## Offline capacity

How fast a tool processes a pcap it reads from memory.

- The pcap lives in a tmpfs bind mount, so disk speed is not measured.
- One warm-up pass, then N = 5 measured passes. The warm-up is never counted.
- Throughput = bytes / processing time. Processing time is the interval the
  tool's own evidence bounds — for mmt-probe, from the `[1]` version
  report's timestamp (written at the last worker's init, just before the
  packet loop) to the last status line's arrival (every packet then
  counted); for zeek, `zeek -Q`'s `processing` seconds, the tool's own
  packet-loop interval. The harness records it as `processing_s` and labels the pass
  `timing.basis: tool`. It is cross-checked with `wall_s` (the tool
  process's start-to-exit): a processing interval that does not sit inside
  its wall window (beyond a 50 ms clock-skew tolerance) makes the pass
  `invalid`. When the tool gives no interval, the rates fall back to wall
  time and the pass says so (`basis: wall`) — wall time includes init and
  teardown, so it under-reads throughput; the record's `overhead_s` shows
  how much.
- Bytes are **captured bytes** — the pcap's `incl_len`, Ethernet header
  included, no wire overhead (no preamble, IFG or FCS).
- The tool's packet count answers to the corpus manifest's declared count:
  a mismatch makes the pass `invalid`, as does an abnormal exit. For zeek
  the count is the adapter's `mbench.log` row — `get_net_stats()` written
  at `zeek_done`; `stats.log`'s last record lags the pcap's tail by one
  packet, so it is kept as evidence (`extra.stats_pkts_proc`), never the
  source. Upstream
  mmt-probe's signal handlers masked a crash as return code 0 (`_exit(0)`
  on SIGABRT/SIGSEGV), so the log's clean-exit markers, not the exit
  status, say a run ended well; the pinned fork build dies by the signal
  (128 + signum), and the markers stay the backstop either way. A pass
  reports `drops` only when the tool actually emitted a drop counter;
  otherwise `null` with the reason.
- Reported as Gbit/s, Mpps, and cycles per packet (`perf stat` on the pinned
  cores).

### Replay passes (#53)

A measured pass should last **about 2 s**: under that, a few milliseconds of
other activity on the pinned cores can already exceed the 5 % background
limit, and a pass so short cannot be called clean. A corpus item's
`replay: N` (default 1) makes every pass over the corpus run over its
capture **looped N times**:

- The runner builds the looped pcap **once per batch** on the staging
  tmpfs and every cell over the corpus mounts the same file — written as a
  stream, never N copies in memory — and it is removed with the stage dir
  like the other staged captures. A pcapng corpus cannot be replayed (the
  loop writer keeps classic packet records verbatim) and fails the campaign
  load.
- Loop *k*'s packets keep the capture's relative timing, shifted by
  *k · (span + gap)*: timestamps stay monotonic, and the **gap** (6600 s)
  is longer than every tool's largest flow or session timeout — mmt-probe's
  generated configs set `long-session-timeout = 6000` s, Suricata's
  tcp.established timeout is 600 s, Snort's stream_tcp idle timeout
  defaults to 180 s, Zeek's inactivity timeouts are minutes — so a flow
  reappearing in a later loop is a **new** flow: no loop leaks flow state
  into the next.
- **Loop *k*'s L3 endpoints move by *k*** (a fixed address shift, checksums
  recomputed) — no two loops share a 5-tuple. The gap clears the tool's
  flow table, not its armed rule state: on identical tuples a
  session-tracking engine does not re-fire a stateful rule (#103). Ports
  and payloads are never changed.
- The declared packet count, the unreported gap (B2) and the ground truth
  **scale by N**: a pass must count `N × packets`, and every attack fires
  once per loop — the truth rows the alerts answer to are the base attacks
  re-id'd `<id>#r<k>` at the loop's offset, with the same address shift —
  except endpoints flagged `src_fixed`/`dst_fixed` in the truth file (a
  tunnel's inner pair, below), which stay verbatim on every loop — so
  detection stays exact and a leaked or dropped loop reads as a wrong
  count, not a masked one.
- Throughput keeps its basis: Gbit/s and Mpps count the replayed packets
  over the pass's own interval — a replayed pass measures the same pipeline
  as a single pass, on N times the input.
- The run record keeps N, the base corpus's sha256 and the looped capture's
  sha256 (under `sut.harness.pcaps` and `cell.corpus`); the report shows N
  per cell and flags every cell whose median measured pass is under ~2 s
  (`⚠ <2s`) — the flag is how N gets (re)sized for the host. `timeout_s`
  must cover the replayed length.

Each adapter names its own evidence — the packet count, the processing
interval, the clean-exit markers and the alert stream:

- **mmt-probe**: packets from the probe log's end-of-run status lines
  (the reports' packet sum as fallback), the interval from the `[1]`
  version report's timestamp to the last status line's arrival, clean
  exit from the log's end markers, alerts from the `mmt-report.json`
  STIX bundles.
- **suricata** (#85): packets from the last eve `stats` event's
  `decoder.pkts`/`decoder.bytes` (pcap-file mode has no drop counter, so
  `drops` is `null`), the interval from the engine log's `time elapsed`
  shutdown line, clean exit from `Engine started.` plus `time elapsed`,
  alerts from the eve `alert` events with `rule_id` = `sid:<signature_id>`.

Offline capacity is not the line rate. Reports state which mode a number comes
from.

## Online lossless rate (veth only)

The highest replay rate the tool sustains without loss.

- Traffic is replayed by tcpreplay or trafgen, in a container, at a fixed rate
  into a **veth pair**. The veth pair needs no hardware and is the only online
  path for now (epic #1 decision). The ConnectX-7 loop is out of scope until a
  cable is added.
- Each rate step lasts 60 s. A binary search finds the highest rate with drops
  under 0.1 %. Drops are the tool's own drops plus the kernel's `rx_dropped`
  and `rx_missed`.
- `enP7s7`, dgx-spark's 1 GbE Realtek NIC, is never used.
- Reports label online numbers as veth numbers.

## Pinning

dgx-spark has heterogeneous cores (10 Cortex-X925 at 3.9 GHz and 10
Cortex-A725 at 2.8 GHz, one NUMA node), so the core type is a variable that is
pinned and recorded.

- The tool's threads run on X925 cores. A separate A725-only series measures
  the core-type effect.
- The replayer and the harness run on other cores than the tool.
- Each run records its cpuset and the core type.
- CPU numbers are never committed: campaigns name a core *type*
  (`cpusets: ["core:x925"]`), and `mbench` resolves it from `lscpu -e` at
  run time. A `core:` selector that matches nothing, or more than one core
  type, is a campaign error. `core:<type>@<n>` pins the first n CPUs of
  the type — the form a cell uses when the question is "on n cores"
  (`core:x925@1` for the one-core headline; `@N+2` for tN leaves the
  probe's reader and output threads room beside its N workers: this
  mmt-probe build cannot pin them — worker pinning is hardcoded to
  `worker_index % (online_cpus - 1) + 1`, host-numbered ordinals with no
  config option — so the `sched_setaffinity` calls fail inside the
  container's `--cpuset-cpus` set and the workers float within it).
- On an Intel hybrid host every CPU reports the same model name, so the
  classes come from sysfs instead: `/sys/devices/cpu_core/cpus` is `p`
  and `/sys/devices/cpu_atom/cpus` is `e` (`core:p` / `core:e`), and
  `core:p1t` / `core:e1t` keep one hardware thread per physical core
  (the first CPU of each `thread_siblings_list` group) — the form a cell
  uses when two workers must not share a core's execution units. The
  class names are reserved: where the class files do not exist, or the
  named class is absent, the selector raises — `core:p`/`core:e` and
  their `1t` forms never fall through to the model-name match, so they
  can never silently select every CPU of a uniform host (#57, review
  M1). A `1t` selector likewise raises when a CPU's
  `thread_siblings_list` has no recorded group rather than risk two
  threads of one physical core (review L4).
- At `@1` the whole probe — reader, worker and output — shares the
  verdict core; the re-review measured about 25 % contention against the
  same cell on the 10-CPU cpuset, a cost the headline number carries by
  construction.
- The harness pins itself to the CPUs the cell does not use, and the run
  record carries `harness_cpuset` beside the cell's.
- `perf stat` for cycles/pkt counts the run's own container cgroup
  (`-G <cgroup>`) when the cgroup can be resolved — cycles burned by the
  tool alone — else the pinned cpus (`-a -C <cpuset>`, labelled
  `scope: cpuset` in the pass: every task scheduled on those CPUs,
  including anything the host puts there). `perf_event_paranoid = 4`
  refuses either to an unprivileged user, so the run records the pass's
  perf entry as `unavailable` with the reason — never a fabricated number
  — and prints the root-only fix (`mbench.metrics.perf`). When perf counts,
  the pass's `perf.binary` names the binary it used, `~`-relative under the
  home directory — an absolute home path is never recorded (issue #50).
  The runbook's CAP_PERFMON path needs the container's binary on an
  `exec`-able mount — a `nosuid`/`noexec` home directory or tmpfs makes the
  capability file attribute a no-op, so put it on a root filesystem mount.
- Every measured pass records the **background share** of its pinned cores —
  the CPU burned there by anything but the tool (#59). The pass brackets the
  window with `/proc/stat`'s per-cpu jiffies (right before and right after
  the tool runs) and subtracts the tool's own time, attributed per core from
  its container's cgroup: `cgroup.procs` lists the thread groups, and each
  task's `utime`+`stime` deltas between `/proc/<tgid>/task/<tid>/stat`
  samples land on the `processor` the later sample saw it on. A cgroup v2
  scope is torn down with the container, so a helper thread samples through
  the pass rather than once at the end. The attribution is scaled to the
  cgroup's `cpu.stat` `usage_usec` — the authoritative total, which also
  covers tasks that died between samples — or, when the tasks were never
  readable but `cpu.stat` was, spread over the busy cores; a bare-process
  handle is read through `/proc/<pid>/task` instead, unscaled. The pass
  records per-core shares and the max, and the `basis` field names the
  attribution used. A handle exposing neither cgroup nor pid leaves an
  `unavailable` marker — never a fabricated 0 %. `mpstat -P ALL` could not
  answer this: its interval cannot see 0.06–2 s passes.
- Jiffy granularity sets the resolution: one jiffy of misattribution is
  `1/window_ticks` of share, and a jiffy is 1/USER_HZ s (100 Hz on every
  bench host). A window under `1/0.05` jiffies — 20 ticks, ~0.2 s — cannot
  resolve the 5 % limit: the pass is recorded `resolved: false` with
  `max: null` and its measured per-core shares kept — honestly short, never
  a clean 0 %. An unresolved pass can still flag: `over_limit` holds when
  the measured max exceeds the limit by more than the resolution.
- The window closes at the tool's exit, before its container's `--rm`
  teardown. When the tool's attributed jiffies exceed a core's busy delta
  by more than ~1 jiffy — beyond jiffy quantization — that core's share is
  `null` with a warning, never a clean 0 % it cannot prove; `mbench
  validate` cross-checks `tool_ticks <= busy_ticks` + that slack, minus the
  excess a warned `null` core already discloses.
- The performance governor is used only if Luong sets it, because it needs
  sudo.

## Statistics

- Each cell is reported as the **median and IQR over 5 measured repeats**.
  The p25/p75 quartiles use linear interpolation on the `(n-1)` rank — the
  NumPy default (Hyndman–Fan type 7).
- A cell whose coefficient of variation (CV) is **above 5 %** is flagged for
  a rerun. CV uses the *sample* standard deviation (n−1 denominator).
- A cell with **more than 5 % background** on its pinned cores in any
  measured pass is flagged for a rerun (`⚠ >5%` in the report): load the
  tool did not cause made the number — the accounting is in
  [Pinning](#pinning).
- A measured pass should last **about 2 s** ([Replay passes](#replay-passes-53)):
  a cell whose median measured pass is under it is flagged `⚠ <2s` — the
  corpus's `replay` count is too small for the host, not that the number is
  wrong.
- The verdict's interval for the median is the **order-statistic confidence
  interval**: `[x_(k), x_(n−k+1)]` over the cell's measured passes, choosing
  the widest `k` whose exact level reaches 95 %, or `[x_(1), x_(n)]` when
  none does — labelled with its exact level (93.75 % at n = 5; the level
  comes from `1 − 2·P(Bin(n, ½) < k)`, not a rounded "95 %"). With fewer
  than 5 measured passes the verdict prints the **range**, labelled
  `range` — no confidence claim on so few passes
  (`mbench.report.render.median_ci`).
- Frequency is recorded during the run, so thermal throttling and core-type
  noise show up in the record.
- The CI smoke campaign (`campaigns/smoke.yaml`) runs on a shared, noisy
  runner: it checks the pipeline end to end, so its numbers are not results.

## Correctness gate

Each run's alerts are compared with the pcap's ground truth. Every adapter
normalises its tool's alerts to one format (`ts, rule_id, category, src, dst,
proto`), so `truth.py` scores every tool the same way: true positives, false
negatives, false positives, detection rate and precision. The report shows the
detection rate next to the throughput. The ground-truth file and the matching
rule are in [Ground truth](#ground-truth).

## Ground truth

Each pcap with attacks has a ground-truth file, `<pcap name>.truth.json`,
which the corpus manifest names (#7). It lists the attacks the pcap contains,
in terms every tool can be scored on: when, between which endpoints, over
which protocol. `src/mbench/truth.py` loads it and checks it against
`src/mbench/schemas/truth.schema.json`; `mbench validate` recognises a truth
file by its `<pcap>.truth.json` name or its content and runs the same checks.

```json
{
  "schema_version": 1,
  "pcap_sha256": "0f8a5c6e3b1d2a4f6e8c0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b8d0f2a",
  "source": "mmt-security check/expect/10.http.port.csv",
  "tolerance_s": 1.0,
  "attacks": [
    {
      "id": "syn-flood-1",
      "start": 1489508972.695759,
      "end": 1489508972.698659,
      "src": "192.0.2.20",
      "dst": "198.51.100.0/24",
      "proto": "tcp",
      "category": "dos",
      "description": "Half TCP handshakes without RST",
      "rule_ids": {"mmt-probe": ["10"]}
    }
  ]
}
```

- `schema_version` is 1. `pcap_sha256` is the sha256 of the pcap it
  describes. `source` (optional) says where the labels come from.
- `tolerance_s` (optional, default 1, at least 0): seconds an alert may fall
  before an attack's start or after its end and still match it, because tools
  time-stamp an alert at different packets of the attack.
- Each attack has a unique `id`, a `start` and an `end` (packet time, in
  seconds since the epoch; `end` not before `start`), and two endpoints `src`
  and `dst`, each an IP address or a CIDR network's canonical address (a
  scan of a /24: `192.0.2.0/24`, never `192.0.2.5/24`).
- `proto` (optional, lowercase): when given, only an alert with this protocol
  matches. It is the protocol of the flow the attack runs on — `udp` for a
  UDP scan — not the namespace of a rule's first condition (`ip.proto_id`
  would wrongly say `ip`). For mmt-derived truth (`check/expect` rows),
  take it from the rule's protocol list (`rule_inventory`), the same source
  the adapter uses, or omit it.
- `category` and `description` (optional) are reported, never matched: each
  tool names its categories its own way.
- `rule_ids` (optional): per tool name (the adapter's `name`), the rule ids
  that detect the attack. The score is always computed for one named tool —
  `truth.score` requires it, so a forgotten tool name cannot let the wrong
  rule ids count as detections. When the named tool has an entry, only an
  alert with one of those rule ids matches; any other tool is matched
  without it. This lets a tool's own expected output (mmt-security
  `check/expect`) be the ground truth without making it binding on Suricata
  or Snort.

An alert normalised by the adapter (`ts, rule_id, category, src, dst, proto`)
**matches** an attack when all of these hold:

1. `ts` is within `[start - tolerance_s, end + tolerance_s]`;
2. its `src` and `dst` are the attack's two endpoints, in either direction (a
   tool may report the reply packet), each address within its endpoint's
   network. An alert naming a single endpoint (`src` = `dst`) matches when
   that address is either endpoint; an alert naming none (`src`/`dst`
   unset — a verdict with no network endpoints) leaves the endpoint check
   to the other conditions (#103);
3. its `proto` equals the attack's `proto`, when the attack has one;
4. its `rule_id` is in the attack's `rule_ids` for the scored tool, when
   there is such an entry.

Then, for one run:

- **TP** is the number of attacks with at least one matching alert. Several
  alerts for one attack make one TP, and none of them is an FP.
- **FN** is the number of attacks with no matching alert.
- **FP** is the number of alerts that match no attack.
- **Detection rate** = TP / (TP + FN), over attacks.
- **Precision** = matched alerts / all alerts, over alerts. Counting alerts,
  not attacks, keeps both terms in one unit: a tool that raises ten alerts
  for one attack and one stray alert has a precision of 10/11.
- An alert that matches two overlapping attacks detects both, and counts
  once as a matched alert.
- A pcap without attacks has no detection rate, and a run without alerts has
  no precision: both are reported as undefined, never as 0 or 1.

The run's JSON keeps the alert count per attack, so a report can show which
attacks a tool missed.

### Imported and mixed truth (#82)

`mbench corpus import --expect` turns mmt-security's `check/expect/<name>.csv`
into the entry's truth file. The CSV columns relied on are those the
`Makefile`'s `_check.%` recipe diffs verbatim at `129ce57c` — `cut -d, -f5-`
of both expect and produced output — i.e. each row is
`probe_id,0,"",<ts>,<rule_id>,"<verdict>","<type>","<description>",{trace}`:
field 5 (1-based) is the rule id the engine reports, the verdict is one of
`detected`, `respected`, `not_respected` (`doc/verdict.md` at the same
commit gives the enum), and the trace JSON holds the events with each
event's `timestamp`, its `counter` (the packet's 1-based `packet_id` in the
capture) and its `attributes` (`proto.att` pairs).

- One truth attack per expect row. `id` is `<unit>:<rule_id>:<n>` — the
  unit the capture became, the rule, and the row's 1-based number inside
  the unit — `start`/`end` are the earliest and latest event timestamps,
  `category`/`description` pass through; a non-`detected` verdict is kept
  in the description as `[<verdict>] …` so the expectation is documented,
  while the row is still scored like any other attack.
- `src`/`dst` are the first `ip.src`/`ip.dst` (or `arp.ar_sip`/`ar_tip`)
  attributes in trace order; when a row carries none, `counter` resolves
  the endpoints from that packet's bytes. Both are then rewritten with the
  unit's packets, so the truth describes the corpus pcap, not the source
  one — except a tunnelled alert packet (IP protocol 4/41/47), whose alert
  names the *inner* session the rewrite never moves: the truth keeps the
  inner pair verbatim and flags them `src_fixed`/`dst_fixed` so a replay
  loop's address shift does not move them either (`18.gre*`, #103).
- `proto` comes from the committed rule classification
  (`rulesets/mmt-security.classification.yaml`, `id → protocols`, picked in
  plan-§B7 order), the same list the adapter trusts; a row naming a rule
  the classification does not know makes the capture unimportable — the
  image cannot emit an alert for a rule it does not carry, so the row
  cannot be checked truth.
- `rule_ids` is `{"mmt-probe": [<rule_id>]}` — expected output of the
  named tool, never binding on others, as above.

`mbench corpus mix` unions the base's and the attacks corpus's truth files:
base rows pass through unchanged, each injected unit copy shifts and remaps
its rows with its packets, and a repeated attack id gets a `#k` suffix.
`--repeat N` likewise re-times and re-ids each pass (`<unit>#r<k>:<rule>:<n>`).
A unit `--skip`ped at mix time drops its rows with it — a rule whose
counting domain is the whole stream rather than one flow (a global
per-window counter, `96.http2_dos`) cannot carry a per-copy expectation
under interleaving: a window yields one crossing alert, attributed to one
session (#103).

One consequence for scoring runs on such an entry: some captures carry
records the probe never attributes to a session or protocol row — IPv4/IPv6
fragments of datagrams that never reassemble (mmt-dpi's sessionizer
reassembles unconditionally — `enable-ip-defragmentation` is parsed by the
probe but never wired into the engine — so a completed datagram emits one
packet while every record of an incomplete one counts nowhere), frames it
cannot sessionize, or encapsulated packets whose inner layer does
not parse — while an IP-in-IP/GRE packet whose inner sessionizes counts once
per layer. Rather than let the B2 packet-count check flag the difference,
`mbench corpus import`/`mix` derive it from the capture bytes themselves
(`mbench.attribution`, a port of mmt-dpi's datagram reassembly accounting)
and declare it in the entry as `generator.unreported_packets` with the
signed cause breakdown `generator.unreported_reasons`. A declared corpus
passes B2 only when `reported == packets - unreported_packets` **exactly** —
an over-count is as invalid as a shortfall — and an entry without the field
keeps the under-count check. The run record keeps the declaration visible as
`unreported_packets`. The declared packets are still security-checked, so
truth and detection scoring stay correct (corpus/README.md lists the
affected units).

## The P1 headline (issue #10)

The campaign is `campaigns/p1-headline.yaml`. Its rule sets are defined in
`rulesets/` and its decisions are these:

- **R-all is 94 rules, not 95.** The image the published P1 run records
  pin (`mmt-bench/mmt-probe:local` @ `sha256:4f320591…`, mmt-probe
  `7f4710d`, mmt-security `19be37cbcbe7ab716a8fbc4bcd062c41ea41e7e9`,
  engine 1.2.22) builds the fork's 96 XML rules — the upstream 95 plus
  the fork's own `57.syn_flood_rate` — of which DICOM rules 206 and 212
  are disabled (`aeacbe0428` moved them out of `rules/` into
  `rules/properties_all/`, false positives on benign traffic), so it
  ships 94 `.so` files. The engine's "verifying 95 rules" adds builtin
  rule 84, compiled into mmt-security rather than a `.so`. "All 95
  rules" in the question means the 94 `.so` files the image loads;
  `expect_rules: 94` in `rulesets/r-all.yaml` makes the harness refuse
  to run if the extracted count differs.
- **The probe conf's `security.max-instances` changed at #82.** The
  published P1 runs — everything through 2026-12-05, rerun included —
  ran with 16384 (each run record's `config` block shows the value and
  its sha256). That number was an mmt-bench choice below the engine's
  own default: mmt-security's `config.c` defaults to 100000 and
  upstream's shipped `mmt-probe.conf`/`kafka.conf` document 100000.
  From this PR on, both profiles write 100000, the engine's default
  and upstream's shipped value; the denser imported corpora need more
  than 16384. The value caps per-rule fsm-instance concurrency. No
  published P1 run reached the 16384 cap: the re-review ran the three
  P1 corpora — `c-benign` (501 384 packets), `c-small` (1 000 000) and
  `c-large` (100 000) — under the old config (r-all,
  `security.thread-nb = 0`, `security.max-instances = 16384`,
  non-quiet), and every run completed with all packets reported. t0
  bounds the published t1–t8 cells, because each worker allocates its
  own security context — at t ≥ 1 the instance pressure splits across
  engines.
- **R0/R0b/R-all decompose the cost.** R0 = `security.enable = false`
  (probe only), R0b = engine on with zero rules (the engine's fixed cost),
  R-all = all 94 rules. R0 − R0b − R-all separates probe, engine and
  rule-matching cost. `security.thread-nb = 0`: rules are verified inside
  the probe threads. **Was blocked on the pre-#42 image:** upstream
  mmt-probe v1.6.5 segfaulted in `file_output_alloc_init` with
  `security.enable = false`, and with the engine on but zero verified
  rules (empty rules dir; the same crash surfaced mid-packet when all
  rules were `exclude-rules`-ed or `rules-mask`-ed) — the snap-len
  upstream bug the fork fixes: the run's image pinned probe `7f4710d`
  (the `intact-new-features` tip, since merged into `main`; the
  Dockerfile now defaults to `main` @ `5e6ca033`, which carries the same
  fix) (#42), so the r0/r0b cells run; r-all runs.
- **C-benign** is a 1-h capture of the host's own traffic, taken by
  `tcpdump` inside the pinned `mmt-bench/tcpreplay:local` container —
  `docker run --net host --cap-add NET_RAW --cap-add NET_ADMIN` as the
  invoking user, no sudo (#50) — and anonymised in the same image with
  `tcprewrite --seed`, a seeded, deterministic IP rewrite that is not
  prefix-preserving (not crypto-PAn), plus MAC replacement by
  `--enet-smac`/`--enet-dmac` and a checksum fix
  (`tools/capture/c-benign.sh` prints the runbook). The seed is a
  secret: never in git, the manifest, `results/` or `REPORT.md`.
  IPs, MACs and checksums are covered;
  **payloads are not** — DNS names, HTTP hosts and TLS SNI stay readable.
  Truncating them would hide the names but break the payload rules the
  benchmark exists to measure, so the capture is registered `local_only`
  and only its label and sha256 ever appear in results. That is the decided
  mitigation, pending Luong's confirmation.

  The manifest then holds two `local_only` entries (#54): `c-benign-all`,
  the anonymised capture, and `c-benign`, the corpus the campaigns name —
  `c-benign-all` filtered to IPv4, IPv6 and ARP only. A real capture also
  carries layer-2 control frames that mmt-probe's reports never count —
  this one carried 3,600 frames of ethertype 0x7373, 3,599 802.3/LLC
  frames (spanning tree) and 1 of 0x88e1, 7,200 of 508,584 in all — while
  the exact-count check of [Offline capacity](#offline-capacity) still
  requires the tool's packet count to equal the pcap's. A pass on the
  unfiltered file is invalid, so the corpus is filtered; the check itself
  is unchanged. The filter is
  `tcpdump -r c-benign-all.pcap -w c-benign.pcap 'ip or ip6 or arp'`, run
  by `tools/capture/filter-l2.sh` inside the pinned
  `mmt-bench/tcpreplay:local` image (tcpdump 4.99.4, libpcap 1.10.4) —
  the runbook's step 4. It is byte-for-byte reproducible: rebuilding
  `c-benign` from `c-benign-all` with it gives the same sha256.
- **Public benign mix: unresolved.** CIC-IDS2017's Monday capture fits, its
  terms allow redistribution with citation, but its official download URL
  redirects to a landing page — there is no stable URL + sha256 to pin.
  MAWI traces are payload-stripped, which breaks the payload-reading rules.
  No public mix is added to the manifest until one resolves to a pinned
  URL + sha256 with a clear licence (decision for Luong).
- **Perf access**: `kernel.perf_event_paranoid = 4` on this host, so an
  unprivileged `perf stat` is refused. Luong keeps a private copy of the
  running kernel's perf with `cap_perfmon=ep` at
  `~/.local/bin/perf-mbench` (#50). `perf.Probe` picks its binary in the
  order `$MBENCH_PERF` → `~/.local/bin/perf-mbench` → `perf` on `PATH`,
  and verifies each candidate before use: it must match the running
  kernel's perf — byte-identical to
  `/usr/lib/linux-tools/$(uname -r)/perf` (sha256; `perf --version` prints
  the package version, not `uname -r`, so it cannot spot a stale copy) —
  and, at paranoid ≥ 1, carry `cap_perfmon` (`getcap` when it is on
  `PATH`; without it the one-event `perf stat` canary is the check). A
  stale or uncapped candidate is skipped for the next one; when nothing
  works the pass records `unavailable` with every reason it met, and the
  harness prints the exact `install -Dm700 … && sudo setcap
  cap_perfmon=ep` lines naming `perf-mbench` for Luong — it never runs
  them. The fallback remains `sysctl kernel.perf_event_paranoid=0` —
  CPU events need `<= 0` or CAP_PERFMON (perf, `enable_note`).
- **Dry-run output is not a result.** The PR's dry run ran on a noisy host
  (vLLM active, `quiet_host` off) purely to prove the pipeline.

## The rule classification (issue #80)

P2 needs every rule the image ships classified, and the set is generated,
not hand-picked: `mbench rules classify` runs the image's `rule_info`
over the extracted, provenance-verified rules and writes
`rulesets/mmt-security.classification.yaml` plus the derived `p2/` defs —
a rerun on the same image is byte-identical, and `--check` fails CI when
a committed file's rule content drifts (`counts`, `rules[*]`,
`image.ref`, `image.security_commit`, the XML digests compare;
`ruleset_sha256` and `image.id` are informational — the `.so` are
per-arch and the id is the generating host's, so CI's amd64 smoke and an
arm64-generated file check green on either side).

A rule's **layer** is the deepest of the protocol attributes `rule_info`
lists under `variables`, mapped by the adapter's `_LAYER_*` tables
(`L2/3`, `L4`, `L7-web`, `L7-dicom`, `L7-5g`).

A rule's **class** comes from its XML, not `events_count` — that field
counts the compiled FSM's event slots, so every rule reported more than
one (the review's F1). The XML ships in the image at
`/opt/mmt/security/rules-xml` (`make install` installs only the `.so`),
architecture-independent; `extract-rules.sh` copies it beside the `.so`
and records each file's sha256 in `PROVENANCE.json`, which the
classification verifies before trusting the derivation. Per rule the
classification records `delay_max` — the maximum over every
`<property>`/`<operator>`'s bound — and:

- `temporal` iff some `delay_max` is above zero. That is mmt-security's
  own **complex rule** (`doc/rule.md`): a non-zero bound makes the
  engine build FSM instances that correlate events across packets — the
  cost driver P2 measures.
- `embedded-state` iff `delay_max` is zero but the rule's
  `<embedded_functions>` keep mutable cross-packet state — detected
  deterministically: a non-const `static`/`__thread` variable assigned
  outside `on_load`/`on_unload`, or `meta.utime` window logic. These
  rules are the engine's **simple rule** shape (`delay_max` 0: verified
  per packet, no rule instances) yet still carry state between packets,
  so they are a third class, not `single` and not `temporal`.
- `single` otherwise — the engine's simple rule, per-packet, stateless.

`stateful` is kept as `class != "single"` for `RuleInfo` compatibility.
Without XML the class records `unknown` rather than a guess. The builtin
rule 84 has no XML — it is compiled into mmt-security — so it is
classified from a documented constant (`BUILTIN_RULE_CLASS`: single; its
"SYNful Knock implant answer" checks fields of a single packet). Cases
the detector gets wrong are corrected in the committed, reviewed
`rulesets/mmt-security.class-overrides.yaml` — one entry per rule id,
each with a one-line reason — which `mbench validate` checks.

## The LGram move (issue #57)

dgx-spark went offline on 2026-11-28; the bench host is now LGram, a
13th-gen Intel laptop (x86_64, i7-1360P: 4 P-cores with 2 threads each —
CPUs 0-7 in `/sys/devices/cpu_core` — and 8 E-cores, CPUs 8-15 in
`cpu_atom`; one NUMA node; `perf_event_paranoid` = 4). What changes for a
measured window:

- **LGram results are a new baseline.** An Arm big.LITTLE vs an Intel
  hybrid is a different SUT: nothing from LGram is ever compared with
  dgx-spark numbers. The dgx-spark campaigns, results and records stay as
  the old host's history, and the x86 counterparts
  (`campaigns/p1-headline-x86.yaml`, `p1-synthetic-x86.yaml`) are the
  campaigns this host runs.
- **The core classes come from sysfs** — the selectors of [Pinning](#pinning)
  (`core:p`, `core:e`, `core:p1t`, `core:e1t`), since every CPU reports the
  same model name.
- **A measured window pauses the stack's probe.** The central mmt-stack
  runs on this host; its `mmt-probe` container is `docker pause`-d before
  the cells run — inside the campaign's `try`, under signal deferral —
  and `docker unpause`-d in the campaign's `finally`, interrupt paths
  included, so no signal or exception can leave it frozen (review B1).
  It is paused, never stopped; a probe that was already paused belongs to
  someone else and stays. The run's SUT record says how the probe stood
  (`noise.stack_probe`: `paused`, `already_paused` or `not_paused`,
  review L2), and `noise.containers` names the bench's and the stack's
  containers and counts the rest (review decision 2). The other
  containers are untouched.
- **Measured runs go on AC power.** The kernel caps a laptop's
  frequencies differently on battery; `noise.power` records every
  `/sys/class/power_supply` entry and the derived `source`, so a run that
  slipped onto battery is visible in the record, not hidden in the
  numbers. The intel_pstate mode and per-class
  `energy_performance_preference` are recorded under `host.cpu`, and the
  thermal-throttle counters under `noise.thermal_throttle` — cumulative
  since boot, so two records bracket the window's own throttling. On
  this host `cpuinfo_cur_freq` and `perf_limited` do not exist and
  `perf stat` is refused unprivileged: each stays an `unavailable`
  marker with its reason, never a 0.
- **The root-only steps on this host are Luong's**: perf access (the
  `cap_perfmon` runbook of [Perf access](#the-p1-headline-issue-10)) and
  the governor, exactly as on dgx-spark — the harness prints them and
  never runs them.

## Fenced cores (issue #75)

The P1 multi-core cells (t2, t4, t8) are never clean while the rest of the
host shares the measured cluster: on the DGX Spark, other workloads put
21 of 24 cells over the 5 % per-core background limit. The fix is a
fenced window (Luong, 2026-12-06): during a measured window the cgroup v2
slices are restricted so that only the bench's own slice may use the
measured cluster.

**The fencing itself is root work and the harness never runs it** — no
sudo, ever. Luong applies and undoes it with
`systemctl set-property --runtime`; every command is `--runtime`, so a
reboot also undoes it. To fence the X925 cluster (CPU numbers of the
window's cluster are examples — `mbench sut` and the run record show the
real ones):

```sh
systemctl set-property --runtime system.slice AllowedCPUs=0-4,10-14
systemctl set-property --runtime user.slice   AllowedCPUs=0-4,10-14
systemctl set-property --runtime init.scope   AllowedCPUs=0-4,10-14
systemctl set-property --runtime mbench.slice AllowedCPUs=5-9,15-19
```

For the A725 cluster, swap the two lists. To undo, run the same four
commands with `AllowedCPUs=` (empty). The model units stay stopped for
the whole window, exactly as for any quiet-host campaign.

The order of a fenced P1 measurement is — `campaigns/p1-headline.yaml`
already carries `cgroup_parent: mbench.slice`, so the recipe works
verbatim (an unfenced `mbench.slice` is a no-op; the multi-core windows
need the fenced one):

1. fence X925 (the four commands above);
2. run the X925 window:
   `mbench run campaigns/p1-headline.yaml --cpuset-filter core:x925`;
3. swap: set `system.slice`, `user.slice` and `init.scope` to the X925
   list and `mbench.slice` to the A725 list;
4. run the A725 window: `--cpuset-filter core:a725`;
5. undo (empty `AllowedCPUs=` on all four).

What the harness does:

- **`cgroup_parent` is a campaign option** (`cgroup_parent: mbench.slice`,
  default unset = today's behaviour). The mmt-probe adapter passes it to
  `docker run --cgroup-parent=…`, for the run container and for the
  scratch container the `container_runtime.limits.per_run` record comes
  from, so the recorded cpuset is the one the slice actually gave. It is
  recorded in every run's `campaign` meta.
- **The slice check refuses a wrong window.** Before the first pass —
  before the quiet-host pause, the tmpfs staging and every container —
  `mbench run` checks the slice's `cpuset.cpus.effective` against every
  cell's cpuset and refuses the run when it does not cover one. A slice
  that does not exist yet is fine: Docker or systemd creates it on first
  use (checked: `mbench.slice` appears on first `--cgroup-parent` use
  without root). The check reads cgroup v2 only: on a cgroup v1 host the
  file is absent, `absent` is recorded and nothing gates — a fenced
  window needs cgroup v2.
- **One core cluster per window.** `--cpuset-filter` keeps only the cells
  whose cpuset sits inside the filter — a cpulist or a `core:` selector —
  so the two windows above are two runs of the same campaign file, and
  the kept cells keep their matrix indexes. An unpinned cell never
  matches a filter. Without the flag the full campaign runs as today.
- **The fencing state is recorded** in the SUT record's `noise.fencing`:
  the `cpuset.cpus` (AllowedCPUs) and `cpuset.cpus.effective` of
  `system.slice`, `user.slice`, `init.scope` and `mbench.slice`, plus the
  campaign's `cgroup_parent` and the slice check's outcome. A unit
  without cgroup v2 cpuset files — `mbench.slice` before it exists —
  records the marker, never a guess.
- **The report marks fenced cells.** A multi-core cell whose cpuset the
  record shows covered by `mbench.slice` and excluded from the other
  units is marked `fenced` in the cpuset column. With the two windows in
  one results directory, each window's own `REPORT-<batch>.md` carries
  the correct marks; the newest combined report marks only the newest
  window's cells — every run record keeps its own fence proof.
- **The background accounting is unchanged**: it still records what
  kernel threads and IRQs leave on the measured cores; fencing only
  stops userland from adding to it.

**Rebuilding the P1 image** (the runbook relay gave as 1202m): the pinned
image builds mmt-security and mmt-probe at pinned commits; bumping them
is a build-arg change:

```sh
docker build -t mmt-bench/mmt-probe:local tools/docker/mmt-probe \
  --build-arg SECURITY_COMMIT=<full-sha> --build-arg PROBE_COMMIT=<full-sha>
tools/docker/mmt-probe/extract-rules.sh
```

A rebuild makes the staged rules stale against the image — the
provenance gate of [Duration and safety](#duration-and-safety) then
refuses the run and names `extract-rules.sh` — so the extraction is
re-run every time the image is rebuilt, before the next campaign.

## The P5 layers campaign (issue #89)

The layers campaign answers: what does one layer rule cost each tool —
and does it alert the truth? One trigger per network layer (l2-eth,
l3-ip, l4-tcp, l4-udp, l7-http), expressed in all four tools' rule
formats (`rulesets/p5-layers/`, `mapping.yaml`), over the synthetic
c-layers corpora, c-small and c-l7, at t1 on one pinned X925 core for
every tool (Luong's decision 3).

- **"none" means no detection configured** (decision 1), and the harness
  never substitutes a different trigger. mmt-probe runs two nones: R0,
  the security engine off (`security.enable: false`), and R0b, the
  engine on with zero rules — R0b is the baseline every layer cell
  deltas against, so the column reads the rule's cost, not the engine's;
  R0 is the security-off extreme for context. Suricata and Snort 3 run
  with no rules staged, Zeek with no detection script.
- **The profile pairs** follow [Fair comparison](#fair-comparison):
  `recommended` for every tool, plus its second — `tuned` for mmt-probe,
  `minimal` for the other three.
- **A `not-expressible` cell never runs** and is never replaced by a
  different trigger: when a tool cannot express the layer's check —
  mmt-probe's l4-udp (mmt-dpi has no UDP payload attribute), Suricata's
  and Snort 3's l2-eth (no ARP-field match on the pinned versions) — the
  matrix keeps the cell, the dry run lists it, the results directory
  carries a `not-expressible` record and the report shows it as such.
- **Zeek's process model** is one process: the t1 cells measure a single
  Zeek on the pinned core. A Zeek cluster measurement (manager, proxies,
  workers) is a later campaign — its cells will be labelled as
  processes, not threads, so the two are never compared as one axis.
- **Truth before throughput.** On the c-layers corpora a cell's
  throughput counts only while its alerts hit the truth exactly: a layer
  cell owes every attack of its own layer — the truth names each one
  `<layer>-<n>` — and nothing else, and a "none" cell owes no alert at
  all. A pass that misses an attack of its layer, matches another
  layer's, or raises an alert the truth does not cover flags the cell;
  the report suppresses its rates rather than comparing a wrong
  measurement. On a corpus without ground truth (c-small, c-l7) nothing
  gates.
- **The rule's cost** is the layer cell's median throughput subtracted
  from its `baseline` cell's — the same tool's engine-on "none" at the
  same profile, corpus, threads and cpuset — reported absolute and in
  percent. Each layer cell's resources (the tool's cpu seconds and peak
  RSS, recorded per pass) ride along so a cheap-on-throughput rule that
  burns cpu or memory shows it.
- **The pilot is not a result.** `campaigns/p5-layers-pilot.yaml` runs
  the whole expressible matrix once, non-quiet, as a pipeline check
  (decision 5): every expressible cell must end `ok` with the exact
  truth before the quiet-window run is scheduled. Its results land in
  `local/p5-pilot/`, and the campaign's name and question mark the
  report as a pilot. Numbers come only from the quiet, fenced
  `p5-layers.yaml` run, on a night Luong names — the tool-comparison
  report stays under `local/` until the licence and fairness review
  (decision 1, [Duration and safety](#duration-and-safety)).

## The P2 rule-cost campaigns (issue #103)

P2 asks: what do the mmt-security rules cost mmt-probe — per set, per
rule count, per rule — and does detection hold as the attack share
grows? Four campaigns (`campaigns/p2-*.yaml`, the sweep command in
`campaigns/README.md`), all mmt-probe-only at `recommended`, thread-nb
1 on `core:x925@1`, `repeats: 5`, `quiet_host: true` on the fenced
slice. mmt-probe only, because the rule sets are its XML→`.so`
compile — a cross-tool reading is P5's axis, not P2's.

- **The controls decompose the cost.** r0 (`security.enable: false`,
  probe only) and r0b (engine on, zero rules — the baseline every delta
  subtracts, as in P5) run on every corpus; the report reads a set's
  cost as its median Mpps/Gbit/s subtracted from r0b's on the same
  corpus, tool, profile, thread count and cpuset — never across hosts
  or axes.
- **The layer and class sets** (`r-l23`, `r-l4`, `r-l7-web`,
  `r-l7-dicom`, `r-l7-5g`, `r-single`, `r-temporal`,
  `r-embedded-state`, generated per the [rule
  classification](#the-rule-classification-issue-80)) and r-all run
  over `c-small` and `c-l7`: the L7 protocol sets only exercise their
  match path where that protocol actually flows.
- **The N-sweep** runs `r0b, r-1, r-5, r-10, r-25, r-50, r-all` —
  nested prefixes of r-all — through `mbench sweep --param ruleset`,
  so the curve is rule-count cost on one corpus, not a ranking of
  particular rules.
- **Per-rule cost** ranks every `r-rule-<id>` cell's median against
  r0b, with the interval the two medians' order-statistic intervals
  propagate ([Statistics](#statistics)) and the rule's layer and class
  from the committed classification. The **noise floor** is the r0b
  cell's own repeat spread — the width of its interval over the
  measured passes. A rule whose |cost| stays inside it is marked
  `≤ noise`, never ranked: at t1 most single rules cost less than run
  noise can separate, and a rank table that pretends otherwise invents
  order. An r0b cell with one pass has no spread — the report says the
  floor is unmeasured and shows the costs unranked.
- **Attack density** runs r-all over `c-small` (k=0), `c-mix-0_1`,
  `c-mix-1`, `c-mix-10` and `c-attack`: the truth-scored TP/FN/FP and
  detection rate per tier next to its throughput. The k=0 corpus has
  no truth — every alert it raises is a false positive by
  construction, and the report marks it so.
- **Pass length**: each corpus item's `replay` count is sized so the
  fastest cell's measured pass lasts ~2 s ([Replay passes
  (#53)](#replay-passes-53)); the report flags a shorter median pass.
  One value serves the whole campaign file — a cell thirty times
  slower than r0b simply loops longer, and the timeout absorbs it.
- **The wall-time budget**: at this host's measured rates the full
  fenced run is ~2.2–2.5 h — sets ~55–70 min, the 94 per-rule cells
  ~55–60 min, density ~5 min, the sweep ~19–20 min — at the top of the
  issue's ~2.5 h quiet window; if a window is shorter, run the per-rule
  file on its own. Each
  campaign header carries the sizing arithmetic.
- **The pilots are not results.** The `p2-*-pilot.yaml` twins run the
  same matrices non-quiet at `repeats: 1` under `local/p2-pilot/` as
  the pipeline check the issue asks for: every cell must end `ok`, and
  the truth must hold exactly on `c-attack` and `c-mix-*`, before the
  quiet-window run is scheduled. Numbers come only from the fenced
  run, and none go into git.

## The P3 scale campaigns (issue #106)

P3 asks: does mmt-probe scale — in the number of concurrently open
flows, in the number of loaded rules, and in the security engine's
thread count? The flow and rule axes are covered here; the
security-threads 1/2/4 axis needs a patched ring that already exists
as a commit, none has been identified yet — that question is with
Luong, and until it lands any run of it is labelled "patched, not
released" (the source tree would differ from every released image).

Two campaigns (`campaigns/p3-*.yaml`, the sweep command in
`campaigns/README.md`), mmt-probe at `recommended`, thread-nb 1 on
`core:x925@1`, `repeats: 5`, `quiet_host: true` on the fenced slice —
same axes as P2, so a P3 cell compares against the same-tool records.

- **Flow count**: `p3-flows` sweeps `c-flows-{1k,10k,100k,1m}` —
  generated corpora holding N flows concurrently open, interleaved
  round-robin rather than one flow after another (a serial emission
  would measure nothing about session-table scale — `mbench corpus
  gen`'s per-flow packet loop emits every live flow's next packet
  before any flow's second; corpus/README.md documents the
  packets-per-flow and total sizes). Each corpus item carries a
  `replay` sized so the fastest cell's measured pass lasts ~2 s; the
  sweep keeps each declared item's replay (a `--param corpus` value
  that names a declared label inherits its fields — a label not
  declared falls back to `{"label": v}`, replay 1). r0b and r-all run
  each corpus.
- **Rule-set size**: `p3-rules` runs `r0b`, `r-all`, `r-syn-1k` and
  `r-syn-10k` on `c-attack`. The synthetic sets come from
  mmt-security's own `test/gen_xml_HTTP_rules.sh` at the pinned commit
  `129ce57c` — the XML, and the `.so` compiled by the pinned
  rule-compile image, are recorded by sha256 in
  `rulesets/mmt-security-syn.sha256`; the generator
  (`tools/docker/rule-compile/compile-syn-rules.sh`) normalises the
  build stamps so regeneration reproduces the committed digests
  byte-identically. The corpus is the one where the rules actually
  evaluate: `c-attack`'s `10.http.port` unit (HTTP on port 5000) fires
  every synthetic rule — on `c-l7` they evaluate but never fire (its
  HTTP is all port 80, outside the rules' event).
- **Report**: the P3 section opens only on P3 evidence — a `c-flows-*`
  corpus, an `r-syn-*` ruleset or a `p3-*` campaign name — and tables
  per flow count and per rule-set size the cgroup `memory.peak`
  high-water mark (median over the ok passes) next to Mpps and
  Gbit/s, the rule-size ladder's deltas against r0b, and a verdict
  line. Memory is the axis P3 adds over P2: at 1M concurrent flows the
  session table, and at 10k rules the loaded `.so` set, are what the
  cgroup peak actually measures.
- **Pass length**: the replay sizing rule is the same as P2's — each
  corpus item's `replay` keeps the fastest cell's measured pass at
  ~2 s. On `p3-rules` the alert volume, not the packet rate, bounds
  the corpus replay: `r-syn-10k` on `c-attack` raises ~25k alerts per
  loop, so the replay stays small and r0b's pass is intentionally
  under ~2 s — flagged, kept as the ladder's floor, and the deltas
  against it carry the caveat.
- **The pilots are not results.** The `p3-*-pilot.yaml` twins run the
  same matrices non-quiet at `repeats: 1` under `local/p3-pilot/`:
  every cell must end `ok` before the quiet-window run is scheduled.
  Numbers come only from the fenced run, and none go into git.

## Duration and safety

- The staged rules come from the image under test or the run is refused
  (#66). Before any pass — before the quiet-host pause, the tmpfs staging
  and every container — `mbench run` and `mbench sweep` check every
  security-on ruleset whose rules come from the image:
  `PROVENANCE.json`, which `tools/docker/mmt-probe/extract-rules.sh` writes
  beside the `.so` files it copies out of the image, must exist, name the
  image id the adapter resolved, and match the staged files' digest. A
  rebuilt image makes the extraction stale and the run is refused — the
  message names the image and says to run `extract-rules.sh` again. A
  ruleset that is not extracted from an image opts out:
  `provenance.from_image: false` in its def (r0/r0b's empty dir), or
  `from_image: false` on the campaign item for a hand-made directory or a
  single `.so` staged for per-rule work. The run's tools record carries
  the flag, the verified image id and the set's digest under
  `ruleset.provenance`, and `mbench validate` cross-checks them against
  the record's image and ruleset hash. An adapter that does not check
  image provenance records `from_image: false` — only a verifying
  adapter may record `true` (#68).
- Each run is capped by a timeout. A run that exceeds it is killed and
  recorded as `timeout`, never as a measurement.
- A run's status is `ok`, `partial` (some measured passes ok), `timeout`,
  `error`, `interrupted` (a Ctrl-C or a caught signal stopped the
  campaign) or `invalid` (incomplete SUT record). A crashed or interrupted
  campaign still writes its report over the runs it recorded.
- Signal coverage: `mbench run` handles SIGINT (a Ctrl-C is already
  `KeyboardInterrupt`) and catches SIGTERM and SIGHUP, raising
  `SystemExit(128 + signum)` so they take the same interrupted path — the
  tool is killed, the cell recorded `interrupted` and the report rendered.
  For the campaign's duration the harness owns all three handlers: a
  caller's own handler — `SIG_IGN` included — is overridden, and the
  previous handlers are restored when `mbench run` returns. A signal
  landing inside the final cleanup is deferred — recorded, not
  raised — until the cleanup finishes, then re-raised with the same exit
  status, so the stage removal, the report and the run records always
  complete. SIGKILL cannot be caught: a `kill -9` can still leave the
  tool running and the stage dir behind.
- The harness never stops or restarts the production mmt-stack containers,
  and uses its own container names and data dirs. The one exception is the
  quiet-host pause of `mmt-probe` for a measured window
  ([The LGram move](#the-lgram-move-issue-57)), undone in the campaign's
  `finally`.
- Results are append-only: `results/<date>-<campaign>/` is never overwritten.
- A tool-comparison report (mmt vs Suricata vs Snort, P5) is not committed
  to `results/`. It stays local, under the git-ignored `local/`, until it
  passes a licence and fairness review (design, decision 1).
- The tool licences that review clears: Zeek is BSD-3-Clause (#87);
  Suricata's and Snort 3's are recorded by their adapter issues (#85, #86).
- Quiet host (#78): when a campaign needs the model servers stopped, the
  harness checks them before any pause, staging or container and *refuses*
  the run while one is up — a listed model unit active or unreadable
  (`model_units:`, default `qwen4-llamacpp.service`, `vllm-qwen.service`,
  `vllm-gemma.service` and `vllm-health-watchdog.timer`; a unit not loaded
  on the host is not running, so `not-found` never refuses — there is no
  required tier) or a model-server process running. Detection unions two
  rules: the name patterns (`llama-server`, `vllm`, `VLLM::EngineCore`,
  `ollama`, `tabbyAPI`/`exllama`) matched on the comm, cmdline and the
  resolved `/proc/<pid>/exe`/`cwd` paths — a server with no GPU context
  yet is still caught — plus the GPU-context rule: any pid in
  `nvidia-smi --query-compute-apps` the bench does not own records
  `gpu-compute`. "Not owned" is decided from `/proc/<pid>/cgroup`: a pid
  inside an `mbench-*` container is the harness's own; an unreadable
  cgroup counts as not owned. A process found by both rules is listed
  once with every matched pattern. The refusal names each unit and
  process, with the unit's stop command; the printed stop/restart
  commands name the units found loaded, and Luong runs them — the
  harness never runs sudo itself. `quiet_host_allow:` excuses a named
  unit or a matched pattern — a process matching several patterns is
  excused only when every one is allowed; a bare comm never excuses.
  Excused findings are warned about and recorded under
  `noise.quiet_host`, never silent, and `model_stopped` stays false while
  anything excused runs. The SUT record says whether the model servers
  were stopped (`noise.model_stopped`).
