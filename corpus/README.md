# corpus

The pcap corpus. `manifest.yaml` lists every capture by sha256, with its
source, licence, size, packet count, average packet size and ground-truth file
(plan §B6). `mbench validate corpus/manifest.yaml` checks it against the
committed schema `src/mbench/schemas/corpus-manifest.schema.json`.

Packet captures are never committed. `.gitignore` excludes `*.pcap`, `*.pcapng`,
their compressed forms (`*.pcap.*`, `*.pcapng.*`), `*.cap`, `*.erf`, and
`corpus/data/`, the local directory where pcaps are downloaded or generated.
`tools/ci/check_no_captures.py` enforces it in CI, by name and by magic bytes.

```sh
uv run mbench corpus gen c-small        # 64 B frames, deterministic (--seed)
uv run mbench corpus gen c-large        # 1500 B frames
uv run mbench corpus check              # every file present vs its sha256
uv run mbench corpus add data/x.pcap --source ... --licence ...
```

`gen` needs no packet tool: the synthetic sets are written in pure Python and
are byte-for-byte reproducible from the set, the seed and the packet and flow
counts, which the entry records under `generator`. `gen` refuses a label it
does not own, and checks the manifest it would write before the first capture
byte: a refused run leaves `data/` and the manifest untouched.

`gen … --data-in-syn N` makes the first N packets TCP SYNs carrying payload —
the mmt-security rule-13 trigger — each on its own 5-tuple, and writes
`data/<label>.truth.json` (one attack per packet) alongside; the entry's
`ground_truth` names it, so a campaign run scores `detection`. `mbench
validate data/<label>.truth.json` checks the file.

`check` exits non-zero when a file's sha256 differs from its entry. A missing
file is reported but not an error: captures are not committed, so any of them
can be absent and regenerated or fetched again.

An entry marked `local_only` (the anonymised dgx-spark capture and its
filtered benchmark corpus, `c-benign-all` and `c-benign`) is never
committed or published: results and reports show only its label and sha256.

## Imported and mixed sets (#82)

`mbench corpus import` assembles every importable capture of one or more
pinned-commit directories — `REPO@<full-sha>:<dir>`, read only through `git`
at the commit, never the working tree — into one corpus pcap:

```sh
uv run mbench corpus import \
  --from /path/to/mmt-security@129ce57c356dc5a0f6f495051c1198e2257be0df:check/pcap \
  --expect check/expect \
  --skip ngap \
  --label c-attack --licence Apache-2.0

uv run mbench corpus import \
  --from /path/to/mmt-test@501bf6632051da8dd3836003786a24efe0fb4cd7:data-sets/ftp \
  --from /path/to/mmt-test@501bf6632051da8dd3836003786a24efe0fb4cd7:data-sets/ip \
  --from /path/to/mmt-test@501bf6632051da8dd3836003786a24efe0fb4cd7:data-sets/tcp \
  --from /path/to/mmt-test@501bf6632051da8dd3836003786a24efe0fb4cd7:data-sets/ndn \
  --from /path/to/mmt-test@501bf6632051da8dd3836003786a24efe0fb4cd7:data-sets/THALES \
  --from /path/to/mmt-dpi@6ca85150ad20cd807b2a330ee41b828dcc0d6893:tools/phase0/ci/pcaps \
  --skip 'ngap|s1ap|gtp' \
  --label c-l7 --licence Apache-2.0
```

Each source capture is a *unit*: back to back on the timeline (a 1 s gap),
its packets rewritten into the unit's own reserved address space — unit *u*
owns `240.u>>8.u&255.0.0/16` inside 240.0.0.0/12 — with IPv4, IPv6, ARP and
transport checksums recomputed, so the same capture never shares a 5-tuple
with another unit. `--repeat N` replays the whole assembly N times, each
pass in new spaces. `--expect <dir>` converts mmt-security `check/expect`
rows to the entry's truth file (see docs/methodology.md §ground truth). A
capture is refused — recorded under `generator.excluded` with its reason —
when its `.opt`/`.env` sidecar cannot be expressed by the probe adapter
(`-R`, `-x`, or environment variables the adapter cannot pass), when it is
not Ethernet, is pcapng, is a byte-for-byte duplicate of an imported unit
(same capture and same expect), names an expect rule the classification
does not carry, or matches `--skip`.

`mbench corpus mix` interleaves an attacks corpus's units into a base
capture's timeline at a seeded order and offset, each injected copy in its
own address space, until the attack packet share reaches `--rate` (a unit is
never cut mid-attack); the ground truth is the union of both files', with
duplicate attack ids suffixed `#k`:

```sh
uv run mbench corpus mix --base c-large --attacks c-attack \
  --rate 1% --label c-mix-1
```

A base that already uses the reserved 240.0.0.0/4 range — an imported or
mixed entry — is refused: injected tuples could not be told apart from the
base's. Both commands are byte-for-byte deterministic: the same arguments
regenerate the same sha256 (the second run prints `unchanged`).

Known interaction with the B2 report-coverage check: the pinned probe
config runs with `enable-ip-defragmentation = false`, so non-initial IP
fragments — c-attack carries 168 packets the probe never attributes to a
session or protocol report (the `ip_frag_*`, `ping_of_death`, `SQLI`,
`ip_size` and `ip.options` units, less a small GRE double-count) — and a
run on the corpus ends `invalid` with "the tool's reports counted N
packets" although every pcap record was read. The same holds on the
untouched `check/pcap` sources, so the corpus is faithful to the
reference check runs (whose `check/expect` rows were produced under the
same no-defrag semantics); the alert stream and the detection score are
unaffected.
