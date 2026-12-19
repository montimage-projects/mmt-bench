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

`gen c-layers` writes a pair, `data/<label>-match.pcap` and
`data/<label>-nomatch.pcap`, for the P5 layer rules (#88,
`rulesets/p5-layers/`): deterministic trigger units, ~1% of the packets per
network layer — an ARP reply from a watched sender IP, an IPv4 packet with
TTL 99, a TCP SYN carrying payload, a UDP datagram to a watched port with a
fixed payload prefix, an HTTP/1.1 GET whose URI carries a fixed token — the
HTTP units alternate between ports 80 and 8080, so the port-agnostic l7-http
rules must prove it on both — over
benign filler that satisfies no trigger. TCP and HTTP units run complete
handshakes. The `match` variant's truth names each
trigger packet with the rule ids every tool reports for it; the `nomatch`
variant's truth is empty. Both entries record the exact per-layer counts
under `generator.trigger_counts`. `--data-in-syn` does not apply.

The `c-flows-*` sets are the P3 flow-count sweep corpora (#106): c-small
frames (64 B) spread over 1 k, 10 k, 100 k and 1 M concurrent flows. `gen`
round-robins the packets over the `--flows N` distinct 5-tuples — packet *i*
runs on tuple *i* mod *N* — so the flows are interleaved, never one after
another, and a flow's packets are N µs apart, far inside the probe's 60 s
default session timeout: all N flows are open for the whole capture. All
four keep the same seed (0):

| label        | packets   | flows     | packets/flow | file size |
| ------------ | --------- | --------- | ------------ | --------- |
| c-flows-1k   | 1 000 000 | 1 000     | 1 000        | ~80 MB    |
| c-flows-10k  | 1 000 000 | 10 000    | 100          | ~80 MB    |
| c-flows-100k | 1 000 000 | 100 000   | 10           | ~80 MB    |
| c-flows-1m   | 2 000 000 | 1 000 000 | 2            | ~160 MB   |

```sh
uv run mbench corpus gen c-small --seed 0 --packets 1000000 --flows 1000 \
  --label c-flows-1k
```

The 1 M set gets two packets per flow so its session table still reaches
the full million entries before the capture ends (at one packet per flow
it only fills in the last packet); the sweep's other points hold their
declared count for ≥90 % of the capture.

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
  --skip '32\.botcc' \
  --label c-attack --licence Apache-2.0

uv run mbench corpus import \
  --from /path/to/mmt-security@129ce57c356dc5a0f6f495051c1198e2257be0df:check/pcap \
  --from /path/to/mmt-test@501bf6632051da8dd3836003786a24efe0fb4cd7:data-sets/ftp \
  --from /path/to/mmt-test@501bf6632051da8dd3836003786a24efe0fb4cd7:data-sets/ip \
  --from /path/to/mmt-test@501bf6632051da8dd3836003786a24efe0fb4cd7:data-sets/tcp \
  --from /path/to/mmt-test@501bf6632051da8dd3836003786a24efe0fb4cd7:data-sets/ndn \
  --from /path/to/mmt-test@501bf6632051da8dd3836003786a24efe0fb4cd7:data-sets/THALES \
  --from /path/to/mmt-dpi@6ca85150ad20cd807b2a330ee41b828dcc0d6893:tools/phase0/ci/pcaps \
  --skip '^(?:[0-9]+\.|dicom_|http_)(?!.*benign)' \
  --skip '(?:ssh_logins|gre_pptp_v1|ip_frag_linux|ip_frag_trains|dns_burst|trojan_generic_uris|http_parallel)_benign' \
  --skip 'teardrop' \
  --skip 'gtp' \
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
uv run mbench corpus mix --base c-small --attacks c-attack \
  --rate 1% --skip '96\.http2_dos' --label c-mix-1
```

A base that already uses the reserved 240.0.0.0/4 range — an imported or
mixed entry — is refused: injected tuples could not be told apart from the
base's. Both commands are byte-for-byte deterministic: the same arguments
regenerate the same sha256 (the second run prints `unchanged`). A rebuild
keeps the entry's `description` unless `--description` is given.

What the corpus entries carry:

- `c-attack` is every importable capture of mmt-security `check/pcap`,
  sidecar-dependent captures excluded (`-R`, `-x`, env vars the adapter
  cannot pass) — the benign units ride along, `95.ngap_initialuemessage_benign`
  included (its expect file is empty: ten SCTP packets, no truth rows).
  `32.botcc.pcap` is skipped: rule 32's verdict is a literal blacklist
  lookup on the packet's addresses, which the unit remap rewrites — the
  rule can never fire on the imported copy, so the unit cannot score
  (#103).
- `c-l7` is the benign set: the mmt-security `check/pcap` units the issue
  names (FTP `48.ftp_active_benign`, HTTP/2 `98.http2_fuzzing_benign_json`,
  NGAP `95.ngap_initialuemessage_benign`, the DICOM
  `dicom_{dcmtk,pynetdicom}_benign_attacks` — `dicom_segmenting_benign`
  excludes itself on its `.opt`), mmt-test `data-sets` and mmt-dpi's phase0
  pcaps with NGAP and S1AP included. `gtp.pcap` stays out: GTP is
  signature-detected on UDP and tunnels inner IP, so the probe attributes
  its packets once per layer while the derived B2 declaration covers only
  the IP-protocol tunnels (4/41/47) — the corpus could not honestly declare
  its own gap with GTP in it. The teardrop sample is excluded as attack
  traffic (an overlapping-fragment DoS has no place in an unlabeled benign
  corpus); `ftp_login_fail` and the `*_benign_attacks`/`fuzzing_benign_json`
  units stay as borderline-benign — their traffic is benign sessions whose
  quirks mmt-security expects rules to fire on, which a scored c-l7 cell
  would count as false positives.
- The `c-mix-*` entries inject `c-attack` units into the synthetic `c-small`
  base: seeded order and offsets, whole units until the attack packet share
  reaches `--rate` — so the real share overshoots the rate a little (the
  manifest records `attack_packets` exactly; at the 0.1 % tier whole units
  land at 0.136 %). `96.http2_dos` is skipped: rule 96 counts HTTP/2
  control packets globally over all sessions per 1 ms window — one window
  yields one alert, attributed to whichever packet crossed the threshold,
  so interleaved copies cannot each carry their own expectation and its
  alerts land on other units' HTTP/2 sessions. The unit stays in c-attack,
  where it is the sole HTTP/2 source and scores honestly (#103).

Known limitations:

- Only addresses are remapped — L3 endpoints and ARP protocol addresses;
  ports stay, and payloads are never touched: an ICMP error's quoted inner
  header keeps its original addresses, and a tunnelled packet's inner
  endpoints keep theirs — the engine reports the inner session, so the
  truth names the inner pair too (`18.gre*`, #103).
- A mix anchors each injected unit at a seeded offset inside the base
  window — but a unit longer than the base's whole span pins to the base
  start: on the generated bases (~1 s for c-small, ~0.1 s for c-large —
  1 µs between packets) nearly every attack unit outlasts the window, so
  attacks cluster at the beginning instead of spreading through the
  duration.
- The declared B2 gap (`generator.unreported_packets`, see
  docs/methodology.md) is derived for the pinned probe behaviour — a
  sessionizer that reassembles IP fragments unconditionally and walks the
  4/41/47 tunnels. Another tool's accounting can legitimately differ; the
  field is mmt-probe-specific, and GTP is left out of the corpora for that
  reason (above).
