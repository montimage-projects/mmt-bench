# Snort 3 image for mmt-bench

The image runs Snort 3 (with libdaq) for mmt-bench's offline benchmarks
(#86). It is built here by hand or by the adapter; it is never the
production image of anything.

## Pins (see the Dockerfile ARGs)

| piece | pin |
|-------|-----|
| BuildKit frontend | `docker/dockerfile:1.7` pinned by digest in the `# syntax=` line |
| base image | `ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8` (amd64 and arm64) |
| snort3 | tag `3.13.3.0`, the GitHub tag tarball pinned by sha256 `4fd9c7a7…b3c992` — the release publishes no source asset, so the tag archive is the pinned source |
| libdaq | tag `v3.0.29`, the GitHub tag tarball pinned by sha256 `136deba7…e887a8` (same policy) |
| Ubuntu runtime packages | version-pinned (`APT_PIN_*` args): libpcap, libdumbnet, libhwloc, libluajit, libssl, libpcre2, zlib, liblzma, libstdc++, libnuma — the shared objects the snort binary loads |

libdaq is built with only the modules the bench needs — `pcap` (offline
replay) and `dump` — statically linked (`ENABLE_STATIC_DAQ`, the default),
so a run needs no `--daq-dir`. snort3 builds via its own
`configure_cmake.sh` into `/opt/snort3`, `--build-type=Release`,
`--disable-docs`. The `fetch` stage downloads and sha256-verifies every
tarball before any compile.

`/opt/snort3/VERSIONS` records every pin — the source versions and their
tarball sha256s, the apt versions actually installed and `apt_pins=exact`
or `fallback` — and reaches the tools record through the `versions`
entrypoint output.

## Build

```sh
docker build -t mmt-bench/snort3:local tools/docker/snort3
```

`docker image inspect -f '{{.Id}}' mmt-bench/snort3:local` gives the
`sha256:` digest the adapter records. `MMT_STRICT_PINS=1` makes the build
fail when an apt pin has left the Ubuntu archive instead of falling back
to the current candidate (`apt-install-pinned.sh`, shared with the
mmt-probe image).

## Entrypoint

`mmt-bench-tool` dispatches on its first argument:

- `snort …` — run snort (`snort -c snort.lua -r pcap -l dir -z 1` for the
  bench's offline mode);
- `versions` — print `/opt/snort3/VERSIONS`, then `snort -V`, then
  `snort --daq-list` (the linked DAQ modules — the image's build flags);
- anything else is executed verbatim (`cat`, `sh`, …).

Snort is installed under `/opt/snort3` (`bin/snort`, `etc/snort/*.lua`)
with `libdaq` under `/usr/local`; `snort` is also on `PATH` via a
`/usr/local/bin` symlink.

## Config and rules

Licence: the test fixtures `tests/fixtures/snort3/stock-snort.lua` and
`tests/fixtures/snort3/stock-snort_defaults.lua` are Snort 3's own shipped
config files (copyright Cisco and/or its affiliates), committed unchanged
and distributed under their upstream licence, GPL-2.0-only. They are not
covered by any licence of this repository.

The adapter never edits the shipped lua files inside the image. For a run
it writes the workdir's own `snort.lua`:

- `recommended` — the image's shipped `snort.lua` fetched out of it
  verbatim, plus the bench block;
- `minimal` — a generated config with only the inspectors the bench needs
  (`stream`, `stream_tcp`, `stream_udp`, `http_inspect`) over the shipped
  `snort_defaults.lua` tables.

Both write the shipped `snort_defaults.lua` beside the entry config (the
stock `include 'snort_defaults.lua'` resolves next to it) and the same
bench block: `alert_json` to a file, `perf_monitor` for its exit-stats
counter, `file_inspect` re-pointed at the image's `file_magic.rules`, and
`ips` with the staged rules' `include` when the ruleset enables
detection. The staged `.rules` files sit under `<workdir>/rules/` behind
the generated `mbench.rules` — a rules file holding one `include` per
staged file — so the recorded config's hash covers everything that ran.

A snort ruleset is a text `.rules` file or a directory of them —
`rulesets/<id>.yaml` defs with `tool: snort3` describe named sets. Rules
are never extracted from the image: a snort3 set declares
`provenance.from_image: false` (or the campaign item's own
`from_image: false`), and the adapter records that.
