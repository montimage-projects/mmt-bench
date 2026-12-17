# Suricata image for mmt-bench

The image is the upstream [`jasonish/suricata`](https://hub.docker.com/r/jasonish/suricata)
release for Suricata 8.0.9, pinned by its manifest-list digest (the tag and
digest move together — the digest alone is what `docker run` resolves):

| piece | pin |
|-------|-----|
| upstream image | `jasonish/suricata:8.0.9@sha256:95cdabc09d8b52c0c783e421793e9434568b7bafba3b8cf9e192e00593f39cdf` (multi-arch: amd64 and arm64) |

Nothing is added to it: the adapter mounts the generated `suricata.yaml`,
the staged `.rules` files, the workdir and the pcap at run time, so the
image stays a pure upstream pin. It is rebuilt under the mmt-bench tag so
the adapter's default image and the SUT record name one thing.

## Build

```sh
docker build -t mmt-bench/suricata:local tools/docker/suricata
```

`docker image inspect -f '{{.Id}}' mmt-bench/suricata:local` gives the
`sha256:` image id the adapter records — locally built images pin by image
id, pulled images by manifest digest.

## `suricata-upstream.yaml`

`suricata-upstream.yaml` beside this README is the default configuration
the pinned image ships at `/etc/suricata.dist/suricata.yaml`, extracted
verbatim:

```sh
docker run --rm --entrypoint cat \
  jasonish/suricata:8.0.9@sha256:95cdabc09d8b52c0c783e421793e9434568b7bafba3b8cf9e192e00593f39cdf \
  /etc/suricata.dist/suricata.yaml > tools/docker/suricata/suricata-upstream.yaml
```

Licence: `suricata-upstream.yaml` is Suricata's own file (Suricata 8.0.9,
copyright the Open Information Security Foundation), committed unchanged
and distributed under its upstream licence, GPL-2.0-only. It is not
covered by any licence of this repository.

The adapter's two config profiles are generated transforms of this file
(`docs/methodology.md` names them): `recommended` keeps the upstream
defaults with only the eve `alert` and `stats` loggers on; `minimal` also
turns off every app-layer parser the ruleset's protocols do not need. On
an image bump, re-extract the file so the profiles start from the new
upstream defaults.

## Runs

The adapter starts the container as `suricata -c /data/suricata.yaml -r
/pcap/<name> -l /data/log --runmode single` (t1; `--runmode autofp` with
`threading.cpu-affinity.worker-cpu-set.threads: N` for tN≥2), mounts the
workdir read-write and every input read-only, and names the container
`mbench-suricata-*`. It never touches other containers.
