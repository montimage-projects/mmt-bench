# mmt-bench zeek image

The image runs Zeek (`zeek/zeek`, BSD-3-Clause) for mmt-bench's offline
benchmarks (#87). Unlike mmt-probe's, nothing is built here: the Dockerfile
pins the official multi-arch image by manifest digest on the LTS line —
`zeek/zeek:lts@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366`
(Zeek 9.0.2 when pinned). The manifest digest resolves per platform, so the
same pin builds amd64 and arm64.

## Build

```sh
docker build -t mmt-bench/zeek:local tools/docker/zeek
```

`docker image inspect -f '{{.Id}}' mmt-bench/zeek:local` gives the `sha256:`
image id the adapter records in the SUT's tools record, beside the upstream
`zeek --version` string (`zeek version 9.0.2`) and the `zeek -V` build info.

## Re-pinning

`docker pull zeek/zeek:lts`, then `docker inspect -f '{{index .RepoDigests 0}}'
zeek/zeek:lts` — put the new digest in the Dockerfile's `ZEEK_IMAGE` ARG and
update this README's pin line and version note.
