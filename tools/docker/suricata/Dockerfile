# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
#
# mmt-bench Suricata image: the upstream jasonish/suricata image, pinned by
# its manifest-list digest (multi-arch: amd64 and arm64). Nothing is added —
# the adapter mounts the generated config, the rules and the workdir at run
# time; the image is repackaged under the mmt-bench tag only so the SUT
# record pins one name and digest per tool (#85).
#
# Bumping the version: update the tag and the digest together, then
# regenerate suricata-upstream.yaml (see README.md) — the adapter's config
# profiles are transforms of the file the pinned image ships at
# /etc/suricata.dist/suricata.yaml.
ARG SURICATA_IMAGE=jasonish/suricata:8.0.9@sha256:95cdabc09d8b52c0c783e421793e9434568b7bafba3b8cf9e192e00593f39cdf
FROM ${SURICATA_IMAGE}
LABEL org.opencontainers.image.title="mmt-bench suricata" \
      io.montimage.suricata.version="8.0.9"
