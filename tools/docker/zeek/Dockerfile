# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
#
# mmt-bench zeek image (#87): the official multi-arch image, pinned by
# manifest digest on the LTS line (currently Zeek 9.0.2; `lts` moves with
# the LTS releases, the digest pins this one). No build steps: the adapter
# mounts the run's workdir and scripts and runs `zeek` directly — the
# upstream image ships no entrypoint, so the container command is the tool.
#
# The manifest digest resolves per-platform (amd64 and arm64 share it);
# re-pinning = `docker pull zeek/zeek:lts`, `docker inspect` the new
# RepoDigest, update the ARG below and this comment's version.

ARG ZEEK_IMAGE=zeek/zeek:lts@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366
FROM ${ZEEK_IMAGE}

LABEL org.opencontainers.image.title="mmt-bench zeek" \
      org.opencontainers.image.source="https://github.com/montimage-projects/mmt-bench"
