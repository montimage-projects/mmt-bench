# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
#
# Rule-compilation toolchain for custom mmt-security XML rules (#88).
#
# The pinned probe image (tools/docker/mmt-probe) ships compile_rule in
# /opt/mmt/security/bin but not what it needs to run: /usr/bin/gcc,
# /opt/mmt/security/include (removed in the runtime stage) and
# /opt/mmt/dpi/include (only lib/ is copied). This scratch image layers
# exactly those three pieces on top of the probe image, keeping the same
# pins — DPI release .deb and mmt-security commit — so a .so built here is
# ABI-identical to what the probe loads.
#
# Build (from the repo root):
#   docker build -f tools/docker/rule-compile/Dockerfile -t mmt-bench/mmt-probe:f88 .
# The BASE arg lets the same file extend any other probe tag.

ARG UBUNTU_IMAGE=ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8
ARG BASE=mmt-bench/mmt-probe:local

# =============================================================================
# fetch: pinned DPI .deb (for /opt/mmt/dpi/include) and mmt-security sources
# (for /opt/mmt/security/include) — same verification as the probe Dockerfile
# =============================================================================
FROM ${UBUNTU_IMAGE} AS fetch
ARG DPI_VERSION=1.10.3
ARG DPI_BUILD=6a0afb46
ARG DPI_SHA256SUMS_SHA256=f7f7a80990bdb3c98f48978ff2bf00fa649a5c70633c906bd666543449ea6ed5
ARG SECURITY_REPO=https://github.com/montimage-projects/mmt-security.git
ARG SECURITY_COMMIT=129ce57c356dc5a0f6f495051c1198e2257be0df
ARG TARGETARCH
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl git \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /fetch
RUN set -eux; \
    base="https://github.com/Montimage/mmt-dpi/releases/download/v${DPI_VERSION}"; \
    curl -fsSL -o SHA256SUMS "$base/SHA256SUMS"; \
    echo "${DPI_SHA256SUMS_SHA256}  SHA256SUMS" | sha256sum -c -; \
    case "$TARGETARCH" in arm64) a=aarch64;; amd64) a=x86_64;; *) echo "unsupported $TARGETARCH"; exit 1;; esac; \
    f="mmt-dpi_${DPI_VERSION}_${DPI_BUILD}_ubuntu-24.04_${a}.deb"; \
    curl -fsSL -o "$f" "$base/$f"; \
    grep "  $f\$" SHA256SUMS | sha256sum -c -
# mmt-security at the same commit the probe image was built from.
RUN set -eux; \
    git init -q mmt-security; \
    git -C mmt-security fetch -q --depth 1 "${SECURITY_REPO}" "${SECURITY_COMMIT}"; \
    git -C mmt-security checkout -q FETCH_HEAD; \
    test "$(git -C mmt-security rev-parse HEAD)" = "${SECURITY_COMMIT}"

# =============================================================================
# runtime: probe image + gcc + the include dirs compile_rule's gcc needs
# =============================================================================
FROM ${BASE}
COPY --from=fetch /fetch/*.deb /tmp/
RUN set -eux; \
    # the runtime stage only copied lib/: install the same pinned .deb so
    # /opt/mmt/dpi/include exists (the identical lib is overwritten)
    dpkg -i /tmp/mmt-dpi_*.deb; \
    rm -f /tmp/mmt-dpi_*.deb; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc libc6-dev; \
    rm -rf /var/lib/apt/lists/*
# /opt/mmt/security/include, rebuilt exactly as mmt-security's Makefile
# copy_files lays it out: src/dpi/* plus src/lib/*.h.
COPY --from=fetch /fetch/mmt-security/src/dpi /opt/mmt/security/include
COPY --from=fetch /fetch/mmt-security/src/lib /tmp/security-lib
RUN set -eux; \
    cp /tmp/security-lib/*.h /opt/mmt/security/include/; \
    rm -f /opt/mmt/security/include/rule_verif_engine_internal.h; \
    rm -rf /tmp/security-lib
WORKDIR /data
