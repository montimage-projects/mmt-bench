# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
#
# mmt-bench Snort 3 image: libdaq and snort3 built from source, all pinned.
#
# Every download is pinned: the BuildKit frontend and the base image by
# digest; the libdaq and snort3 release tarballs by sha256; the Ubuntu
# runtime packages by version (APT_PIN_* below). The build-only tools (gcc,
# make, cmake, autotools, curl) are not version-pinned.

ARG UBUNTU_IMAGE=ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8

# ---- pins -------------------------------------------------------------------
# snort3 release tag tarball (github.com/snort3/snort3 archive of the tag).
ARG SNORT_VERSION=3.13.3.0
ARG SNORT_SHA256=4fd9c7a7b5c9a705d6026c9819f18d51220ed9b72debb3e1dd6163c805b3c992
# libdaq release tag tarball (github.com/snort3/libdaq archive of the tag).
ARG DAQ_VERSION=3.0.29
ARG DAQ_SHA256=136deba78d195163687eb71a6dc81b725c27fde7765b7ef70eb741c371e887a8
# Ubuntu packages (noble-updates/-security, 2026-12-17). Ubuntu removes a
# version from the archive when it publishes the next update, and has no
# archive snapshot for arm64 (snapshot.ubuntu.com serves amd64 only). When a
# pinned version is gone, docker/apt-install-pinned.sh installs the current
# candidate with a loud WARNING and records it in /opt/snort3/VERSIONS
# (apt_pins=fallback). With MMT_STRICT_PINS=1 the build fails instead.
ARG MMT_STRICT_PINS=0
ARG APT_PIN_LIBPCAP=1.10.4-4.1ubuntu3.2
ARG APT_PIN_LIBDUMBNET=1.17.0-1ubuntu2
ARG APT_PIN_LIBHWLOC=2.10.0-1build1
ARG APT_PIN_LIBLUAJIT=2.1.0+git20231223.c525bcb+dfsg-1ubuntu0.1
ARG APT_PIN_LIBSSL=3.0.13-0ubuntu3.18
ARG APT_PIN_LIBPCRE2=10.42-4ubuntu2.2
ARG APT_PIN_ZLIB=1:1.3.dfsg-3.1ubuntu2.3
ARG APT_PIN_LIBLZMA=5.6.1+really5.4.5-1ubuntu0.4
ARG APT_PIN_LIBSTDCXX=14.2.0-4ubuntu2~24.04.2
ARG APT_PIN_LIBNUMA=2.0.18-1ubuntu0.24.04.1

# =============================================================================
# fetch: downloads only (release tarballs), all verified by sha256
# =============================================================================
FROM --platform=$BUILDPLATFORM ${UBUNTU_IMAGE} AS fetch
ARG SNORT_VERSION SNORT_SHA256 DAQ_VERSION DAQ_SHA256
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /fetch
RUN set -eux; \
    curl -fsSL -o "snort3-${SNORT_VERSION}.tar.gz" \
      "https://github.com/snort3/snort3/archive/refs/tags/${SNORT_VERSION}.tar.gz"; \
    echo "${SNORT_SHA256}  snort3-${SNORT_VERSION}.tar.gz" | sha256sum -c -; \
    curl -fsSL -o "libdaq-${DAQ_VERSION}.tar.gz" \
      "https://github.com/snort3/libdaq/archive/refs/tags/v${DAQ_VERSION}.tar.gz"; \
    echo "${DAQ_SHA256}  libdaq-${DAQ_VERSION}.tar.gz" | sha256sum -c -; \
    tar xzf "snort3-${SNORT_VERSION}.tar.gz"; \
    tar xzf "libdaq-${DAQ_VERSION}.tar.gz"

# =============================================================================
# build: libdaq then snort3, native build for $TARGETARCH
# =============================================================================
FROM ${UBUNTU_IMAGE} AS build
ARG TARGETARCH SNORT_VERSION DAQ_VERSION
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gcc g++ make cmake pkg-config git autoconf automake libtool \
      flex libfl-dev bison \
      libpcap-dev libdumbnet-dev libhwloc-dev libluajit-5.1-dev \
      libssl-dev libpcre2-dev zlib1g-dev liblzma-dev \
 && rm -rf /var/lib/apt/lists/*
COPY --from=fetch /fetch /fetch
# libdaq: only the modules the bench needs — pcap (offline replay) and dump
# (packet capture for debugging). Everything else needs extra libraries the
# runtime image then does not have to carry; the modules snort links are the
# static ones (ENABLE_STATIC_DAQ is the cmake default).
WORKDIR /src/libdaq
RUN set -eux; \
    cp -a "/fetch/libdaq-${DAQ_VERSION}/." .; \
    ./bootstrap; \
    ./configure --prefix=/usr/local \
      --disable-afpacket-module --disable-bpf-module \
      --disable-divert-module --disable-fst-module \
      --disable-gwlb-module --disable-netmap-module \
      --disable-nfq-module --disable-savefile-module \
      --disable-trace-module; \
    make -j"$(nproc)"; \
    make install; \
    ldconfig
# snort3: configure_cmake.sh populates ./build; install to /opt/snort3.
WORKDIR /src/snort3
RUN set -eux; \
    cp -a "/fetch/snort3-${SNORT_VERSION}/." .; \
    ./configure_cmake.sh --prefix=/opt/snort3 --build-type=Release \
      --disable-docs; \
    cd build; \
    make -j"$(nproc)" install; \
    /opt/snort3/bin/snort -V

# =============================================================================
# runtime: snort + the shared objects it loads
# =============================================================================
FROM ${UBUNTU_IMAGE} AS runtime
ARG SNORT_VERSION DAQ_VERSION SNORT_SHA256 DAQ_SHA256 \
    APT_PIN_LIBPCAP APT_PIN_LIBDUMBNET APT_PIN_LIBHWLOC APT_PIN_LIBLUAJIT \
    APT_PIN_LIBSSL APT_PIN_LIBPCRE2 APT_PIN_ZLIB APT_PIN_LIBLZMA \
    APT_PIN_LIBSTDCXX APT_PIN_LIBNUMA MMT_STRICT_PINS
COPY apt-install-pinned.sh /usr/local/bin/apt-install-pinned
RUN apt-get update \
 && apt-install-pinned /opt/snort3/apt-versions \
      libpcap0.8t64="${APT_PIN_LIBPCAP}" libdumbnet1="${APT_PIN_LIBDUMBNET}" \
      libhwloc15="${APT_PIN_LIBHWLOC}" libluajit-5.1-2="${APT_PIN_LIBLUAJIT}" \
      libssl3t64="${APT_PIN_LIBSSL}" libpcre2-8-0="${APT_PIN_LIBPCRE2}" \
      zlib1g="${APT_PIN_ZLIB}" liblzma5="${APT_PIN_LIBLZMA}" libstdc++6="${APT_PIN_LIBSTDCXX}" \
      libnuma1="${APT_PIN_LIBNUMA}" \
 && rm -f /usr/local/bin/apt-install-pinned \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/lib/libdaq* /usr/local/lib/
COPY --from=build /opt/snort3/ /opt/snort3/
RUN ln -s /opt/snort3/bin/snort /usr/local/bin/snort \
 && echo /usr/local/lib > /etc/ld.so.conf.d/snort3.conf && ldconfig \
 && printf 'snort3=%s\nsnort3_sha256=%s\nlibdaq=%s\nlibdaq_sha256=%s\n' \
        "${SNORT_VERSION}" "${SNORT_SHA256}" "${DAQ_VERSION}" "${DAQ_SHA256}" \
        > /opt/snort3/VERSIONS \
 && cat /opt/snort3/apt-versions >> /opt/snort3/VERSIONS \
 && rm -f /opt/snort3/apt-versions \
 && /opt/snort3/bin/snort -V
LABEL org.opencontainers.image.title="mmt-bench snort3" \
      io.montimage.snort3.version="${SNORT_VERSION}" \
      io.montimage.libdaq.version="${DAQ_VERSION}"
COPY entrypoint.sh /usr/local/bin/mmt-bench-tool
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/mmt-bench-tool"]
CMD ["snort", "-V"]
