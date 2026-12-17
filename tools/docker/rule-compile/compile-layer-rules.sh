#!/usr/bin/env bash
# Compile rulesets/p5-layers/<layer>/mmt.xml into
# local/p5-layers/mmt/<layer>.so using the scratch toolchain image
# (default mmt-bench/mmt-probe:f88, built from
# tools/docker/rule-compile/Dockerfile). local/ is never committed.
#
# Layers whose mmt.xml carries no <property> (not-expressible cells in
# rulesets/p5-layers/mapping.yaml) are skipped. Usage:
#   tools/docker/rule-compile/compile-layer-rules.sh [--image mmt-bench/mmt-probe:f88]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
IMAGE="mmt-bench/mmt-probe:f88"
SRC_DIR="$ROOT/rulesets/p5-layers"
OUT_DIR="$ROOT/local/p5-layers/mmt"

while [ $# -gt 0 ]; do
  case "$1" in
    --image) IMAGE="$2"; shift 2 ;;
    *) echo "usage: $0 [--image <tag>]" >&2; exit 2 ;;
  esac
done

compiled=0
skipped=0
for xml in "$SRC_DIR"/*/mmt.xml; do
  layer="$(basename "$(dirname "$xml")")"
  if ! grep -q '<property' "$xml"; then
    echo "== $layer: no <property> — not-expressible, skipped"
    skipped=$((skipped + 1))
    continue
  fi
  mkdir -p "$OUT_DIR"
  echo "== $layer: compiling mmt.xml -> local/p5-layers/mmt/$layer.so"
  timeout 120 docker run --rm \
    --network none \
    -v "$SRC_DIR/$layer:/in:ro" \
    -v "$OUT_DIR:/out" \
    -w /out \
    "$IMAGE" \
    /opt/mmt/security/bin/compile_rule "/out/$layer.so" /in/mmt.xml
  test -f "$OUT_DIR/$layer.so"
  compiled=$((compiled + 1))
done

echo "compiled=$compiled skipped=$skipped -> $OUT_DIR"
