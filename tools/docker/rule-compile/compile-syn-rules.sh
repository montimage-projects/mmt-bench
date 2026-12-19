#!/usr/bin/env bash
# Regenerate the P3 synthetic mmt-security rule sets (#106):
#
#   local/rulesets/mmt-security-syn/2.simple.http.1_1000.{xml,so}
#     — the whole r-syn-1k set (rules 1-1000)
#   local/rulesets/mmt-security-syn/2.simple.http.1001_10000.{xml,so}
#     — r-syn-10k stages both files (rules 1-10000)
#
# The XML comes from mmt-security's own scale-test generator
# test/gen_xml_HTTP_rules.sh at the pinned commit — read with `git show`,
# the module repo is never written — and compiled by the pinned toolchain
# image (tools/docker/rule-compile, default mmt-bench/mmt-probe:f88), the
# same mmt-security commit and gcc the probe image's rules were built with.
#
# compile_rule -c emits C stamped with the build wall-clock three times
# (header comment, version.created_date, BUILD_INFO "date"); all are
# normalised before gcc so a rebuild reproduces the committed digests —
# the image pins the compiler, the only nondeterminism was the clock.
# Everything runs inside the container.
#
#   tools/docker/rule-compile/compile-syn-rules.sh --repo <mmt-security checkout>
#       [--image mmt-bench/mmt-probe:f88] [--check]
#
# Writes (never committed): local/rulesets/mmt-security-syn/*.{xml,so}
# Records (committed):      rulesets/mmt-security-syn.sha256
#   --check rebuilds and diffs the digests instead of recording them.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SECURITY_COMMIT="129ce57c356dc5a0f6f495051c1198e2257be0df"
IMAGE="mmt-bench/mmt-probe:f88"
REPO=""
OUT_DIR="$ROOT/local/rulesets/mmt-security-syn"
SUMS="$ROOT/rulesets/mmt-security-syn.sha256"
CHECK=0

while [ $# -gt 0 ]; do
  case "$1" in
    --repo)  REPO="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --check) CHECK=1; shift ;;
    *) echo "usage: $0 --repo <mmt-security checkout> [--image <tag>] [--check]" >&2; exit 2 ;;
  esac
done
if [ -z "$REPO" ]; then
  echo "$0: --repo <mmt-security checkout> is required" >&2
  exit 2
fi
# Read-only contract: the commit must exist in the checkout; the script only
# ever runs `git show`/`cat-file` against it (the module repos are LGram's).
git -C "$REPO" cat-file -e "$SECURITY_COMMIT" 2>/dev/null || {
  echo "$0: $REPO does not hold $SECURITY_COMMIT" >&2; exit 2; }
# resolve (not realpath -m: macOS has no -m); the checkout itself is never
# written so its own state does not matter
REPO="$(cd "$REPO" && pwd)"

if [ "$CHECK" = 1 ]; then
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/syn-rules-check.XXXXXX")"
  trap 'rm -rf "$WORK"' EXIT
else
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/syn-rules.XXXXXX")"
  trap 'rm -rf "$WORK"' EXIT
  mkdir -p "$OUT_DIR"
fi
BUILD="$OUT_DIR"
if [ "$CHECK" = 1 ]; then
  BUILD="$WORK/out"
  mkdir -p "$BUILD"
fi

# The upstream generator, at the pinned commit — the XML it prints is
# deterministic (every property body identical but the property_id).
git -C "$REPO" show "$SECURITY_COMMIT:test/gen_xml_HTTP_rules.sh" > "$WORK/gen.sh"

# One container turn per range: generate the XML, compile_rule it to C,
# normalise the build stamp, gcc it to the .so.
gen_range() { # <from> <to>
  local from="$1" to="$2" name="2.simple.http.${1}_${2}"
  echo "== $name: rules $from-$to"
  timeout 1800 docker run --rm --network none \
    -v "$WORK:/src:ro" \
    -v "$BUILD:/work" \
    -w /work \
    "$IMAGE" \
    bash -c "
      set -e
      bash /src/gen.sh $from $to > /work/$name.xml
      /opt/mmt/security/bin/compile_rule /work/$name.c /work/$name.xml -c
      # strip every wall-clock stamp compile_rule emits: the header comment,
      # version.created_date, and the BUILD_INFO "date" — else the .so differs
      sed -i -e 's/generated automatically on .*/generated automatically on NORMALIZED/' \
             -e 's/\\.created_date=[0-9]*/.created_date=0/' \
             -e 's/[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9:]*Z/1970-01-01T00:00:00Z/' \
             /work/$name.c
      /usr/bin/gcc -fPIC -shared /work/$name.c -o /work/$name.so \
        -I /opt/mmt/security/include
      rm -f /work/$name.c
    "
}

gen_range 1 1000
gen_range 1001 10000

digests() { # <dir>
  (cd "$1" && sha256sum ./*.xml ./*.so | sort -k2 | \
    sed "s|  \./|  local/rulesets/mmt-security-syn/|")
}

if [ "$CHECK" = 1 ]; then
  if digests "$BUILD" | diff -u "$SUMS" - ; then
    echo "ok: regenerated digests match $SUMS"
  else
    echo "FAIL: regenerated digests differ from $SUMS" >&2
    exit 1
  fi
else
  digests "$BUILD" > "$SUMS.tmp"
  mv "$SUMS.tmp" "$SUMS"
  cat "$SUMS"
  echo "wrote $SUMS -> $OUT_DIR"
fi
