#!/bin/sh
# extract-rules.sh [DEST] [IMAGE] — copy the mmt-security rule set out of the
# pinned probe image into DEST (default: local/rulesets/mmt-security, the
# ruleset campaigns/smoke.yaml resolves), and write PROVENANCE.json beside it.
#
# The compiled .so rules live in the image at /opt/mmt/security/rules. They
# are architecture-specific build artefacts, so they are never committed:
# each host copies them out of its own build (tools/docker/mmt-probe). The
# rules' XML sources live at /opt/mmt/security/rules-xml — architecture-
# independent; they come out too so `mbench rules classify` derives each
# rule's class from them (#80).
#
# PROVENANCE.json records which image the rules came from — the resolved
# image id, the io.montimage.mmt-security.commit label, the copied set's
# digest and each file's sha256, plus each XML's sha256 — so `mbench run`
# can refuse a ruleset whose staged rules do not come from the image under
# test (#66) and `mbench rules classify` can verify the XML it classified
# is the XML the extraction recorded. A rebuilt image has a new id: re-run
# this script after every rebuild, on the same tag.
set -eu
export LC_ALL=C

dest="${1:-local/rulesets/mmt-security}"
image="${2:-mmt-bench/mmt-probe:local}"

mkdir -p "$dest"
dest="$(cd "$dest" && pwd)"

# The image id the adapter records for the ref: a name@sha256 ref's own
# digest, the daemon's image id for a tag — resolved before anything is
# staged, so a tag that names no image fails here.
case "$image" in
  *@*) image_id="${image##*@}" ;;
  *) image_id=$(timeout 60 docker image inspect -f '{{.Id}}' "$image") ;;
esac
security_commit=$(timeout 60 docker image inspect \
  -f '{{index .Config.Labels "io.montimage.mmt-security.commit"}}' "$image")

rm -f "$dest"/*.so "$dest"/*.xml "$dest"/PROVENANCE.json  # a rebuilt image's set replaces the last copy's

# An mbench- container, --rm, no network, like every container the harness
# starts; --user keeps the copied files owned by the invoking user.
# --pull never keeps the extraction strictly local: a missing or typo'd image
# fails fast instead of trying a registry pull; timeout caps a hung daemon.
# The XML must be there: an image built before rules-xml existed fails here.
timeout 120 docker run --rm --pull never --name "mbench-extract-rules-$$" \
  --network none \
  --user "$(id -u):$(id -g)" -w / \
  -v "$dest:/data" \
  "$image" sh -c 'cp /opt/mmt/security/rules/*.so /data/ && cp /opt/mmt/security/rules-xml/*.xml /data/'

cd "$dest"
# The set's digest: one "<sha256>  <name>" line per .so, sorted by name —
# the same lines the harness's rule-set hash hashes (PROVENANCE.json itself
# and the XML are never part of it).
lines=$(for f in *.so; do sha256sum "$f"; done)
ruleset_sha256=$(printf '%s\n' "$lines" | sha256sum | cut -d' ' -f1)
files=$(printf '%s\n' "$lines" | sed 's/^\([0-9a-f]\{64\}\)  \(.*\)$/"\2": "\1"/' | paste -sd, -)
xml_lines=$(for f in *.xml; do sha256sum "$f"; done)
xml_files=$(printf '%s\n' "$xml_lines" | sed 's/^\([0-9a-f]\{64\}\)  \(.*\)$/"\2": "\1"/' | paste -sd, -)
cat > PROVENANCE.json <<EOF
{
  "schema_version": 1,
  "image": "$image",
  "image_id": "$image_id",
  "security_commit": "$security_commit",
  "ruleset_sha256": "$ruleset_sha256",
  "files": {$files},
  "xml_files": {$xml_files}
}
EOF

echo "$dest: $(ls "$dest"/*.so | wc -l) rules + $(ls "$dest"/*.xml | wc -l) XML copied out of $image ($image_id)"
