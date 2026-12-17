#!/bin/sh
# mmt-bench Snort 3 image entrypoint: dispatch to one of the installed tools.
#   snort <args>               /opt/snort3/bin/snort <args>
#   versions                   print /opt/snort3/VERSIONS, `snort -V`,
#                              then `snort --daq-list` (the modules snort
#                              links — its daq build flags)
# Anything else is executed verbatim.
set -eu
cmd="${1:-}"
case "$cmd" in
  snort)
    shift; exec /opt/snort3/bin/snort "$@" ;;
  versions)
    cat /opt/snort3/VERSIONS
    /opt/snort3/bin/snort -V
    /opt/snort3/bin/snort --daq-list || true
    exit 0 ;;
  "")
    echo "usage: snort|versions|<command>" >&2
    exit 2 ;;
  *)
    exec "$@" ;;
esac
