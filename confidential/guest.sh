#!/bin/sh
# Run inside the measured SNP guest only, as a dedicated user, over a duplex byte stream.
set -eu
umask 077
ulimit -c 0
[ "$#" -eq 3 ] || exit 64
case "$1:$2:$3" in /*:/*:/*) ;; *) exit 64;; esac
[ -c /dev/sev-guest ] && [ -c /dev/tpmrm0 ] || exit 69
[ "$(wc -l < /proc/swaps)" -eq 1 ] || exit 69
exec /usr/bin/bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
 --setenv GOMAXPROCS 2 --ro-bind "$1" /signer --bind "$2" /state --ro-bind "$3" /keys --dev /dev \
 --dev-bind /dev/tpmrm0 /dev/tpmrm0 --dev-bind /dev/sev-guest /dev/sev-guest \
 /signer guest /state
