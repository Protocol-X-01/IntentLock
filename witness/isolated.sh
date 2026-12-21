#!/bin/sh
# Copyright 2026 Protocol-X. Install as an operator-controlled forced command.
set -eu
umask 077
ulimit -c 0
[ "$#" -eq 4 ] || exit 64
binary=$1
state=$2
mode=$3
role=$4
case "$binary:$state" in /*:/*) ;; *) exit 64;; esac
case "$role" in identity-key|init|broker|observer|transfer|identity|consent|seal|inspect|candidate|lock|join|commit) ;; *) exit 64;; esac
set -- --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv --setenv GOMAXPROCS 2 --ro-bind "$binary" /signer --bind "$state" /state --dev /dev
case "$mode" in
 hardware) set -- "$@" --dev-bind /dev/tpmrm0 /dev/tpmrm0 ;;
 sim) [ -S "$state/sim" ] || exit 65 ;;
 *) exit 64;;
esac
exec /usr/bin/bwrap "$@" /signer witness /state "$mode" "$role"
