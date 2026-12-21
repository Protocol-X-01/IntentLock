#!/bin/sh
# Fixed-role connector. TLS and SNP authentication occur at the endpoints.
set -eu
if [ "$#" -ne 1 ]; then exit 64; fi
case "$1" in /*) ;; *) exit 64;; esac
case "$1" in *,*|*'
'*) exit 64;; esac
[ -S "$1" ] || exit 69
exec /usr/bin/socat -T 20 -t 5 STDIO "UNIX-CONNECT:$1"
