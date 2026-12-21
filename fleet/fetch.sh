#!/bin/bash
# Copyright 2026 Protocol-X. Run inside an extracted archive for the CLI, or in bin/g12 with --lab.
set -euo pipefail
umask 077
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
if [[ ! -f etcdctl || ( ${1:-} == --lab && ! -f etcd ) ]];then
 curl -fsSL https://github.com/etcd-io/etcd/releases/download/v3.7.5/etcd-v3.7.5-linux-amd64.tar.gz -o "$d/etcd.tgz"
 echo "c94423a71b2fd7ce4f291968ae7d7bc76194ee16b99d2d8a83001f25f64712b4  $d/etcd.tgz"|sha256sum -c -
 tar -xzf "$d/etcd.tgz" -C "$d" --strip-components=1 etcd-v3.7.5-linux-amd64/{etcdctl,etcd}
 if [[ ! -e etcdctl ]];then install -m755 "$d/etcdctl" .;fi
 if [[ ${1:-} == --lab && ! -e etcd ]];then install -m755 "$d/etcd" .;fi
fi
echo 'd32c86658123a1e32b15fc110b31d1a362b8f990dad11458c99491ae40cb50f0  etcdctl'|sha256sum -c -
if [[ ${1:-} == --lab ]];then
 echo '8820a9eb86c3de04cb302bf652832af606f6188446fd70013d42479b17c13f6d  etcd'|sha256sum -c -
fi
