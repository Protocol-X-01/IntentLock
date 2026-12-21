#!/bin/sh
# Copyright 2026 Protocol-X. Called exclusively by make network-test.
set -eu
test "$(id -u)" = 0
if [ "${1:-}" = trace ]; then
    tracer=$(command -v "$STRACE")
    # The temporary /tmp mount hides extracted test utilities.
    exec 8<"$tracer"
fi
test "$(ip -o link show | wc -l)" = 1
ip link show lo >/dev/null
test "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)"
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
mount -t tmpfs -o mode=1777,size=64M tmpfs /tmp
ip link set lo up
ip addr add 93.184.216.34/32 dev lo
ip -6 addr add 2606:4700:4700::1111/128 dev lo nodad
export INTENTLOCK_NET_TEST=loopback-only
if [ "${1:-}" = race ]; then
    exec ./bin/fwtest-race -test.v -test.run '^TestNetwork$' -test.timeout 40s
elif [ "${1:-}" = trace ]; then
    /proc/self/fd/8 -qq -f -s 128 -e trace=connect,socket,execve -o /tmp/network.log ./bin/fwtest -test.run '^TestNetwork$' -test.timeout 40s
    grep -E 'connect\(.*sa_family=AF_INET' /tmp/network.log > /tmp/connects
    if grep -vE 'sin_port=htons\(443\).*inet_addr\("93\.184\.216\.34"\)|sin6_port=htons\(443\).*"2606:4700:4700::1111"|htons\(53\).* = -1 EPERM' /tmp/connects; then exit 1; fi
    grep -q 'htons(53).* = -1 EPERM' /tmp/connects
    grep -q 'sin6_port=htons(443)' /tmp/connects
    grep -q 'sin_port=htons(443)' /tmp/connects
    grep -q 'socket(AF_INET6, SOCK_DGRAM.* = -1 EPERM' /tmp/network.log
    echo "Isolated TLS and worker connect trace passed"
else
    exec ./bin/fwtest -test.v -test.run '^TestNetwork$' -test.timeout 40s
fi
