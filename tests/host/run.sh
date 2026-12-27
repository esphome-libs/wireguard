#!/bin/sh
# Runs two peers of this library against each other on the build machine, with a simulated clock.
# usage: LWIP_DIR=<esp-idf>/components/lwip/lwip tests/host/run.sh
set -e
cd "$(dirname "$0")/../.."
L=${LWIP_DIR:?path to the lwip sources}/src
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
${CC:-cc} -g -fsanitize=address,undefined -DLIBRETINY -Itests/host/stubs -Iinclude -Isrc -isystem "$L/include" \
  tests/host/test_keepalive.c src/wireguard.c src/wireguardif.c src/crypto.c src/crypto/refc/*.c \
  "$L"/core/init.c "$L"/core/def.c "$L"/core/mem.c "$L"/core/memp.c "$L"/core/pbuf.c "$L"/core/netif.c \
  "$L"/core/ip.c "$L"/core/inet_chksum.c "$L"/core/timeouts.c "$L"/core/ipv4/ip4.c "$L"/core/ipv4/ip4_addr.c \
  "$L"/core/ipv4/ip4_frag.c -o "$out/test"
"$out/test"
