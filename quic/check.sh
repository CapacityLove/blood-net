#!/bin/sh
# Everything there is to check: types, lint, tests, and the comparison with quic-go and ngtcp2 over loopback.
# Needs Blood 0.0.22 and Go. NGTCP2 is the folder where oracle/ngtcp2.sh built ngtcp2; without it that is built here.
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
timeout 200 blood pkg fetch
timeout 200 blood check
timeout 200 blood lint quic
timeout 300 blood test quic/src --release
timeout 300 blood build quicdrive.main --release -o target/quicdrive
(cd quic/oracle && timeout 200 go vet . && timeout 200 go build -buildvcs=false -o ../../target/quicoracle .)
if [ -z "${NGTCP2:-}" ]; then
	NGTCP2=$PWD/target/peers
	[ -x "$NGTCP2/ngtcp2/examples/osslserver" ] || quic/oracle/ngtcp2.sh "$NGTCP2" >target/ngtcp2.log 2>&1
fi
timeout 500 target/quicoracle -ngtcp2 "$NGTCP2/ngtcp2/examples" target/quicdrive
echo "ok: all passed"
