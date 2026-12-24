#!/bin/sh
# Everything there is to check: types, lint, tests, and the comparison with quic-go, webtransport-go, curl, ngtcp2 and
# ls-qpack over loopback. live.sh asks public sites; it is not a part of this.
# Needs Blood 0.0.22, Go, curl with HTTP/3 and Python with venv; the network only for packages. NGTCP2 is the folder
# where oracle/ngtcp2.sh built ngtcp2; without it that is built here.
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
timeout 200 blood pkg fetch
timeout 200 blood check
timeout 200 blood lint h3
timeout 300 blood test h3/src h3/link/src --release
timeout 300 blood build h3drive.main --release -o target/h3drive
timeout 300 blood build h3web.main --release -o target/h3web
(cd h3/oracle && timeout 200 go vet . && timeout 200 go build -buildvcs=false -o ../../target/h3oracle .)
[ -x target/venv/bin/python ] || { python3 -m venv target/venv && target/venv/bin/pip -q install pylsqpack==1.2.1; }
timeout 300 target/venv/bin/python h3/oracle/qpack.py target/h3drive
if [ -z "${NGTCP2:-}" ]; then
	NGTCP2=$PWD/target/peers-h3
	[ -x "$NGTCP2/ngtcp2/examples/osslserver" ] || h3/oracle/ngtcp2.sh "$NGTCP2" >target/ngtcp2.log 2>&1
fi
timeout 900 target/h3oracle target/h3drive target/h3web "$NGTCP2/ngtcp2/examples"
echo "ok: all passed"
