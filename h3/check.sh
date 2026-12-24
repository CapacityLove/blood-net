#!/bin/sh
# Everything there is to check: types, lint, tests, and the comparison with quic-go, webtransport-go, curl and ls-qpack.
# Needs Blood 0.0.22, Go, curl with HTTP/3 and Python with venv; the network only for the Go and Python packages.
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
timeout 120 blood check
timeout 120 blood lint h3
timeout 300 blood test h3/src --release
timeout 300 blood build h3drive.main --release -o target/h3drive
(cd h3/oracle && timeout 200 go vet . && timeout 200 go build -buildvcs=false -o ../../target/h3oracle .)
[ -x target/venv/bin/python ] || { python3 -m venv target/venv && target/venv/bin/pip -q install pylsqpack==1.2.1; }
timeout 300 target/venv/bin/python h3/oracle/qpack.py target/h3drive
timeout 320 target/h3oracle target/h3drive
