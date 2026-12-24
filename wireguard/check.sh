#!/bin/sh
# The full check: ./check.sh, or ./check.sh long to also watch the timers in real time for four and a half minutes.
# Needs blood and go; the comparison is with golang.zx2c4.com/wireguard.
set -eu
cd "$(dirname "$0")"
mkdir -p target
timeout 200 blood pkg fetch
timeout 100 blood check
timeout 100 blood lint src drive
timeout 100 blood test src --release
timeout 100 blood build wgdrive.main -o target/wgdrive
timeout 60 target/wgdrive bench
cd oracle
go vet .
if [ "${1:-}" = long ]; then export WG_LONG=1; fi
status=0
timeout 400 go test -count 1 -parallel 32 -timeout 390s -v . > ../target/oracle.txt 2>&1 || status=$?
grep -E '^(ok|FAIL|panic)|--- |_test.go' ../target/oracle.txt
exit $status
