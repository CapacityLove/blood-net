#!/bin/sh
# The full check: ./check.sh [size of the big file in MB]
set -eu
cd "$(dirname "$0")"
timeout 200 blood pkg fetch
timeout 200 blood check
timeout 100 blood lint src demo
timeout 300 blood test src --release
timeout 300 blood build sshdemo.main --release -o target/sshdemo
(cd oracle && go vet . && go build -buildvcs=false -o ../target/oracle .)
timeout 900 ./interop.sh "${1:-100}"
