#!/bin/sh
# Pages from public sites over HTTP/3 with the system's root certificates. Not a part of check.sh: other people's sites
# change and break. Prints the status, the size and the address of each.
set -u
cd "$(dirname "$0")/.."
[ $# -gt 0 ] || set -- https://cloudflare-quic.com/ https://www.google.com/ https://www.facebook.com/ https://quic.nginx.org/ https://www.litespeedtech.com/ https://www.fastly.com/
mkdir -p target
timeout 300 blood build h3web.main --release -o target/h3web || exit 1
failed=0
for url; do
	timeout 40 target/h3web get "$url" seconds=20 || { failed=$((failed + 1)); echo "     $url"; }
done
echo "$failed of $# failed"
[ $failed -eq 0 ]
