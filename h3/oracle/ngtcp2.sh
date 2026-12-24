#!/bin/sh
# Builds ngtcp2's example client and server, which speak HTTP/3, into DIR/ngtcp2/examples. The script of the quic package
# builds them for another protocol.
# Needs curl, make, a C++23 compiler, libev and OpenSSL 3.5. Usage: ngtcp2.sh DIR
set -eu
mkdir -p "$1"
cd "$1"
dir=$(pwd)
for p in nghttp3-1.20.0 ngtcp2-1.27.0; do
	name=${p%-*}
	[ -d "$name" ] && continue
	curl -fsSL "https://github.com/ngtcp2/$name/releases/download/v${p#*-}/$p.tar.gz" | tar xz
	mv "$p" "$name"
done
(cd nghttp3 && ./configure -q --prefix="$dir/out" --enable-lib-only --disable-shared && make -j6 -s install)
cd ngtcp2
./configure -q PKG_CONFIG_PATH="$dir/out/lib/pkgconfig" --prefix="$dir/out" --with-openssl --disable-shared
make -j6 -s
