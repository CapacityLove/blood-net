#!/bin/sh
# Builds ngtcp2's example client and server for hq-interop (HTTP/0.9) into DIR/ngtcp2/examples.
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
# The project builds these programs for HTTP/3; the other protocol only comes with wolfSSL, but needs nothing of it.
sed -i 's/http3_\(client\|server\)_proto_codec/hq_\1_proto_codec/g; s/-DWITH_EXAMPLE_HTTP3_PROTO_CODEC/-DWITH_EXAMPLE_HQ_PROTO_CODEC -I$(top_srcdir)\/third-party/' examples/Makefile
make -j6 -s -C third-party libhttp-parser.la
make -j6 -s LIBS=$(pwd)/third-party/.libs/libhttp-parser.a
