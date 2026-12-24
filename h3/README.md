# h3: HTTP/3 for Blood

HTTP/3 (RFC 9114) as a state machine without I/O, for clients and servers: QPACK with the dynamic table, trailers, interim responses, GOAWAY, HTTP Datagrams (RFC 9297), Extended CONNECT (RFC 9220) and WebTransport. Pure Blood, no C and no FFI. It works over any QUIC implementation: tell it what arrived, and it says what to send.

Two more packages put it on the wire:

- [`link`](link) (`h3link`) joins it to this repository's [`quic`](../quic): datagrams and the time go in, datagrams and HTTP events come out. Still no I/O.
- [`web`](web) (`h3web`) is a client and a server with real UDP sockets, for trying things out and for the checks.

**The cryptography below it has had no audit.** `h3` has none of its own; it is in `quic` and `vtls`. Do not protect anything with it that matters.

## Example over quic

```blood
let transport = quic.Conn.client(tls, quic.Config {}, seed, 0, server, now, wall)?   // ALPN "h3"
let c = h3link.Link.new(move transport, h3.Config { server: false })
let stream = c.http.request([
    h3.field(":method", "GET"), h3.field(":scheme", "https"),
    h3.field(":authority", "example.com"), h3.field(":path", "/"),
], true)?
loop {
    while c.next_event(now) is .Some(e) {
        match move e {
            .Headers { stream, head, fields } => ...
            .Data { stream, bytes } => ...
            .End { stream } => ...
            .Closed { .. } => return
            _ => ()
        }
    }
    // Datagrams of `t.size` bytes, back to back in `out`.
    out.clear()
    while c.transmit(now, mut out, 16) is .Some(t) { send(t, out); out.clear() }
    // Wait for a datagram until `c.wake_at()`, then:
    c.datagram(0, from, bytes, now)
    if now >= c.wake_at() { c.wake(now) }
}
```

A server takes its connections from `quic.Router` and gives each to `Link.new` with `server: true`. End with `close`, send what `transmit` gives, then `free`. `web/src` has both sides with sockets:

```sh
blood build h3web.main --release -o h3web
./h3web get https://cloudflare-quic.com/ out=1
./h3web server 4433 cert.pem key.pem
```

Data is read from QUIC only as fast as `next_event` is called, and `Link.pause` holds one stream; then the sender has to wait. Before writing much, ask `Link.waiting`: while it is not 0, more only fills memory, and `.Writable` tells when there is room again.

## Example over another QUIC

```blood
let c = h3.Conn.new(h3.Config { server: false })

// A request without a body.
let stream = c.request([
    h3.field(":method", "GET"), h3.field(":scheme", "https"),
    h3.field(":authority", "example.com"), h3.field(":path", "/"),
], true)?

// For every read from QUIC: c.receive(stream, bytes, fin), and then:
while c.next_event() is .Some(e) {
    match move e {
        .Headers { stream, head, fields } => ...
        .Data { stream, bytes } => ...
        .End { stream } => ...
        _ => ()
    }
}
while c.next_action() is .Some(a) {
    match move a {
        .Open { stream, bidi } => ...              // open the next stream of this kind
        .Write { stream, bytes, fin } => ...
        .Reset { stream, code, keep } => ...       // RESET_STREAM
        .Stop { stream, code } => ...              // STOP_SENDING
        .Datagram { bytes } => ...
        .Credit { stream, bytes } => ...           // widen the receive window
        .Close { code, reason } => ...
    }
}
```

A server gets `.Headers` with `head` = `.Request` and answers with `respond`, `send` and `trailers`. `drive/src/main.blood` calls everything there is.

## What the transport has to do

- Tell the connection about stream bytes in order (`receive`), resets (`receive_reset`), STOP_SENDING (`receive_stop`) and datagrams (`receive_datagram`).
- Let only this package open streams. It numbers them itself, in the order QUIC does. If the peer allows no more streams, hold the writes until it does.
- After `Stop`, report nothing more of that stream.
- Say when the connection ends (`receive_close`): it ends the session and tells the application.
- If you want `.Writable` events, say when a stream has room again (`receive_room`).
- Offer a window for one stream that is larger than `max_fields`: a header section is used only when all of it has come.
- For WebTransport: offer datagrams, and RESET_STREAM_AT if possible. Without it, a stream that is reset at once may be lost to the peer.

`h3link` does all this.

## Compared with quic-go/http3 and webtransport-go

| | h3 | quic-go |
|---|---|---|
| Client and server, bodies as streams, trailers, 1xx | yes | yes |
| QPACK static table, Huffman | yes | yes |
| QPACK dynamic table, both ways | yes | no |
| GOAWAY, both ways | yes | yes |
| HTTP Datagrams, Extended CONNECT | yes | yes |
| WebTransport: streams, datagrams, close with a code | yes | yes |
| Several WebTransport sessions in a connection | no | yes |
| WebTransport flow control, DRAIN, subprotocols | no (an application can send the header fields) | yes |
| Works over another QUIC | yes | no |
| `net/http` handlers, connection pool, gzip | no | yes |

## No

- Server push: never offered, and refused as the standard asks.
- Priorities (RFC 9218): `priority` fields and PRIORITY_UPDATE frames are not acted on.
- 0-RTT: settings are not remembered between connections.
- Timeouts: closing idle or slow connections is up to the caller.
- One WebTransport session at a time.
- `h3link` does not keep the header of a WebTransport stream that is reset before QUIC has sent it: the peer then never hears of that stream.
- The program `h3web` uses IPv4 only, answers fixed pages and has one thread. It is not a web server.

## Checks

`./check.sh` runs all of it: types, lint, unit tests, and the comparison with other implementations.

- `oracle/qpack.py`: QPACK against ls-qpack, both ways, with five table settings, late table updates and late acknowledgements; 6000 damaged sections with the same verdict as ls-qpack, apart from two points where the standard differs from it; 1500 damaged table streams.
- `oracle/web.go`: `h3web` over real UDP sockets on loopback, as client and as server, with quic-go/http3 0.67, webtransport-go 0.14, ngtcp2 1.27 with nghttp3 1.20, and curl as a client: bodies up to 3 MiB both ways, thousands of requests, more at once than the peer allows, trailers, 1xx, resets, GOAWAY; WebTransport streams, datagrams and the code of the close. Most of it again with 5% of datagrams lost each way, 10% out of order and 2% repeated. curl 8.14 with OpenSSL's QUIC now and then never sends its control and QPACK streams (to quic-go neither), and then nobody can decode its second request: when curl's own log shows that, the check asks again. A client that takes 1 MB/s of 100 MB holds the server back.
- `oracle/main.go`: the same package over quic-go's QUIC, to show that it does not depend on ours.
- Unit tests: the examples of RFC 9204, RFC 7541 and RFC 9000, the error codes of RFC 9114, 4000 connections with damaged streams, and 6000 with frames, settings, capsules and table instructions full of extreme numbers. For `h3link`: loss, more requests than streams, a slow reader, a body cut by a reset, a session that ends while its streams go on.

`./live.sh` asks public sites with the system's root certificates. It is separate, because other people's sites change. On 24 December 2026 all six answered 200: cloudflare-quic.com, www.google.com, www.facebook.com, quic.nginx.org, www.litespeedtech.com, www.fastly.com.

`target/h3oracle target/h3drive target/h3web PEERS bench` measures 400000 requests of 100 bytes, 100 at a time, and ten bodies of 50 MB one after another, over one connection on loopback. Processor time is that of the whole program, user and system. `http.h3` is the package of Blood 0.0.22, whose QUIC is ngtcp2 1.27 with OpenSSL 3.5 through C. The median of three runs on a virtual machine with 8 cores that had other work to do as well; from one time to the next the rates differed by up to 1.7 times, the processor time by up to a fifth:

| Client to server | requests/s | client, µs a request | server, µs a request | MB/s | client, s a GB | server, s a GB |
|---|---|---|---|---|---|---|
| quic-go to quic-go | 81278 | 30.1 | 27.6 | 716 | 1.42 | 1.91 |
| quic-go to h3 | 125343 | 22.6 | 3.7 | 694 | 1.75 | 1.43 |
| quic-go to http.h3 | 127125 | 22.1 | 4.4 | 775 | 1.44 | 1.29 |
| h3 to quic-go | 143935 | 3.7 | 22.3 | 661 | 0.79 | 1.77 |
| h3 to h3 | 259342 | 2.4 | 1.7 | 767 | 0.87 | 1.30 |
| http.h3 to quic-go | 167654 | 3.2 | 20.7 | 596 | 1.05 | 1.88 |
| http.h3 to http.h3 | 493979 | 1.7 | 1.7 | 637 | 1.07 | 1.31 |

`h3` and `http.h3` run on one thread, quic-go on many, which costs it processor time and is not needed for one connection.

Not checked: browsers, WebTransport with anything but webtransport-go, loss with WebTransport when we are the server, long-lived connections, thousands of connections at once, other systems than Linux. No outside audit has been made.

## Origin

The Huffman code and static table are taken from `pkg/http/h3` of Blood 0.0.22 (MIT, Copyright (c) 2026 Anomaly, [LICENSE-BLOOD](LICENSE-BLOOD)); the rest is written for this package.
