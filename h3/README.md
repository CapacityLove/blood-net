# h3: HTTP/3 for Blood

HTTP/3 (RFC 9114) as a state machine without I/O, for clients and servers: QPACK with the dynamic table, trailers, interim responses, GOAWAY, HTTP Datagrams (RFC 9297), Extended CONNECT (RFC 9220) and WebTransport. Pure Blood, no C and no FFI. It works over any QUIC implementation: tell it what arrived, and it says what to send.

It has no cryptography of its own. That is the job of the QUIC below it.

## Example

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
- Offer a window for one stream that is larger than `max_fields`: a header section is used only when all of it has come.
- For WebTransport: offer datagrams, and RESET_STREAM_AT if possible. Without it, a stream that is reset at once may be lost to the peer.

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
| Its own QUIC, `net/http` handlers, connection pool, gzip | no | yes |

## No

- Server push: never offered, and refused as the standard asks.
- Priorities (RFC 9218): `priority` fields and PRIORITY_UPDATE frames are not acted on.
- 0-RTT: settings are not remembered between connections.
- Timeouts: closing idle or slow connections is up to the caller.
- One WebTransport session at a time.
- A session is not reported as ended when the whole QUIC connection closes: the transport knows that itself.

## Checks

`./check.sh` runs all of it: types, lint, unit tests, and the comparison with other implementations.

- `oracle/qpack.py`: QPACK against ls-qpack, both ways, with five table settings, late table updates and late acknowledgements; 6000 damaged sections with the same verdict as ls-qpack; 1500 damaged table streams.
- `oracle/main.go`: whole connections with quic-go/http3 0.67, webtransport-go 0.14 and curl. The QUIC on both sides is quic-go's, because this package has none.
- Unit tests: the examples of RFC 9204, RFC 7541 and RFC 9000, the error codes of RFC 9114, and 4000 connections with damaged streams.

No outside audit has been made.

## Origin

The Huffman code and static table are taken from `pkg/http/h3` of Blood 0.0.22 (MIT); the rest is written for this package.
