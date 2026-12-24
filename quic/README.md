# quic: QUIC for Blood

QUIC version 1 (RFC 9000, 9001, 9002) with datagrams (RFC 9221), client and server, as a state machine without I/O: datagrams and the time come in, datagrams and events come out. Pure Blood, no C and no FFI. TLS 1.3 is [vtls](https://github.com/CapacityLove/blood-rtc/tree/main/vtls).

**The cryptography has had no audit.** Do not protect anything with it that matters.

## Example

```blood
let c = quic.Conn.client(tls, quic.Config {}, seed, 0, server, now, wall)?
loop {
    while c.poll() is .Some(e) {
        match e {
            .Connected => {
                if c.open(true) is .Some(id) {
                    let _ = c.write(id, "hello")
                    c.finish(id)
                }
            }
            .Readable { id } => { let over = c.read(id, 65536, mut data) }
            .Closed { reason, .. } => return
            _ => ()
        }
    }
    // Datagrams of `t.size` bytes, back to back in `out`, for socket `t.sock`.
    out.clear()
    while c.transmit(now, mut out, 16) is .Some(t) { send(t, out); out.clear() }
    // Wait for a datagram until `c.wake_at()`, then:
    c.datagram(0, from, bytes, now)
    if now >= c.wake_at() { c.wake(now) }
}
```

`tls` is a `vtls.Client` with an ALPN list; `seed` is 32 fresh random bytes. A server keeps its connections itself and asks `quic.Router` where each datagram belongs: `.Known { number }`, `.New { number, conn }` or `.Reply { bytes }`. `drive/src` has both sides with real sockets.

End a connection with `close`, send what `transmit` gives, then `free` it: that wipes the keys.

## Compared with quic-go

| | quic | quic-go 0.67 |
|---|---|---|
| Client, server, bidirectional and one-way streams, flow control | yes | yes |
| Datagrams, RESET_STREAM_AT | yes | yes |
| AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | yes | yes |
| X25519MLKEM768, X25519 and P-256 key exchange | yes | yes |
| Retry, version negotiation, stateless reset | yes | yes |
| Key update, both ways | yes | yes |
| Moving a client to another socket; following a client whose address changed | yes | yes |
| Loss recovery, CUBIC, pacing, MTU search | yes | yes |
| Taking back a window cut when a packet was only late | yes | yes |
| 0-RTT and session resumption | no | yes |
| QUIC version 2 | no | yes |
| ECN | no | yes |
| Segmentation offload (GSO) | no: Blood 0.0.22 sets that socket option only for packages with FFI | yes |
| Sockets, goroutines, contexts, qlog | no | yes |

## No

- 0-RTT and resumption: tickets are ignored, every connection makes a full handshake.
- The server's preferred address is ignored. The client may still move itself.
- ECN marks are neither set nor reported.
- Version 1 only.
- One path at a time: no multipath.
- Blood 0.0.22 has no batched receive, so every datagram costs a system call.

A server starts to demand Retry by itself once 1000 handshakes are under way (`Router.retry_after`); a handshake has 10 seconds (`Config.handshake_ms`).

## Checks

`./check.sh` runs all of it: types, lint, unit tests, and the comparison with quic-go 0.67 and ngtcp2 1.27 (with OpenSSL 3.5), each as client and as server, over loopback:

- echoes of empty, small and big streams, hundreds of streams, datagrams; Retry; all three ciphers; version negotiation;
- key updates and moves to another address, started by either side; an address changed by a NAT;
- the same with 5% of datagrams lost each way, 10% delayed so that they arrive out of order, and 2% repeated;
- 5% of datagrams with a flipped bit.

The unit tests have the examples of RFC 9001, whole connections in memory with loss and damage, two sides that write, read, reset and stop at random without ever upsetting each other, attacks on memory and time, 30000 packets of random frames and 20000 damaged parameter lists.

`target/quicoracle target/quicdrive bench` measures an echo of 200 MiB over loopback, `bench loss` one of 3 MiB with 5% loss and a round trip of 10 ms. On a virtual machine with 8 cores that had other work to do as well, each way, the median of three runs (one with loss):

| | loopback | 5% loss |
|---|---|---|
| quic-go to quic-go | 199 MB/s | 0.89 MB/s |
| quic to quic-go | 174 MB/s | 0.74 MB/s |
| quic-go to quic | 171 MB/s | 0.64 MB/s |
| quic to quic | 199 MB/s | 0.67 MB/s |

Not checked: long-lived connections, thousands of connections at once, real networks, other systems than Linux.
