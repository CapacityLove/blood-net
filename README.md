# blood-net

Network protocols for [Blood](https://github.com/anomalyco/blood), written in Blood from the socket's bytes up. No C, no FFI. Every package is a state machine without I/O: you own the sockets, the clock and the loop.

> **Experimental and unaudited.** Blood is pre-alpha, and nobody has audited the cryptography here. Do not protect anything
> that matters with it.

| Package | What it is | Checked against |
|---|---|---|
| [`quic`](quic) | QUIC version 1, client and server | quic-go 0.67, ngtcp2 1.27 |
| [`h3`](h3) | HTTP/3 and WebTransport, client and server, over `quic` or another QUIC | quic-go/http3 0.67, webtransport-go 0.14, ngtcp2 1.27, curl, ls-qpack |
| [`wireguard`](wireguard) | The WireGuard protocol: datagrams and IP packets, no TUN device | wireguard-go |
| [`ssh`](ssh) | SSH-2 client and server, SFTP | OpenSSH 10.0, golang.org/x/crypto/ssh |

Its sister is [blood-rtc](https://github.com/CapacityLove/blood-rtc): WebRTC, and the TLS that is used here.

Targets **Blood 0.0.22**. Blood changes quickly; other versions may not compile.

## Use it

```blood
Package {
    name: "myapp"
    deps: [
        Dep { name: "quic", source: .Git { url: "https://github.com/CapacityLove/blood-net", tag: "v0.3.1", path: "quic" }, caps: [.Fs] }
        Dep { name: "vtls", source: .Git { url: "https://github.com/CapacityLove/blood-rtc", tag: "v0.2.0", path: "vtls" }, caps: [.Fs] }
    ]
}
```

Then run `blood pkg lock`. `vtls` can read the system's root certificates, hence the capability; nothing else here touches files.

## Check it

Every package has a `check.sh`: types, lint, unit tests, damaged input, and a comparison with other implementations, both ways.

## License

[MIT](LICENSE). Parts come from Blood itself; the package's README says which.
