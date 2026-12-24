# wireguard

The WireGuard protocol in Blood, targeting Blood 0.0.22. No C, no FFI. It is a state machine without I/O: datagrams, IP packets
and the time go in; datagrams and IP packets come out. Sockets, the clock and the network interface belong to the caller.

> **Experimental and unaudited.** Blood is pre-alpha, and nobody has audited the cryptography here. Do not protect anything
> that matters with it.

There is no TUN device: Blood cannot open one without FFI, see [below](#no). Use this package where the program itself makes the IP
packets, or bring packets from somewhere else.

## Example

```blood
Dep { name: "wireguard", source: .Git { url: "https://github.com/CapacityLove/blood-net", tag: "v0.3.0", path: "wireguard" } }
```

```blood
let cfg = wireguard.Config.parse(text)?                       // the `wg setconf` format
let device = wireguard.Device.new(cfg.device, seed, now, unix_ns)
for p in cfg.peers { let _ = device.add_peer(p, now)? }

device.send(ip_packet, now)                                   // an IP packet to encrypt; false if no peer has this address
device.datagram(from, bytes, now)                             // what the UDP socket received
if now >= device.wake_at() { device.wake(now) }               // the timers
device.set_clock(now, unix_ns)                                // from time to time, see below

while device.poll() is .Some(a) {                             // after each of the calls above
    match move a {
        .Send { to, bytes } => ...                            // send from the UDP socket
        .Packet { peer, bytes } => ...                        // a decrypted IP packet
    }
}
```

`seed` is 32 random bytes from the OS. Never use one twice: all ephemeral keys come from it. `now` is a monotonic clock in
nanoseconds, `unix_ns` the wall clock at the same moment. Handshakes carry the wall clock and a peer refuses one that is not later
than the last, so keep telling the device with `set_clock`: a machine may start with a wrong clock and correct it afterwards.
`DeviceConfig.mtu`, 1420 unless you change it, only limits padding; larger packets are still sent.

[`drive/src/main.blood`](drive/src/main.blood) is a complete program with a poll loop. It passes IP packets through a local UDP port
where a TUN device would be:

```sh
blood build wgdrive.main -o wgdrive
./wgdrive genkey | tee private | ./wgdrive pubkey
./wgdrive wg.conf 7000        # IP packets to and from 127.0.0.1:7000
```

## API

- `Config.parse`, `parse_key`, `key_text`, `private_key(random)`, `public_key(private)`, `Cidr.parse`.
- `Device.new`, `add_peer`, `remove_peer`, `set_endpoint`, `allow`, `set_clock`, `rekey`, `stats`, `refused`, `public_key`.
- `Device.send`, `datagram`, `wake_at`, `wake`, `poll`.

Everything else that is `pub` is shared between the package's files or used to compare primitives, and may change.

## Compared with wireguard-go

| | wireguard-go | here |
|---|---|---|
| Handshake Noise_IKpsk2, preshared keys | yes | yes |
| Transport packets, padding to 16 bytes, keepalives | yes | yes |
| Replay window of 8128 packets, replayed initiations refused | yes | yes |
| New keys after 120 s or 2^60 packets, none used after 180 s | yes | yes |
| Handshake retries for 90 s, keys wiped after 540 s | yes | yes |
| Cookies under load, both directions | yes | yes |
| Peers that change address | yes | yes |
| Several peers, allowed IPs for IPv4 and IPv6 | yes | yes |
| Allowed IPs lookup | trie | linear, for tens of blocks |
| Limit of handshakes per source address under load | yes | no |
| TUN device | yes | no |
| Several cores, GSO/GRO, batched system calls | yes | no |
| Changing the configuration of a running interface | UAPI socket, `wg` | calls in the program |
| Changing the interface's private key | yes | no, make a new `Device` |

## No

- **A TUN device.** Attaching to one takes the `TUNSETIFF` ioctl. In Blood 0.0.22 `ioctl` is only reachable through
  `std.os.Libc`, and the compiler answers "package does not declare capability `.Ffi`" to a package without FFI. `std` has no
  other wrapper for it.
- Host names in `Endpoint`: resolve them yourself and call `set_endpoint`.
- `wg-quick` settings (`Address`, `DNS`, `MTU`, `PostUp`): `Config.parse` refuses them. `FwMark` and ECN are not there either.
- A limit per source address: under a flood from an address that has proved itself with a cookie, every initiation costs an
  X25519 operation.
- Hiding everything secret in memory. Overwritten after use: session keys, a peer's preshared key when it is removed, and in a
  handshake the ephemeral key, the chaining key, the shared secrets and the keys derived from them. Not overwritten: copies the
  compiler makes when a value is passed or returned, what `std.crypto` leaves on the stack, `Config` and its keys, packets, and the
  `Device`'s own key, seed and peers when the `Device` is dropped. Whether the code runs in constant time has not been measured.
- IPv6 endpoints in `wgdrive`: it has only an IPv4 socket and refuses such a configuration. The package itself takes addresses of
  both kinds.
- Numbers of removed peers are not reused, so a program that keeps adding and removing peers grows slowly.

## Testing

```sh
./check.sh         # about half a minute; needs Blood 0.0.22 and Go
./check.sh long    # also waits for the 120 s timers in real time
```

It needs no root. The unit tests run two devices against a made-up clock: every timer, simultaneous starts (also over a slow path), a wrong clock, a burst of
handshakes, padding, repeated messages, every single-bit change (except in `mac2`, which nobody reads unless busy) and every shortened version of real messages. Then `oracle` runs `wgdrive` against
`golang.zx2c4.com/wireguard` (version in `oracle/go.mod`), with each side starting the connection, through a UDP relay in the test:

- key derivation and XChaCha20-Poly1305 against `golang.org/x/crypto`, 1000 random inputs each;
- IPv4 and IPv6 packets of 28 to 1420 bytes, with and without a preshared key, and with a wrong one;
- key changes started by both sides while packets flow, without losing any;
- 5% loss, reordering and repeats: 5000 packets each way, each at most once;
- damaged, shortened, extended and repeated copies in front of every datagram;
- both sides changing ports; cookies in both directions; eight peers and a forged inner address;
- TCP of gVisor's network stack through the tunnel, 20 MB each way, and 2 MB each way with loss.

Not tested: the kernel's WireGuard, IPv6 between the endpoints, a real network, other systems than Linux on x86-64.

## Speed

On an 8-core AMD EPYC virtual machine, one run, everything on that machine; expect other numbers elsewhere.

- `wgdrive bench`, one core, no network: sealing and opening a 1420-byte packet takes 1.3 to 1.8 µs together, 6 to 8 Gbit/s.
- One TCP connection of gVisor's stack through the test's relay, 64 MB, mean of 10: from Blood to wireguard-go 132 MB/s, from
  wireguard-go to Blood 104 MB/s, wireguard-go on both sides 105 MB/s. gVisor and the relay are in every number and may well be
  the limit, so this does not say which implementation is faster.
