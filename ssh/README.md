# ssh

An SSH-2 client and server with SFTP in pure Blood: no C, no FFI. `ssh.Conn` is a state machine without I/O: you give it the bytes the
socket received, send the bytes it holds and take events. You own the sockets, the files and the processes.

**The cryptography here has not been audited.** It is checked against OpenSSH and Go, which is not the same thing. Do not put a server
built on it in front of anything that matters.

Targets Blood 0.0.22. TLS primitives (ECDSA, RSA, ML-KEM) come from [`vtls`](https://github.com/CapacityLove/blood-rtc), the rest from
the standard library.

## Example

A client that runs one command:

```blood
let config = ssh.ClientConfig { user: "ann", keys: [ssh.PrivateKey.from_openssh(key_file)?] }
let conn = ssh.Conn.client(config, seed) // 32 random bytes
let channel: u32 = 0
while true {
    // Send conn.output() and report it with conn.sent(n); pass what arrives to conn.receive(bytes).
    exchange(mut socket, mut conn)
    while conn.poll() is .Some(e) {
        match e {
            .HostKey { key } => conn.trust(ssh.known_host(known_hosts, "example.com", 22, key) is .Known)
            .Ready => channel = conn.open()
            .Opened { .. } => { let _ = conn.request(channel, ssh.Ask.Exec { command: "uname -a" }) }
            .Data { bytes, .. } => {
                print(bytes)
                conn.consumed(channel, bytes.len()) // lets the server send more
            }
            .Exit { code, .. } => status = code
            .Closed { .. } => conn.close()
            .Ended { .. } => return status
            _ => ()
        }
    }
}
```

A server answers `AuthKey` and `AuthPassword` with `allow`, `Asked` with `answer`, and sends with `send`, `exit` and `close_channel`.
`SftpClient` and `SftpServer` work on the data of a channel in the same way.

[`demo`](demo) is a complete program with sockets, processes and files. It can do `exec`, `get`, `put`, `ls`, `serve` and `keygen`:

```sh
blood build sshdemo.main --release -o target/sshdemo
target/sshdemo exec 127.0.0.1:22 ann 'uname -a' --key ~/.ssh/id_ed25519 --known-hosts ~/.ssh/known_hosts
target/sshdemo serve 2222 ann --host-key host_key --authorized ~/.ssh/authorized_keys
```

The demo server runs every command as itself and serves all connections on one thread. It is not a replacement for sshd.

## Compared with OpenSSH

| | Here | Not here |
|---|---|---|
| Key exchange | `mlkem768x25519-sha256`, `curve25519-sha256` (and `@libssh.org`), strict mode against Terrapin | `sntrup761`, NIST curves, finite-field groups |
| Ciphers | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com` | AES-CTR and separate MACs, compression |
| Host and user keys | Ed25519, ECDSA P-256 and P-384; RSA (2048 bits and more, SHA-2) is only verified | signing with RSA keys, P-521, hardware (`sk-`) keys, certificates, SHA-1 |
| Key files | OpenSSH format without a passphrase; writes Ed25519 | passphrases, PEM (`BEGIN RSA/EC PRIVATE KEY`), PKCS#8 |
| Login | public key, password | keyboard-interactive, agent, GSSAPI, several methods in a row |
| known_hosts | names, ports, patterns, hashed names, `@revoked` | `@cert-authority`, learning new keys from the server |
| Channels | sessions with windows, many at once; `exec`, `shell`, `env`, subsystems, `pty-req`, exit status, signals to read | port, X11 and agent forwarding; a client cannot be sent `exit-signal` by our server |
| Key changes | started by either side; by volume (1 GiB) or by `rekey` | by time |
| SFTP | version 3 client and server, every request, `posix-rename@openssh.com` | other extensions, versions 4 to 6, file names that are not UTF-8 on the server |

The demo has no terminals: its server refuses `pty-req`, and its client never asks for one.

Limits you should know about:

- A client's private keys are dropped after login, a server's host keys with the connection, but neither is overwritten in memory. Session keys are overwritten.
- Authorized key options (`command=`, `from=`) are not applied. `KeyLine.has_options` tells you about them; the demo refuses such keys.
- Text from the peer (banners, reasons, file names) is given as it came. Remove control characters before you show it, as the demo does.
- Call `consumed` when data was really used, and take all events after every `receive`: that is what keeps a fast peer from filling the
  memory. A connection that is left with 4 MiB of unread input ends.
- There are no timers. Closing a connection that does not log in within a minute is up to you; the demo server does it.

## How it is checked

`./check.sh` runs the lint, the unit tests and [`interop.sh`](interop.sh), which makes temporary keys and starts its own `sshd` on a
free port of 127.0.0.1. It needs OpenSSH, Go and Python. Checked with OpenSSH 10.0p2 on Linux x86-64.

- Our client against `sshd`, and `ssh`, `sftp` and `scp` against our server: every key exchange with every cipher, every kind of host and
  user key, commands with stdin, stdout, stderr, environment and exit codes, a 100 MB file each way compared by SHA-256, key changes
  started by either side, eight sessions on one connection.
- Refusals: a wrong user key, a wrong password, an unknown or a changed host key, SHA-1 signatures.
- Passwords of our client against a server on `golang.org/x/crypto/ssh`, and of `ssh` against our server.
- A server that sends wrong amounts of SFTP data, unreadable known_hosts files, sixty silent clients on a server with thirty
  descriptors, a command slower than its input.
- One damaged byte at 50 places of the stream, in both pairs: no hang and no wrong output. In the unit tests, every bit of a packet and
  every byte of the server's handshake.
- In the unit tests: random bytes, malformed messages of every kind inside a good connection, windows, a peer that does not read.

Not checked: peers without the strict mode, other SSH programs (PuTTY, Dropbear, libssh), other systems, long-lived connections.

## Speed

Seconds to receive 1 GB through one session on one shared 8-core virtual machine, best of three (`./bench.sh`):

| Cipher | `ssh` from `sshd` | our client from `sshd` | `ssh` from our server |
|---|---|---|---|
| `chacha20-poly1305` | 0.98 | 0.83 | 1.06 |
| `aes128-gcm` | 0.36 | 0.32 | 0.60 |

Both ends run on the same machine, so this shows that the package keeps up with OpenSSH, not how fast either is alone.
