#!/bin/bash
# Seconds to receive 1 GB of zeros through one session: ssh and our client from sshd, ssh from our server.
set -eu
cd "$(dirname "$0")"
DEMO=$PWD/target/sshdemo
T=$(mktemp -d "${TMPDIR:-/tmp}/ssh-bench.XXXXXX")
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null; rm -rf "$T"' EXIT
cd "$T"
ssh-keygen -q -N '' -t ed25519 -f key
PORT=$(python3 -I -c 'import socket; s=socket.create_server(("127.0.0.1",0)); print(s.getsockname()[1])')
printf 'ListenAddress 127.0.0.1\nPort %s\nHostKey %s\nAuthorizedKeysFile %s\nPermitRootLogin prohibit-password\nStrictModes no\nPidFile none\n' "$PORT" "$T/key" "$T/key.pub" >conf
/usr/sbin/sshd -D -e -f conf 2>/dev/null & PIDS+=($!)
"$DEMO" serve 0 "$(id -un)" --host-key key --authorized key.pub >serve.log & PIDS+=($!)
sleep 1
OURS=$(awk '{print $2}' serve.log)
TIMEFORMAT=%R
for c in chacha20-poly1305@openssh.com aes128-gcm@openssh.com; do
    real() { ssh -F none -i key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -c $c -p "$1" 127.0.0.1 "head -c 1000000000 /dev/zero" >/dev/null; }
    for _ in 1 2 3; do
        echo "$c: ssh from sshd $( { time real "$PORT"; } 2>&1 ), our client from sshd $( { time "$DEMO" exec "127.0.0.1:$PORT" "$(id -un)" "head -c 1000000000 /dev/zero" --key key --accept-new --cipher $c >/dev/null; } 2>&1 ), ssh from our server $( { time real "$OURS"; } 2>&1 )"
    done
done
