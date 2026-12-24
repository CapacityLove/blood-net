#!/bin/bash
# Compares with OpenSSH in both directions and with golang.org/x/crypto/ssh. Starts its own sshd on a free port of 127.0.0.1 with
# keys made for this run; the system's sshd and its files are not touched. Usage: ./interop.sh [size of the big file in MB]
set -u
cd "$(dirname "$0")" || exit 1
BIG=${1:-100}
DEMO=$PWD/target/sshdemo
ORACLE=$PWD/target/oracle
HERE=$PWD
T=$(mktemp -d "${TMPDIR:-/tmp}/ssh-interop.XXXXXX")
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null; rm -rf "$T"' EXIT
PASSED=0
FAILED=0
ME=$(id -un)

check() { # check NAME COMMAND...: the command must succeed
    local name=$1; shift
    if "$@" >"$T/note" 2>&1; then PASSED=$((PASSED + 1)); return; fi
    FAILED=$((FAILED + 1)); echo "FAILED: $name"; tail -5 "$T/note" | sed 's/^/    /'
}
gives() { # gives NAME CODE OUTPUT COMMAND...: exit code and stdout must be these
    local name=$1 code=$2 want=$3 got real; shift 3
    got=$("$@" 2>"$T/log"); real=$?
    if [ $real = "$code" ] && [ "$got" = "$want" ]; then PASSED=$((PASSED + 1)); return; fi
    FAILED=$((FAILED + 1)); echo "FAILED: $name: exit $real, wanted $code; output '${got:0:200}'"; tail -5 "$T/log" | sed 's/^/    /'
}
says() { # says NAME TEXT COMMAND...: must fail and explain with TEXT
    local name=$1 text=$2; shift 2
    if ! "$@" >"$T/log" 2>&1 && grep -q "$text" "$T/log"; then PASSED=$((PASSED + 1)); return; fi
    FAILED=$((FAILED + 1)); echo "FAILED: $name: wanted a failure with '$text'"; tail -5 "$T/log" | sed 's/^/    /'
}
free_port() { python3 -I -c 'import socket; s=socket.create_server(("127.0.0.1",0)); print(s.getsockname()[1])'; }
started() { # started FILE: the port a server printed
    for _ in $(seq 100); do grep -q listening "$1" && break; sleep 0.05; done
    awk '/listening/{print $2; exit}' "$1"
}

cd "$T" || exit 1
for k in ed25519 ecdsa-256 ecdsa-384 rsa-3072; do
    for who in host user; do ssh-keygen -q -N '' -t "${k%-*}" $([ "$k" != "${k#*-}" ] && echo -b "${k#*-}") -f "$who-$k"; done
done
ssh-keygen -q -N '' -t ed25519 -f stranger
ssh-keygen -q -N 'secret' -t ed25519 -f locked
cat user-*.pub >authorized
head -c $((BIG * 1000000 + 12345)) /dev/urandom >big
SUM=$(sha256sum <big)
$DEMO keygen ours || exit 1
cat ours.pub >>authorized
check "ssh-keygen reads our key" test "$(ssh-keygen -y -f ours | cut -d' ' -f1,2)" = "$(cat ours.pub)"

# Our client against sshd.
PORT=$(free_port)
cat >sshd_config <<END
ListenAddress 127.0.0.1
ListenAddress ::1
Port $PORT
$(for k in ed25519 ecdsa-256 ecdsa-384 rsa-3072; do echo "HostKey $T/host-$k"; done)
AuthorizedKeysFile $T/authorized
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
PidFile none
AcceptEnv LC_*
RekeyLimit 16M
PerSourcePenalties no
MaxStartups 100
Subsystem sftp /usr/lib/openssh/sftp-server
END
/usr/sbin/sshd -D -e -f sshd_config 2>sshd.log &
PIDS+=($!)
for _ in $(seq 100); do grep -q "Server listening" sshd.log && break; sleep 0.05; done
AT=127.0.0.1:$PORT
for k in ed25519 ecdsa-256 ecdsa-384 rsa-3072; do echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 "host-$k.pub")" >"known-$k"; done
mine() { local how=$1; shift; timeout 60 "$DEMO" "$how" "$AT" "$ME" "$@"; }
K="--key user-ed25519 --known-hosts known-ed25519"
for kex in mlkem768x25519-sha256 curve25519-sha256 curve25519-sha256@libssh.org; do
    for cipher in chacha20-poly1305@openssh.com aes256-gcm@openssh.com aes128-gcm@openssh.com; do
        gives "client: $kex, $cipher" 0 hi mine exec 'echo hi' $K --kex $kex --cipher $cipher -v
        check "client: it was $kex, $cipher" grep -q "kex $kex, cipher $cipher" log
    done
done
for k in ed25519 ecdsa-256 ecdsa-384 rsa-3072; do gives "client: host key $k" 0 hi mine exec 'echo hi' --key user-ed25519 --known-hosts known-$k; done
for k in ed25519 ecdsa-256 ecdsa-384; do gives "client: user key $k" 0 hi mine exec 'echo hi' --key user-$k --known-hosts known-ed25519; done
gives "client: our own key" 0 hi mine exec 'echo hi' --key ours --known-hosts known-ed25519
gives "client: the second key fits" 0 hi mine exec 'echo hi' --key stranger --key user-ed25519 --known-hosts known-ed25519
gives "client: exit code" 41 out mine exec 'echo out; echo err >&2; exit 41' $K
check "client: stderr" grep -qx err log
gives "client: environment" 0 value mine exec 'echo $LC_TEST' $K --env LC_TEST=value
gives "client: a killed command" 255 "" mine exec 'kill -9 $$' $K
check "client: the signal's name" grep -q "killed by KILL" log
gives "client: a shell" 5 7 mine exec $K --stdin <(printf 'echo $((3+4))\nexit 5\n')
gives "client: big stdin" 0 "$SUM" mine exec sha256sum $K --stdin big
gives "client: big stdout" 0 "$SUM" bash -c "timeout 60 '$DEMO' exec $AT $ME 'cat $T/big' $K | sha256sum"
check "client: get" mine get "$T/big" got $K -v
check "client: get, whole" test "$(sha256sum <got)" = "$SUM"
check "client: sshd changed the keys" grep -Eq 'rekeys [1-9]' <(mine exec "cat $T/big" $K -v 2>&1 >/dev/null)
check "client: put" mine put big "$T/put" $K --rekey 3000000
check "client: put, whole" test "$(sha256sum <put)" = "$SUM"
check "client: we changed the keys" grep -Eq 'rekeys [1-9]' <(mine exec "cat $T/big" $K -v --rekey 3000000 2>&1 >/dev/null)
mkdir tour
check "client: every SFTP request" mine tour "$T/tour" $K
says "client: a wrong user key" "login refused" mine exec 'echo hi' --key stranger --known-hosts known-ed25519
says "client: a key with a passphrase" "Encrypted" mine exec 'echo hi' --key locked --known-hosts known-ed25519
says "client: a host that is not known" "Unknown" mine exec 'echo hi' --key user-ed25519
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 stranger.pub)" >known-other
says "client: another host key" "Changed" mine exec 'echo hi' --key user-ed25519 --known-hosts known-other
cp known-ed25519 known-hashed
ssh-keygen -q -H -f known-hashed >/dev/null 2>&1
check "client: the names are hashed" grep -q '^|1|' known-hashed
gives "client: hashed known_hosts" 0 hi mine exec 'echo hi' --key user-ed25519 --known-hosts known-hashed
gives "client: accept-new" 0 hi mine exec 'echo hi' --key user-ed25519 --known-hosts known-new --accept-new
gives "client: known afterwards" 0 hi mine exec 'echo hi' --key user-ed25519 --known-hosts known-new
check "client: ssh-keygen finds our line" ssh-keygen -F "[127.0.0.1]:$PORT" -f known-new
gives "client: IPv6" 0 hi timeout 60 "$DEMO" exec "[::1]:$PORT" "$ME" 'echo hi' --key user-ed25519 --known-hosts known-new --accept-new
check "client: ssh-keygen finds the IPv6 line" ssh-keygen -F "[::1]:$PORT" -f known-new
mkdir known-dir
says "client: known_hosts that cannot be read" "directory" mine exec 'echo hi' --key user-ed25519 --known-hosts known-dir --accept-new
{ printf '# caf\xe9\n'; cat known-other; } >known-latin; cp known-latin known-before
says "client: another host key after a line that is not UTF-8" "Changed" mine exec 'echo hi' --key user-ed25519 --known-hosts known-latin --accept-new
check "client: and the file is as it was" cmp known-latin known-before
printf 'other %s' "$(cut -d' ' -f1,2 stranger.pub)" >known-cut
gives "client: a file without the last newline" 0 hi mine exec 'echo hi' --key user-ed25519 --known-hosts known-cut --accept-new
gives "client: both lines are good afterwards" 0 2 bash -c "ssh-keygen -F other -f known-cut >/dev/null && ssh-keygen -F '[127.0.0.1]:$PORT' -f known-cut >/dev/null && wc -l <known-cut"

# Our client's password against x/crypto/ssh, which also changes the keys every megabyte.
"$ORACLE" serve host-ecdsa-256 >oracle.log 2>&1 &
PIDS+=($!)
GO=127.0.0.1:$(started oracle.log)
gives "go: password, stdin, new keys" 7 "$SUM" bash -c "SSHDEMO_PASSWORD=open timeout 60 '$DEMO' exec $GO ann x --accept-new --stdin big | (sha256sum; exit \${PIPESTATUS[0]}); exit \${PIPESTATUS[0]}"
check "go: banner, without control characters" grep -Fq 'welcome?[31m to the oracle' log
lies() { SSHDEMO_PASSWORD=open timeout 60 "$DEMO" get "$GO" ann "$1" lied --accept-new; }
check "go: sftp get" lies honest
check "go: sftp get, whole" test "$(stat -c %s lied)" = 100000
says "go: sftp get, an empty answer" "0 bytes instead of" lies empty
says "go: sftp get, a long answer" "32773 bytes instead of" lies long
says "go: a wrong password" "login refused" env SSHDEMO_PASSWORD=shut "$DEMO" exec "$GO" ann x --accept-new

# ssh, sftp and scp against our server.
SSHDEMO_PASSWORD=open "$DEMO" serve 0 "$ME" --host-key ours $(for k in ed25519 ecdsa-256 ecdsa-384; do echo --host-key host-$k; done) \
    --authorized authorized >serve.log 2>serve.err &
SERVER=$!
PIDS+=($SERVER)
P=$(started serve.log)
for k in ed25519 ecdsa-256 ecdsa-384; do echo "[127.0.0.1]:$P $(cut -d' ' -f1,2 "host-$k.pub")"; done >theirs
echo "[127.0.0.1]:$P $(cat ours.pub)" >>theirs
cat >ssh_config <<END
Host *
    HostName 127.0.0.1
    Port $P
    User $ME
    IdentitiesOnly yes
    IdentityAgent none
    GlobalKnownHostsFile none
    UserKnownHostsFile $T/theirs
    StrictHostKeyChecking yes
    PreferredAuthentications publickey
END
theirs() { timeout 60 ssh -F ssh_config -o IdentityFile="$T/user-ed25519" "$@"; }
for kex in mlkem768x25519-sha256 curve25519-sha256 curve25519-sha256@libssh.org; do
    for cipher in chacha20-poly1305@openssh.com aes256-gcm@openssh.com aes128-gcm@openssh.com; do
        gives "server: $kex, $cipher" 0 hi theirs -o KexAlgorithms=$kex -c $cipher x 'echo hi'
    done
done
for alg in ssh-ed25519 ecdsa-sha2-nistp256 ecdsa-sha2-nistp384; do gives "server: host key $alg" 0 hi theirs -o HostKeyAlgorithms=$alg x 'echo hi'; done
for k in ed25519 ecdsa-256 ecdsa-384 rsa-3072; do gives "server: user key $k" 0 hi timeout 60 ssh -F ssh_config -i user-$k x 'echo hi'; done
gives "server: rsa-sha2-256" 0 hi timeout 60 ssh -F ssh_config -i user-rsa-3072 -o PubkeyAcceptedAlgorithms=rsa-sha2-256 x 'echo hi'
says "server: SHA-1 signatures are refused" "Permission denied\|no mutual signature" timeout 60 ssh -F ssh_config -i user-rsa-3072 -o PubkeyAcceptedAlgorithms=ssh-rsa x 'echo hi'
says "server: a wrong user key" "Permission denied" timeout 60 ssh -F ssh_config -i stranger x 'echo hi'
says "server: another user" "Permission denied" theirs -l nobody x 'echo hi'
printf '#!/bin/sh\necho "$ANSWER"\n' >askpass; chmod +x askpass
pass() { ANSWER=$1 SSH_ASKPASS=$T/askpass SSH_ASKPASS_REQUIRE=force timeout 60 ssh -F ssh_config -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 x 'echo hi'; }
gives "server: password" 0 hi pass open
says "server: a wrong password" "Permission denied" pass shut
says "server: another host key" "HOST IDENTIFICATION HAS CHANGED" theirs -o UserKnownHostsFile="$T/known-swapped" -o HostKeyAlgorithms=ssh-ed25519 x 'echo hi' \
    < <(echo "[127.0.0.1]:$P $(cut -d' ' -f1,2 stranger.pub)" >known-swapped)
gives "server: exit code" 41 out theirs x 'echo out; echo err >&2; exit 41'
check "server: stderr" grep -qx err log
gives "server: environment" 0 value env LC_TEST=value timeout 60 ssh -F ssh_config -i user-ed25519 -o SendEnv=LC_TEST x 'echo $LC_TEST'
gives "server: a shell" 5 7 bash -c "printf 'echo \$((3+4))\nexit 5\n' | timeout 60 ssh -F ssh_config -i user-ed25519 -T x"
gives "server: big stdin" 0 "$SUM" bash -c "timeout 60 ssh -F ssh_config -i user-ed25519 -o RekeyLimit=3M x sha256sum <big"
gives "server: big stdout" 0 "$SUM" bash -c "timeout 60 ssh -F ssh_config -i user-ed25519 x 'cat $T/big' | sha256sum"
gives "server: ssh changes the keys" 0 "$SUM" bash -c "timeout 60 ssh -F ssh_config -i user-ed25519 -o RekeyLimit=3M x 'cat $T/big' | sha256sum"
mkdir remote
cat >batch <<END
put big $T/remote/big
mkdir $T/remote/dir
rename $T/remote/big $T/remote/dir/big
symlink $T/remote/dir/big $T/remote/link
chmod 600 $T/remote/dir/big
ls -la $T/remote
get $T/remote/link back
rm $T/remote/link
put -p batch $T/remote/batch
END
check "server: sftp batch" timeout 60 sftp -F ssh_config -i user-ed25519 -b batch x
check "server: sftp, whole there" test "$(sha256sum <remote/dir/big)" = "$SUM"
check "server: sftp, whole back" test "$(sha256sum <back)" = "$SUM"
check "server: sftp, mode" test "$(stat -c %a remote/dir/big)" = 600
check "server: sftp, times" test "$(stat -c %Y remote/batch)" = "$(stat -c %Y batch)"
mkdir -p tree/a/b; for i in $(seq 250); do echo "$i" >"tree/a/b/файл $i"; done
check "server: scp -r there" timeout 60 scp -q -r -F ssh_config -i user-ed25519 tree x:"$T/tree2"
check "server: scp -r back" timeout 60 scp -q -r -F ssh_config -i user-ed25519 x:"$T/tree2" tree3
check "server: scp -r, the same" diff -r tree tree3
mkfifo pipe
says "server: a pipe is refused at once" "Failure" timeout 5 "$DEMO" get "127.0.0.1:$P" "$ME" "$T/pipe" got-pipe --key user-ed25519 --known-hosts theirs
mkdir strange; touch strange/$'a\e[31mb'
gives "our client: names without control characters" 0 '0 a?[31mb' timeout 60 "$DEMO" ls "127.0.0.1:$P" "$ME" "$T/strange" --key user-ed25519 --known-hosts theirs
check "server: one command per channel" timeout 60 "$ORACLE" twice "127.0.0.1:$P" "$ME" user-ed25519
check "our client: every SFTP request on our server" timeout 60 "$DEMO" tour "127.0.0.1:$P" "$ME" "$T/tour" --key user-ed25519 --known-hosts theirs
theirs -o ControlMaster=yes -o ControlPath="$T/mux" -o ControlPersist=20 x true
many() { local p=() i; for i in $(seq 8); do theirs -o ControlPath="$T/mux" x "sleep 0.$i; cat $T/big | sha256sum; exit $i" >"mux-$i" 2>&1 & p+=($!); done
    for i in $(seq 8); do wait "${p[$((i - 1))]}"; [ $? = "$i" ] && [ "$(cat "mux-$i")" = "$SUM" ] || return 1; done; }
check "server: eight sessions on one connection" many
theirs -o ControlPath="$T/mux" -O exit x 2>/dev/null

SSHDEMO_PASSWORD=open "$DEMO" serve 0 "$ME" --host-key ours --authorized authorized --rekey 2000000 >serve2.log 2>/dev/null &
PIDS+=($!)
P2=$(started serve2.log)
echo "[127.0.0.1]:$P2 $(cat ours.pub)" >>theirs
gives "server: we change the keys" 0 "$SUM" bash -c "timeout 60 ssh -F ssh_config -i user-ed25519 -p $P2 x 'cat $T/big' | sha256sum"
gives "server: we change the keys, stdin" 0 "$SUM" bash -c "timeout 60 ssh -F ssh_config -i user-ed25519 -p $P2 x sha256sum <big"

# A server short of descriptors, with clients that say nothing.
(ulimit -n 30; exec "$DEMO" serve 0 "$ME" --host-key ours --authorized authorized --login-seconds 2 >serve3.log 2>/dev/null) &
SMALL=$!
PIDS+=($SMALL)
P3=$(started serve3.log)
echo "[127.0.0.1]:$P3 $(cat ours.pub)" >>theirs
check "server: sixty silent clients" timeout 60 python3 -I "$HERE/oracle/crowd.py" "$P3" $SMALL 60 15
gives "server: and it still works" 0 hi theirs -p "$P3" x 'echo hi'
theirs -p "$P3" x 'sleep 2; sha256sum' <big >slow 2>log
check "server: a slow command gets everything" grep -q "${SUM%% *}" slow
check "server: a slow command does not fill the memory" test "$(awk '/VmHWM/{print $2}' /proc/$SMALL/status)" -lt 40000

# One damaged byte somewhere in the stream must end the connection: no hang, no wrong output.
echo "no output may be wrong, however long it is" >text
damaged() { # damaged CLIENT WHERE WAY: 0 when the client failed, or finished with the right output before the damage
    local q out code
    coproc FLIP { exec python3 -I "$HERE/oracle/flip.py" "$3" "$1" "$2"; }
    read -r q <&"${FLIP[0]}"
    local pid=$FLIP_PID; shift 3
    out=$("$@" "$q" 2>>flips); code=$?
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    [ $code != 124 ] || { echo "hang"; return 1; }
    [ $code != 0 ] || [ "$out" = "$(cat text)" ]
}
by_ours() { timeout 20 "$DEMO" exec "127.0.0.1:$1" "$ME" "cat $T/text" --key user-ed25519 --accept-new; }
by_ssh() { timeout 20 ssh -F ssh_config -i user-ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$1" x "cat $T/text"; }
for i in $(seq 0 24); do
    for way in up down; do
        at=$((i * 157 + RANDOM % 157))
        check "damage at $at $way, our client, sshd" damaged $at $way "$PORT" by_ours
        check "damage at $at $way, ssh, our server" damaged $at $way "$P" by_ssh
    done
done
check "damage was noticed" test "$(grep -c "damaged packet\|bad host key\|not prove\|message authentication\|incorrect signature\|Corrupted\|Bad packet" flips)" -gt 10
check "our server is still alive" kill -0 $SERVER
gives "and still works" 0 hi theirs x 'echo hi'

echo "interop: $PASSED passed, $FAILED failed"
[ $FAILED = 0 ]
