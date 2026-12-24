// Compares the Blood WireGuard with golang.zx2c4.com/wireguard, the official userspace implementation: its device runs in
// this process on a channel TUN or on the gVisor network stack, ours runs as `wgdrive`, and UDP goes through a relay that can
// lose, reorder, repeat and damage datagrams.
package wgoracle

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	mrand "math/rand"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

var drive = func() string {
	p, _ := filepath.Abs("../target/wgdrive")
	return p
}()

type key [32]byte

func newKey() (k key) {
	rand.Read(k[:])
	k[0] &= 248
	k[31] = k[31]&127 | 64
	return
}
func (k key) public() (p key) {
	b, _ := curve25519.X25519(k[:], curve25519.Basepoint)
	copy(p[:], b)
	return
}
func (k key) b64() string { return base64.StdEncoding.EncodeToString(k[:]) }
func (k key) hex() string { return hex.EncodeToString(k[:]) }

// ---- the relay ----

type relay struct {
	left, right *net.UDPConn // left faces the side that knows the relay as its peer's endpoint, right faces the other
	to          atomic.Pointer[net.UDPAddr]
	from        atomic.Pointer[net.UDPAddr]
	// each returns what to pass on; nil drops
	hook  func(leftToRight bool, p []byte) [][]byte
	kinds [2][5]atomic.Int64
	mu    sync.Mutex
}

func udp(t testing.TB) *net.UDPConn {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadBuffer(4 << 20)
	c.SetWriteBuffer(4 << 20)
	t.Cleanup(func() { c.Close() })
	return c
}

func newRelay(t testing.TB, hook func(bool, []byte) [][]byte) *relay {
	r := &relay{left: udp(t), right: udp(t), hook: hook}
	pump := func(in, out *net.UDPConn, ltr bool) {
		buf := make([]byte, 65536)
		for {
			n, a, err := in.ReadFromUDP(buf)
			if err != nil {
				return
			}
			dir := 1
			if ltr {
				r.from.Store(a)
				dir = 0
			}
			if n > 0 && buf[0] < 5 {
				r.kinds[dir][buf[0]].Add(1)
			}
			out1 := [][]byte{buf[:n]}
			if r.hook != nil {
				r.mu.Lock()
				out1 = r.hook(ltr, append([]byte(nil), buf[:n]...))
				r.mu.Unlock()
			}
			dst := r.to.Load()
			if !ltr {
				dst = r.from.Load()
			}
			for _, p := range out1 {
				if dst != nil {
					out.WriteToUDP(p, dst)
				}
			}
		}
	}
	go pump(r.left, r.right, true)
	go pump(r.right, r.left, false)
	return r
}
func (r *relay) port() int { return r.left.LocalAddr().(*net.UDPAddr).Port }

// ---- the two implementations ----

type side interface {
	send(p []byte)
	recv(d time.Duration) []byte
	port() int
	rekey()
}

type peer struct {
	pub       key
	psk       *key
	endpoint  int // port on 127.0.0.1, 0 is unknown
	allowed   string
	keepalive int
}

type goSide struct {
	dev  *device.Device
	ch   *tuntest.ChannelTUN
	peer key
}

func newGo(t testing.TB, private key, tdev tun.Device, peers ...peer) *goSide {
	s := &goSide{peer: peers[0].pub}
	if tdev == nil {
		s.ch = tuntest.NewChannelTUN()
		tdev = s.ch.TUN()
	}
	s.dev = device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	cfg := "private_key=" + private.hex() + "\nlisten_port=0\n"
	for _, p := range peers {
		cfg += "public_key=" + p.pub.hex() + "\n"
		if p.psk != nil {
			cfg += "preshared_key=" + p.psk.hex() + "\n"
		}
		if p.endpoint != 0 {
			cfg += fmt.Sprintf("endpoint=127.0.0.1:%d\n", p.endpoint)
		}
		for _, a := range strings.Split(p.allowed, ",") {
			cfg += "allowed_ip=" + a + "\n"
		}
		cfg += fmt.Sprintf("persistent_keepalive_interval=%d\n", p.keepalive)
	}
	if err := s.dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.dev.Close)
	return s
}
func (s *goSide) send(p []byte) { s.ch.Outbound <- p }
func (s *goSide) recv(d time.Duration) []byte {
	select {
	case p := <-s.ch.Inbound:
		return p
	case <-time.After(d):
		return nil
	}
}
func (s *goSide) port() int {
	v, _ := s.dev.IpcGet()
	for _, l := range strings.Split(v, "\n") {
		var n int
		if _, err := fmt.Sscanf(l, "listen_port=%d", &n); err == nil {
			return n
		}
	}
	return 0
}
func (s *goSide) rekey() { s.dev.LookupPeer(device.NoisePublicKey(s.peer)).SendHandshakeInitiation(false) }

type bloodSide struct {
	t    testing.TB
	c    *net.UDPConn
	wire int
	to   *net.UDPAddr
	cmd  *exec.Cmd
}

func newBlood(t testing.TB, private key, peers ...peer) *bloodSide {
	cfg := "[Interface]\nPrivateKey = " + private.b64() + "\n"
	for _, p := range peers {
		cfg += "[Peer]\nPublicKey = " + p.pub.b64() + "\nAllowedIPs = " + p.allowed + "\n"
		if p.psk != nil {
			cfg += "PresharedKey = " + p.psk.b64() + "\n"
		}
		if p.endpoint != 0 {
			cfg += fmt.Sprintf("Endpoint = 127.0.0.1:%d\n", p.endpoint)
		}
		if p.keepalive != 0 {
			cfg += fmt.Sprintf("PersistentKeepalive = %d\n", p.keepalive)
		}
	}
	file := filepath.Join(t.TempDir(), "wg.conf")
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	s := &bloodSide{t: t, c: udp(t)}
	s.cmd = exec.Command(drive, file, "0")
	s.cmd.Stderr = os.Stderr
	out, _ := s.cmd.StdoutPipe()
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	var tunPort int
	if _, err := fmt.Sscanf(line, "wire %d tun %d", &s.wire, &tunPort); err != nil {
		t.Fatalf("wgdrive: %q", line)
	}
	s.to = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tunPort}
	t.Cleanup(func() {
		// The program must still be alive and leave cleanly.
		s.send([]byte("!quit"))
		done := make(chan error, 1)
		go func() { done <- s.cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("wgdrive ended with %v", err)
			}
		case <-time.After(5 * time.Second):
			s.cmd.Process.Kill()
			t.Error("wgdrive does not quit")
		}
	})
	s.stats() // makes this socket the reader of decrypted packets
	return s
}
func (s *bloodSide) send(p []byte) { s.c.WriteToUDP(p, s.to) }
func (s *bloodSide) recv(d time.Duration) []byte {
	buf := make([]byte, 65536)
	s.c.SetReadDeadline(time.Now().Add(d))
	n, _, err := s.c.ReadFromUDP(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}
func (s *bloodSide) port() int { return s.wire }
func (s *bloodSide) rekey()    { s.send([]byte("!rekey")) }
func (s *bloodSide) stats() string {
	s.send([]byte("!stats"))
	for {
		p := s.recv(3 * time.Second)
		if p == nil {
			s.t.Fatal("wgdrive does not answer")
		}
		if p[0] == '!' {
			return string(p)
		}
	}
}

// ---- packets ----

func packet(src, dst string, n int, seq uint32) []byte {
	a, b := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	head := 20
	if a.Is6() {
		head = 40
	}
	if n < head+8 {
		n = head + 8
	}
	p := make([]byte, n)
	if a.Is6() {
		p[0] = 0x60
		binary.BigEndian.PutUint16(p[4:], uint16(n-40))
		p[6], p[7] = 17, 64
		copy(p[8:], a.AsSlice())
		copy(p[24:], b.AsSlice())
	} else {
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:], uint16(n))
		p[8], p[9] = 64, 17
		copy(p[12:], a.AsSlice())
		copy(p[16:], b.AsSlice())
	}
	mrand.New(mrand.NewSource(int64(seq))).Read(p[head+4:])
	binary.BigEndian.PutUint32(p[head:], seq)
	return p
}

const (
	bloodIP = "10.0.0.1"
	goIP    = "10.0.0.2"
	bloodV6 = "fd00::1"
	goV6    = "fd00::2"
)

type pair struct {
	blood *bloodSide
	gob   *goSide
	r     *relay
	pubs  [2]key // blood, go
}

// connect starts both sides; the one that dials knows the relay, the other learns the address.
func connect(t testing.TB, bloodDials, psk bool, hook func(bool, []byte) [][]byte, stack tun.Device) *pair {
	a, b := newKey(), newKey()
	var k *key
	if psk {
		x := newKey()
		k = &x
	}
	r := newRelay(t, hook)
	onBlood := peer{pub: b.public(), psk: k, allowed: goIP + "/32," + goV6 + "/128"}
	onGo := peer{pub: a.public(), psk: k, allowed: bloodIP + "/32," + bloodV6 + "/128"}
	if bloodDials {
		onBlood.endpoint = r.port()
	} else {
		onGo.endpoint = r.port()
	}
	p := &pair{r: r, pubs: [2]key{a.public(), b.public()}}
	p.blood = newBlood(t, a, onBlood)
	p.gob = newGo(t, b, stack, onGo)
	target := p.blood.port()
	if bloodDials {
		target = p.gob.port()
	}
	r.to.Store(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: target})
	return p
}

func (p *pair) ends(bloodSends bool) (from, to side, v4, v6 [2]string) {
	if bloodSends {
		return p.blood, p.gob, [2]string{bloodIP, goIP}, [2]string{bloodV6, goV6}
	}
	return p.gob, p.blood, [2]string{goIP, bloodIP}, [2]string{goV6, bloodV6}
}

func (p *pair) one(t testing.TB, bloodSends bool, seq uint32, n int) {
	t.Helper()
	from, to, v4, v6 := p.ends(bloodSends)
	ip := v4
	if seq%3 == 2 {
		ip = v6
	}
	want := packet(ip[0], ip[1], n, seq)
	from.send(want)
	if got := to.recv(12 * time.Second); !bytes.Equal(got, want) {
		t.Fatalf("packet %d of %d bytes, blood sends %v: got %d bytes", seq, n, bloodSends, len(got))
	}
}

func both(t *testing.T, f func(t *testing.T, bloodDials bool)) {
	t.Parallel()
	for _, b := range []bool{true, false} {
		name := "go dials"
		if b {
			name = "blood dials"
		}
		t.Run(name, func(t *testing.T) { t.Parallel(); f(t, b) })
	}
}

// ---- tests ----

func kdf(k, in []byte) []byte {
	mac := func(k []byte, in ...[]byte) []byte {
		h := hmac.New(func() hash.Hash { h, _ := blake2s.New256(nil); return h }, k)
		for _, x := range in {
			h.Write(x)
		}
		return h.Sum(nil)
	}
	t0 := mac(k, in)
	a := mac(t0, []byte{1})
	b := mac(t0, a, []byte{2})
	c := mac(t0, b, []byte{3})
	return bytes.Join([][]byte{a, b, c}, nil)
}

func TestPrimitives(t *testing.T) {
	t.Parallel()
	var in, want strings.Builder
	rnd := func(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
	for i := 0; i < 1000; i++ {
		k, x := rnd(32), rnd(1+i%200)
		fmt.Fprintf(&in, "kdf %x %x\n", k, x)
		fmt.Fprintf(&want, "%x\n", kdf(k, x))
		nonce, aad, plain := rnd(24), rnd(1+i%40), rnd(1+i%300)
		a, _ := chacha20poly1305.NewX(k)
		fmt.Fprintf(&in, "xseal %x %x %x %x\n", k, nonce, aad, plain)
		fmt.Fprintf(&want, "%x\n", a.Seal(nil, nonce, plain, aad))
	}
	cmd := exec.Command(drive, "prim")
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.Output()
	if err != nil || string(out) != want.String() {
		t.Fatalf("answers differ: %v, %d of %d bytes", err, len(out), want.Len())
	}
	k := newKey()
	cmd = exec.Command(drive, "pubkey")
	cmd.Stdin = strings.NewReader(k.b64() + "\n")
	if out, err := cmd.Output(); err != nil || strings.TrimSpace(string(out)) != k.public().b64() {
		t.Fatalf("pubkey: %q %v", out, err)
	}
}

func TestPackets(t *testing.T) {
	for _, psk := range []bool{false, true} {
		t.Run(fmt.Sprintf("psk %v", psk), func(t *testing.T) {
			both(t, func(t *testing.T, bloodDials bool) {
				p := connect(t, bloodDials, psk, nil, nil)
				for i := 0; i < 400; i++ {
					p.one(t, (i%2 == 0) == bloodDials, uint32(i), 28+i*1392/399)
				}
				for d := 0; d < 2; d++ {
					if p.r.kinds[d][1].Load()+p.r.kinds[d][2].Load() != 1 {
						t.Errorf("more than one handshake")
					}
				}
			})
		})
	}
}

func TestWrongPsk(t *testing.T) {
	both(t, func(t *testing.T, bloodDials bool) {
		a, b, k1, k2 := newKey(), newKey(), newKey(), newKey()
		pb, pg := peer{pub: b.public(), psk: &k1, allowed: goIP + "/32"}, peer{pub: a.public(), psk: &k2, allowed: bloodIP + "/32"}
		var blood *bloodSide
		var gob *goSide
		if bloodDials {
			gob = newGo(t, b, nil, pg)
			pb.endpoint = gob.port()
			blood = newBlood(t, a, pb)
			blood.send(packet(bloodIP, goIP, 100, 1))
			if gob.recv(2*time.Second) != nil {
				t.Fatal("a packet came through")
			}
		} else {
			blood = newBlood(t, a, pb)
			pg.endpoint = blood.port()
			gob = newGo(t, b, nil, pg)
			gob.send(packet(goIP, bloodIP, 100, 1))
			if blood.recv(2*time.Second) != nil {
				t.Fatal("a packet came through")
			}
		}
	})
}

// The program has only an IPv4 socket and must say so rather than stay silent.
func TestV6EndpointIsRefused(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "wg.conf")
	cfg := "[Interface]\nPrivateKey = " + newKey().b64() + "\n[Peer]\nPublicKey = " + newKey().public().b64() + "\nEndpoint = [::1]:51820\n"
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, drive, file, "0").CombinedOutput()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 || !strings.Contains(string(out), "IPv4") {
		t.Fatalf("%v: %s", err, out)
	}
}

// Three key changes started by each side in turn, with packets in between: none may be lost.
func TestRekey(t *testing.T) {
	both(t, func(t *testing.T, bloodDials bool) {
		p := connect(t, bloodDials, true, nil, nil)
		seq := uint32(0)
		p.one(t, bloodDials, seq, 100)
		for round := 0; round < 4; round++ {
			for end := time.Now().Add(5200 * time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
				seq++
				p.one(t, seq%2 == 0, seq, 200)
			}
			if round%2 == 0 {
				p.blood.rekey()
			} else {
				p.gob.rekey()
			}
		}
		for i := 0; i < 50; i++ {
			seq++
			p.one(t, seq%2 == 0, seq, 200)
			time.Sleep(5 * time.Millisecond)
		}
		inits := p.r.kinds[0][1].Load() + p.r.kinds[1][1].Load()
		if inits != 5 || !strings.Contains(p.blood.stats(), "handshakes 5 ") || !strings.Contains(p.blood.stats(), "refused 0") {
			t.Errorf("%d initiations, %s", inits, p.blood.stats())
		}
	})
}

// chaos loses some datagrams, holds some back so that they are overtaken, and repeats some.
func chaos(seed int64, lose, hold, repeat float64) func(bool, []byte) [][]byte {
	rnd := mrand.New(mrand.NewSource(seed))
	var held [2][][]byte
	return func(ltr bool, p []byte) [][]byte {
		d := 0
		if ltr {
			d = 1
		}
		if rnd.Float64() < lose {
			return nil
		}
		if rnd.Float64() < hold {
			held[d] = append(held[d], p)
			return nil
		}
		out := [][]byte{p}
		if rnd.Float64() < repeat {
			out = append(out, p)
		}
		if len(held[d]) > 0 && rnd.Float64() < 0.2 {
			out = append(out, held[d]...)
			held[d] = nil
		}
		return out
	}
}

func TestLossAndReordering(t *testing.T) {
	both(t, func(t *testing.T, bloodDials bool) {
		p := connect(t, bloodDials, false, chaos(11, 0.05, 0.10, 0.10), nil)
		const n = 5000
		for _, bloodSends := range []bool{bloodDials, !bloodDials} {
			from, to, v4, _ := p.ends(bloodSends)
			seen := make([]bool, n)
			count := 0
			done := make(chan bool)
			go func() {
				defer close(done)
				for {
					got := to.recv(7 * time.Second)
					if got == nil {
						return
					}
					seq := binary.BigEndian.Uint32(got[20:])
					if seq >= n || seen[seq] || !bytes.Equal(got, packet(v4[0], v4[1], 300, seq)) {
						t.Errorf("packet %d is wrong or came twice", seq)
						return
					}
					seen[seq] = true
					count++
				}
			}()
			for i := 0; i < n; i++ {
				from.send(packet(v4[0], v4[1], 300, uint32(i)))
				if i%10 == 9 {
					time.Sleep(time.Millisecond)
				}
			}
			<-done
			// 5% are lost and a few are still held back.
			if count < n*92/100 || count > n*97/100 {
				t.Errorf("blood sends %v: %d of %d", bloodSends, count, n)
			}
			t.Logf("blood sends %v: %d of %d arrived, each once", bloodSends, count, n)
		}
	})
}

// Every datagram arrives twice more later, and damaged copies go ahead of it.
func TestReplayAndDamage(t *testing.T) {
	both(t, func(t *testing.T, bloodDials bool) {
		rnd := mrand.New(mrand.NewSource(5))
		var old [2][][]byte
		p := connect(t, bloodDials, true, func(ltr bool, p []byte) [][]byte {
			var out [][]byte
			for i := 0; i < 6; i++ {
				x := append([]byte(nil), p...)
				switch i {
				case 0:
					x = x[:rnd.Intn(len(x))]
				case 1:
					x = append(x, 0)
				case 2:
					rand.Read(x[1:])
				default:
					end := len(x)
					if x[0] == 1 || x[0] == 2 {
						end -= 16 // nobody looks at mac2 unless busy
					}
					x[rnd.Intn(end)] ^= 1 << rnd.Intn(8)
				}
				out = append(out, x)
			}
			d := 0
			if ltr {
				d = 1
			}
			out = append(out, p, p)
			if n := len(old[d]); n > 0 {
				out = append(out, old[d][rnd.Intn(n)])
			}
			old[d] = append(old[d], p)
			return out
		}, nil)
		for i := 0; i < 500; i++ {
			p.one(t, (i%2 == 0) == bloodDials, uint32(i), 100)
		}
		if p.gob.recv(200*time.Millisecond) != nil || p.blood.recv(200*time.Millisecond) != nil {
			t.Error("a repeated packet came through")
		}
		s := p.blood.stats()
		var refused int
		fmt.Sscanf(s[strings.Index(s, "refused"):], "refused %d", &refused)
		if refused < 1500 {
			t.Error(s)
		}
	})
}

func TestRoaming(t *testing.T) {
	a, b := newKey(), newKey()
	gob := newGo(t, b, nil, peer{pub: a.public(), allowed: bloodIP + "/32"})
	blood := newBlood(t, a, peer{pub: b.public(), allowed: goIP + "/32", endpoint: gob.port()})
	p := &pair{blood: blood, gob: gob}
	p.one(t, true, 0, 100)
	for i := uint32(1); i < 20; i += 6 {
		blood.send([]byte("!roam"))
		p.one(t, true, i*3, 100)
		p.one(t, false, i*3+3, 100)
		if err := gob.dev.IpcSet("listen_port=0\n"); err != nil {
			t.Fatal(err)
		}
		p.one(t, false, i*3+6, 100)
		p.one(t, true, i*3+9, 100)
	}
	if s := blood.stats(); !strings.Contains(s, "handshakes 1 ") || !strings.Contains(s, fmt.Sprintf("127.0.0.1:%d;", gob.port())) {
		t.Error(s)
	}
}

// Go's cookie checker answers Blood's first initiation; the second one must carry a valid mac2.
func TestCookieFromGo(t *testing.T) {
	t.Parallel()
	var checker device.CookieChecker
	step := 0
	var r *relay
	var toBlood []byte
	hook := func(ltr bool, p []byte) [][]byte {
		if !ltr || p[0] != 1 {
			return [][]byte{p}
		}
		if !checker.CheckMAC1(p) {
			t.Error("mac1")
		}
		step++
		if step == 1 {
			reply, err := checker.CreateReply(p, binary.LittleEndian.Uint32(p[4:]), []byte("address"))
			if err != nil {
				t.Error(err)
			}
			var b bytes.Buffer
			binary.Write(&b, binary.LittleEndian, reply)
			toBlood = b.Bytes()
			r.left.WriteToUDP(toBlood, r.from.Load())
			return nil
		}
		if !checker.CheckMAC2(p, []byte("address")) {
			t.Error("mac2")
		}
		return [][]byte{p}
	}
	a, b := newKey(), newKey()
	checker.Init(device.NoisePublicKey(b.public()))
	r = newRelay(t, hook)
	gob := newGo(t, b, nil, peer{pub: a.public(), allowed: bloodIP + "/32"})
	r.to.Store(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: gob.port()})
	blood := newBlood(t, a, peer{pub: b.public(), allowed: goIP + "/32", endpoint: r.port()})
	p := &pair{blood: blood, gob: gob, r: r}
	p.one(t, true, 0, 100)
	if step != 2 {
		t.Errorf("%d initiations", step)
	}
}

// A flood of initiations with a valid mac1 makes Blood busy; Go has to prove its address and then gets through.
func TestCookieFromBlood(t *testing.T) {
	t.Parallel()
	var proved atomic.Bool
	p := connect(t, false, false, func(ltr bool, p []byte) [][]byte {
		if ltr && p[0] == 1 && !bytes.Equal(p[132:148], make([]byte, 16)) {
			proved.Store(true)
		}
		return [][]byte{p}
	}, nil)
	h, _ := blake2s.New256(nil)
	h.Write([]byte("mac1----"))
	h.Write(p.pubs[0][:])
	macKey := h.Sum(nil)
	stop := make(chan bool)
	defer close(stop)
	flood := udp(t)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			m := make([]byte, 148)
			rand.Read(m)
			copy(m, []byte{1, 0, 0, 0})
			mac, _ := blake2s.New128(macKey)
			mac.Write(m[:116])
			copy(m[116:], mac.Sum(nil))
			flood.WriteToUDP(m, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p.blood.port()})
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(1500 * time.Millisecond)
	p.one(t, false, 0, 100)
	if p.r.kinds[1][3].Load() == 0 || !proved.Load() {
		t.Errorf("cookie replies %d, proved %v", p.r.kinds[1][3].Load(), proved.Load())
	}
}

func TestManyPeers(t *testing.T) {
	t.Parallel()
	hub := newKey()
	var peers []peer
	var keys []key
	for i := 0; i < 8; i++ {
		k := newKey()
		keys = append(keys, k)
		peers = append(peers, peer{pub: k.public(), allowed: fmt.Sprintf("10.1.%d.0/24", i)})
	}
	blood := newBlood(t, hub, peers...)
	var gos []*goSide
	for i, k := range keys {
		gos = append(gos, newGo(t, k, nil, peer{pub: hub.public(), allowed: "10.2.0.0/16", endpoint: blood.port()}))
		gos[i].send(packet(fmt.Sprintf("10.1.%d.9", i), "10.2.0.1", 100, uint32(i)))
		if got := blood.recv(5 * time.Second); got == nil || got[14] != byte(i) {
			t.Fatalf("from peer %d: %x", i, got)
		}
	}
	for n := 0; n < 200; n++ {
		i := n % 8
		want := packet("10.2.0.1", fmt.Sprintf("10.1.%d.7", i), 100+n, uint32(n))
		blood.send(want)
		if !bytes.Equal(gos[i].recv(5*time.Second), want) {
			t.Fatalf("to peer %d", i)
		}
	}
	// A source that belongs to another peer is dropped.
	gos[0].send(packet("10.1.5.9", "10.2.0.1", 100, 1))
	if got := blood.recv(500 * time.Millisecond); got != nil {
		t.Fatalf("forged source passed: %x", got)
	}
}

// stacks puts a gVisor network stack behind each side, so real TCP runs through both.
func stacks(t testing.TB, bloodDials bool, hook func(bool, []byte) [][]byte) (blood, gob *netstack.Net) {
	addr := func(s string) []netip.Addr { return []netip.Addr{netip.MustParseAddr(s)} }
	tg, ng, err := netstack.CreateNetTUN(addr(goIP), nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	tb, nb, err := netstack.CreateNetTUN(addr(bloodIP), nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	p := connect(t, bloodDials, false, hook, tg)
	go func() {
		n := tb.BatchSize()
		bufs, sizes := make([][]byte, n), make([]int, n)
		for i := range bufs {
			bufs[i] = make([]byte, 2048)
		}
		for {
			k, err := tb.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < k; i++ {
				p.blood.send(bufs[i][:sizes[i]])
			}
		}
	}()
	p.blood.c.SetReadDeadline(time.Time{})
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := p.blood.c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if buf[0] != '!' {
				tb.Write([][]byte{buf[:n]}, 0)
			}
		}
	}()
	return nb, ng
}

var tcpPort atomic.Int32

func transfer(t testing.TB, from, to *netstack.Net, toIP string, size int) time.Duration {
	port := 1000 + int(tcpPort.Add(1))
	l, err := to.ListenTCP(&net.TCPAddr{Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	data := make([]byte, size)
	mrand.New(mrand.NewSource(1)).Read(data)
	result := make(chan error, 1)
	start := time.Now()
	go func() {
		c, err := l.Accept()
		if err != nil {
			result <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(50 * time.Second))
		got, err := io.ReadAll(c)
		if err == nil && !bytes.Equal(got, data) {
			err = fmt.Errorf("%d of %d bytes or other bytes", len(got), size)
		}
		result <- err
	}()
	c, err := from.DialTCP(&net.TCPAddr{IP: net.ParseIP(toIP), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(50 * time.Second))
	if _, err := c.Write(data); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	return time.Since(start)
}

// exchange sends both ways, first from the side that knows where the other one is.
func exchange(t testing.TB, blood, gob *netstack.Net, bloodFirst bool, size int) {
	for _, bloodSends := range []bool{bloodFirst, !bloodFirst} {
		if bloodSends {
			transfer(t, blood, gob, goIP, size)
		} else {
			transfer(t, gob, blood, bloodIP, size)
		}
	}
}

func TestTCP(t *testing.T) {
	both(t, func(t *testing.T, bloodDials bool) {
		b, g := stacks(t, bloodDials, nil)
		exchange(t, b, g, bloodDials, 20<<20)
	})
}

func TestTCPWithLoss(t *testing.T) {
	both(t, func(t *testing.T, bloodDials bool) {
		b, g := stacks(t, bloodDials, chaos(3, 0.05, 0.05, 0.05))
		exchange(t, b, g, bloodDials, 2<<20)
	})
}

// Real time: with a packet a second the keys change by themselves after two minutes, on the initiative of whoever dialled.
func TestLong(t *testing.T) {
	if os.Getenv("WG_LONG") == "" {
		t.Skip("WG_LONG is not set: takes four and a half minutes")
	}
	both(t, func(t *testing.T, bloodDials bool) {
		p := connect(t, bloodDials, true, nil, nil)
		for i := 0; i < 260; i++ {
			p.one(t, i%2 == 0 == bloodDials, uint32(i), 200)
			time.Sleep(time.Second)
		}
		inits := [2]int64{p.r.kinds[0][1].Load(), p.r.kinds[1][1].Load()}
		if inits != [2]int64{3, 0} {
			t.Errorf("initiations by the dialling and by the other side: %v", inits)
		}
	})
}

// goStacks is the same as stacks with wireguard-go on both sides, for comparison.
func goStacks(t testing.TB) (one, two *netstack.Net) {
	a, b := newKey(), newKey()
	addr := func(s string) []netip.Addr { return []netip.Addr{netip.MustParseAddr(s)} }
	ta, na, _ := netstack.CreateNetTUN(addr(bloodIP), nil, 1420)
	tb, nb, _ := netstack.CreateNetTUN(addr(goIP), nil, 1420)
	r := newRelay(t, nil)
	other := newGo(t, b, tb, peer{pub: a.public(), allowed: bloodIP + "/32"})
	r.to.Store(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: other.port()})
	newGo(t, a, ta, peer{pub: b.public(), allowed: goIP + "/32", endpoint: r.port()})
	return na, nb
}

func BenchmarkTCP(b *testing.B) {
	for _, name := range []string{"blood to go", "go to blood", "go to go"} {
		b.Run(name, func(b *testing.B) {
			var one, two *netstack.Net
			if name == "go to go" {
				one, two = goStacks(b)
			} else {
				one, two = stacks(b, true, nil)
			}
			from, to, ip := one, two, goIP
			transfer(b, one, two, goIP, 1<<20)
			if name == "go to blood" {
				from, to, ip = two, one, bloodIP
			}
			const size = 64 << 20
			b.SetBytes(size)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				transfer(b, from, to, ip, size)
			}
		})
	}
}
