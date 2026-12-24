// The comparison of quicdrive with quic-go and, when -ngtcp2 names the folder of its example programs, with ngtcp2:
// both directions, through a proxy that loses, delays, repeats and damages datagrams, or changes the client's address.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

var (
	drive   string
	peers   = flag.String("ngtcp2", "", "folder with ngtcp2's osslclient and osslserver")
	only    = flag.String("only", "", "run cases whose name contains this")
	loss    = flag.Bool("loss", false, "with bench: lose, delay and reorder datagrams")
	goPort  int // where goServer listens, 0 is anywhere
	verbose = flag.Bool("v", false, "print results of good cases too")
	dir     string
	pool    *x509.CertPool
	cert    tls.Certificate
)

func pattern(at, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((at + i) % 251)
	}
	return b
}

func makeCert() error {
	make := func(name string, ca *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
		if err != nil {
			return nil, nil, err
		}
		t := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), BasicConstraintsValid: true,
		}
		if ca == nil {
			ca, signer = t, key
			t.IsCA, t.KeyUsage = true, x509.KeyUsageCertSign
		} else {
			t.DNSNames, t.KeyUsage, t.ExtKeyUsage = []string{name}, x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		der, err := x509.CreateCertificate(crand.Reader, t, ca, &key.PublicKey, signer)
		if err != nil {
			return nil, nil, err
		}
		c, err := x509.ParseCertificate(der)
		return c, key, err
	}
	root, rootKey, err := make("root", nil, nil)
	if err != nil {
		return err
	}
	leaf, key, err := make("localhost", root, rootKey)
	if err != nil {
		return err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	c := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
	k := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	if cert, err = tls.X509KeyPair(c, k); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "cert.pem"), c, 0o600); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "root.pem"), ca, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "key.pem"), k, 0o600)
}

func freePort() int {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		panic(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// ourServer starts quicdrive and returns its port and a function that waits for its last line.
func ourServer(args ...string) (int, func() string, error) {
	port := freePort()
	all := append([]string{"server", strconv.Itoa(port), filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")}, args...)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	cmd := exec.CommandContext(ctx, drive, all...)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return 0, nil, err
	}
	if err = cmd.Start(); err != nil {
		cancel()
		return 0, nil, err
	}
	r := bufio.NewReader(out)
	if line, err := r.ReadString('\n'); err != nil || line != "ready\n" {
		cancel()
		return 0, nil, fmt.Errorf("server says %q", line)
	}
	return port, func() string {
		defer cancel()
		rest, _ := io.ReadAll(r)
		if err := cmd.Wait(); err != nil {
			return "exit " + err.Error() + " " + string(rest)
		}
		return strings.TrimSpace(string(rest))
	}, nil
}

func ourClient(port int, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, drive, append([]string{"client", strconv.Itoa(port), filepath.Join(dir, "root.pem")}, args...)...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return s, fmt.Errorf("%w: %s", err, s)
	}
	return s, nil
}

// goServer echoes streams and datagrams.
func goServer(retry bool, conf *quic.Config) (int, func(), error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: goPort})
	if err != nil {
		return 0, nil, err
	}
	tr := &quic.Transport{Conn: c, VerifySourceAddress: func(net.Addr) bool { return retry }}
	ln, err := tr.Listen(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"echo"}}, conf)
	if err != nil {
		return 0, nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					s, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						if _, err := io.Copy(s, s); err == nil {
							s.Close()
						}
					}()
				}
			}()
			go func() {
				for {
					s, err := conn.AcceptUniStream(context.Background())
					if err != nil {
						return
					}
					go io.Copy(io.Discard, s)
				}
			}()
			go func() {
				for {
					b, err := conn.ReceiveDatagram(context.Background())
					if err != nil {
						return
					}
					conn.SendDatagram(b)
				}
			}()
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port, func() { ln.Close(); tr.Close(); c.Close() }, nil
}

// least is how many percent of the datagrams have to come back.
type load struct{ streams, size, uni, datagrams, least int }

// goClient echoes through a server and compares.
func goClient(port int, l load, migrate bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer c.Close()
	tr := &quic.Transport{Conn: c}
	defer tr.Close()
	conn, err := tr.Dial(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"echo"}},
		&quic.Config{EnableDatagrams: true, MaxIdleTimeout: 10 * time.Second})
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.CloseWithError(0, "bye")
	want := pattern(0, l.size)
	errs := make(chan error, l.streams+l.uni+1)
	for range l.streams {
		go func() {
			errs <- func() error {
				s, err := conn.OpenStreamSync(ctx)
				if err != nil {
					return fmt.Errorf("open: %w", err)
				}
				go func() { s.Write(want); s.Close() }()
				got, err := io.ReadAll(s)
				if err != nil {
					return fmt.Errorf("read after %d: %w", len(got), err)
				}
				if !bytes.Equal(got, want) {
					return fmt.Errorf("stream differs, %d bytes", len(got))
				}
				return nil
			}()
		}()
	}
	for range l.uni {
		go func() {
			errs <- func() error {
				s, err := conn.OpenUniStreamSync(ctx)
				if err != nil {
					return err
				}
				if _, err = s.Write(want); err != nil {
					return err
				}
				return s.Close()
			}()
		}()
	}
	go func() {
		errs <- func() error {
			if l.datagrams == 0 {
				return nil
			}
			go func() {
				for i := range l.datagrams {
					conn.SendDatagram(pattern(0, 1+i*37%1100))
					time.Sleep(200 * time.Microsecond)
				}
			}()
			for i := range l.datagrams * l.least / 100 {
				b, err := conn.ReceiveDatagram(ctx)
				if err != nil {
					return fmt.Errorf("datagram %d: %w", i, err)
				}
				if !bytes.Equal(b, pattern(0, len(b))) {
					return errors.New("datagram differs")
				}
			}
			return nil
		}()
	}()
	if migrate {
		c2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return err
		}
		defer c2.Close()
		t2 := &quic.Transport{Conn: c2}
		defer t2.Close()
		p, err := conn.AddPath(t2)
		if err != nil {
			return fmt.Errorf("add path: %w", err)
		}
		if err = p.Probe(ctx); err != nil {
			return fmt.Errorf("probe: %w", err)
		}
		if err = p.Switch(); err != nil {
			return fmt.Errorf("switch: %w", err)
		}
		defer func() {}()
	}
	for range l.streams + l.uni + 1 {
		if err := <-errs; err != nil {
			return err
		}
	}
	if migrate {
		// The new path has to carry data as well.
		s, err := conn.OpenStreamSync(ctx)
		if err != nil {
			return err
		}
		go func() { s.Write(want); s.Close() }()
		if got, err := io.ReadAll(s); err != nil || !bytes.Equal(got, want) {
			return fmt.Errorf("after the move: %d bytes, %v", len(got), err)
		}
	}
	return nil
}

func ngServer(args ...string) (int, func(), error) {
	port := freePort()
	docs := filepath.Join(dir, "docs")
	all := append([]string{"-q", "--htdocs=" + docs}, args...)
	all = append(all, "127.0.0.1", strconv.Itoa(port), filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem"))
	cmd := exec.Command(filepath.Join(*peers, "osslserver"), all...)
	if err := cmd.Start(); err != nil {
		return 0, nil, err
	}
	time.Sleep(300 * time.Millisecond)
	return port, func() { cmd.Process.Kill(); cmd.Wait() }, nil
}

func ngClient(port int, sizes []int, args ...string) error {
	got, err := os.MkdirTemp(dir, "got")
	if err != nil {
		return err
	}
	all := append([]string{"-q", "--exit-on-all-streams-close", "--download=" + got}, args...)
	all = append(all, "127.0.0.1", strconv.Itoa(port))
	for _, n := range sizes {
		all = append(all, fmt.Sprintf("https://localhost/%d", n))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, filepath.Join(*peers, "osslclient"), all...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %.600s", err, out)
	}
	for _, n := range sizes {
		b, err := os.ReadFile(filepath.Join(got, strconv.Itoa(n)))
		if err != nil {
			return err
		}
		if !bytes.Equal(b, pattern(0, n)) {
			return fmt.Errorf("page %d differs, %d bytes", n, len(b))
		}
	}
	return nil
}

type testCase struct {
	name string
	run  func() (string, error)
}

func clean(s string, err error) (string, error) {
	if err == nil && !strings.HasPrefix(s, "ok") {
		return s, errors.New(s)
	}
	return s, err
}

func has(s string, words ...string) error {
	for _, w := range words {
		if !strings.Contains(s, w) {
			return fmt.Errorf("no %q in %q", w, s)
		}
	}
	return nil
}

func main() {
	flag.Parse()
	drive = flag.Arg(0)
	if drive == "side" {
		if err := goSide(flag.Args()[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	var err error
	if dir, err = os.MkdirTemp("", "quic"); err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	if err = makeCert(); err != nil {
		panic(err)
	}
	sizes := []int{0, 1, 5000, 300000, 3000000}
	os.Mkdir(filepath.Join(dir, "docs"), 0o700)
	for _, n := range sizes {
		os.WriteFile(filepath.Join(dir, "docs", strconv.Itoa(n)), pattern(0, n), 0o600)
	}
	if flag.Arg(1) == "bench" {
		if err = bench(*loss, flag.Arg(2)); err != nil {
			fmt.Println(err)
			os.RemoveAll(dir)
			os.Exit(1)
		}
		return
	}
	echo := func(l load) []string {
		return []string{fmt.Sprintf("streams=%d", l.streams), fmt.Sprintf("size=%d", l.size), fmt.Sprintf("uni=%d", l.uni), fmt.Sprintf("datagrams=%d", l.datagrams), fmt.Sprintf("least=%d", l.least)}
	}
	conf := &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 10 * time.Second}
	small, wide, big := load{1, 1000, 1, 10, 100}, load{300, 20000, 20, 0, 0}, load{4, 5000000, 2, 200, 80}
	// Nothing resends a datagram, and several share a packet, so that one loss takes a group: about 177 of 200 are to be
	// expected through these faults, give or take a lot.
	some := load{4, 400000, 2, 200, 60}
	calm := load{1, 1000, 1, 0, 0}
	lossy := faults{loss: 0.05, reorder: 0.1, repeat: 0.02, delay: 5 * time.Millisecond}
	noisy := faults{loss: 0.01, damage: 0.05, delay: 2 * time.Millisecond}
	var cases []testCase
	add := func(name string, run func() (string, error)) { cases = append(cases, testCase{name, run}) }

	theirServer := func(name string, retry bool, f *faults, l load, extra ...string) {
		add("quic-go server, "+name, func() (string, error) {
			port, stop, err := goServer(retry, conf)
			if err != nil {
				return "", err
			}
			defer stop()
			if f != nil {
				p, end := proxy(port, *f)
				defer end()
				port = p
			}
			s, err := clean(ourClient(port, append(echo(l), extra...)...))
			if err != nil {
				return s, err
			}
			for _, e := range extra {
				switch e {
				case "migrate=1":
					err = has(s, "moved true")
				case "turn=1":
					if strings.Contains(s, "turns 0") {
						err = errors.New("no key update: " + s)
					}
				}
			}
			return s, err
		})
	}
	theirServer("small", false, nil, small)
	theirServer("an empty stream", false, nil, load{3, 0, 0, 0, 0})
	theirServer("many streams", false, nil, wide)
	theirServer("big streams", false, nil, big)
	theirServer("Retry", true, nil, small)
	theirServer("X25519 only", false, nil, small, "small=1")
	theirServer("key update", false, nil, big, "turn=1")
	theirServer("migration", false, nil, big, "migrate=1")
	theirServer("small, loss 5% and reordering", false, &lossy, calm)
	theirServer("Retry, loss 5% and reordering", true, &lossy, calm)
	theirServer("many streams, loss 5% and reordering", false, &lossy, wide)
	theirServer("big streams, loss 5% and reordering", false, &lossy, some)
	theirServer("key update, loss 5% and reordering", false, &lossy, some, "turn=1")
	theirServer("damaged datagrams", false, &noisy, some)
	theirServer("address change", false, &faults{rebind: 400}, big)

	theirClient := func(name string, f *faults, l load, migrate bool, args ...string) {
		add("quic-go client, "+name, func() (string, error) {
			port, wait, err := ourServer(append([]string{"guests=1", "seconds=45"}, args...)...)
			if err != nil {
				return "", err
			}
			if f != nil {
				p, end := proxy(port, *f)
				defer end()
				port = p
			}
			if err = goClient(port, l, migrate); err != nil {
				return "", err
			}
			s := wait()
			if (migrate || f != nil && f.rebind > 0) && strings.Contains(s, "moves 0") {
				return s, errors.New("the server saw no move: " + s)
			}
			if len(args) > 0 && args[0] == "turn=1" && strings.Contains(s, "turns 0") {
				return s, errors.New("no key update: " + s)
			}
			return clean(s, nil)
		})
	}
	theirClient("small", nil, small, false)
	theirClient("an empty stream", nil, load{3, 0, 0, 0, 0}, false)
	theirClient("many streams", nil, wide, false)
	theirClient("big streams", nil, big, false)
	theirClient("Retry", nil, small, false, "retry=1")
	theirClient("key update", nil, big, false, "turn=1")
	theirClient("migration", nil, big, true)
	theirClient("small, loss 5% and reordering", &lossy, calm, false)
	theirClient("Retry, loss 5% and reordering", &lossy, calm, false, "retry=1")
	theirClient("many streams, loss 5% and reordering", &lossy, wide, false)
	theirClient("big streams, loss 5% and reordering", &lossy, some, false)
	theirClient("key update, loss 5% and reordering", &lossy, some, false, "turn=1")
	theirClient("damaged datagrams", &noisy, some, false)
	// The server asks the new address again after 100 ms if the first question is lost, so this has to last longer.
	theirClient("address change", &faults{rebind: 400}, load{4, 20000000, 2, 200, 80}, false)

	if *peers != "" {
		pages := func(n int) string {
			var g []string
			for i := range n {
				g = append(g, "/"+strconv.Itoa(sizes[i%len(sizes)]))
			}
			return "get=" + strings.Join(g, ",")
		}
		ng := func(name string, f *faults, extra []string, args ...string) {
			add("ngtcp2 server, "+name, func() (string, error) {
				port, stop, err := ngServer(args...)
				if err != nil {
					return "", err
				}
				defer stop()
				if f != nil {
					p, end := proxy(port, *f)
					defer end()
					port = p
				}
				s, err := clean(ourClient(port, append([]string{"alpn=hq-interop", pages(12)}, extra...)...))
				if err == nil && len(extra) > 0 && extra[0] == "migrate=1" {
					err = has(s, "moved true")
				}
				return s, err
			})
		}
		ng("pages", nil, nil)
		ng("Retry", nil, nil, "--validate-addr")
		ng("AES-256", nil, nil, "--ciphers=TLS_AES_256_GCM_SHA384")
		ng("ChaCha20", nil, nil, "--ciphers=TLS_CHACHA20_POLY1305_SHA256")
		ng("key update", nil, []string{"turn=1"})
		ng("key update with AES-256", nil, []string{"turn=1"}, "--ciphers=TLS_AES_256_GCM_SHA384")
		ng("key update with ChaCha20", nil, []string{"turn=1"}, "--ciphers=TLS_CHACHA20_POLY1305_SHA256")
		ng("migration", nil, []string{"migrate=1"})
		ng("loss 5% and reordering", &lossy, nil)
		ng("Retry, loss 5% and reordering", &lossy, nil, "--validate-addr")
		ng("damaged datagrams", &noisy, nil)
		ng("address change", &faults{rebind: 200}, nil)
		nc := func(name string, f *faults, serve []string, args ...string) {
			add("ngtcp2 client, "+name, func() (string, error) {
				port, wait, err := ourServer(append([]string{"alpn=hq-interop", "guests=1", "seconds=40"}, serve...)...)
				if err != nil {
					return "", err
				}
				if f != nil {
					p, end := proxy(port, *f)
					defer end()
					port = p
				}
				if err = ngClient(port, sizes, args...); err != nil {
					return "", err
				}
				s := wait()
				if strings.Contains(name, "change") && strings.Contains(s, "moves 0") || strings.Contains(name, "migration") && strings.Contains(s, "moves 0") {
					return s, errors.New("the server saw no move: " + s)
				}
				if strings.Contains(name, "key update") && strings.Contains(s, "turns 0") {
					return s, errors.New("no key update: " + s)
				}
				return clean(s, nil)
			})
		}
		nc("pages", nil, nil)
		nc("Retry", nil, []string{"retry=1"})
		nc("AES-256", nil, nil, "--ciphers=TLS_AES_256_GCM_SHA384")
		nc("ChaCha20", nil, nil, "--ciphers=TLS_CHACHA20_POLY1305_SHA256")
		nc("its key update", nil, nil, "--key-update=2ms", "--delay-stream=20ms")
		nc("its migration", nil, nil, "--change-local-addr=3ms", "--delay-stream=20ms")
		nc("its address change", nil, nil, "--change-local-addr=3ms", "--nat-rebinding", "--delay-stream=20ms")
		nc("version negotiation", nil, nil, "--version=0x1a2a3a4a", "--preferred-versions=v1", "--available-versions=v1")
		nc("loss 5% and reordering", &lossy, nil)
		nc("Retry, loss 5% and reordering", &lossy, []string{"retry=1"})
		nc("damaged datagrams", &noisy, nil)
	}
	add("stateless answers", stateless)

	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 3)
	bad, ran := 0, 0
	for _, c := range cases {
		if !strings.Contains(c.name, *only) {
			continue
		}
		ran++
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			start := time.Now()
			s, err := c.run()
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				bad++
				fmt.Printf("FAIL %s: %v\n", c.name, err)
			} else if *verbose {
				fmt.Printf("ok   %s, %d ms: %s\n", c.name, time.Since(start).Milliseconds(), s)
			} else {
				fmt.Printf("ok   %s\n", c.name)
			}
		})
	}
	wg.Wait()
	fmt.Printf("%d cases, %d bad\n", ran, bad)
	if bad > 0 || ran == 0 {
		os.RemoveAll(dir)
		os.Exit(1)
	}
}

// stateless checks what the server says to strangers: version negotiation, a reset for an unknown connection, silence.
func stateless() (string, error) {
	port, _, err := ourServer("seconds=5")
	if err != nil {
		return "", err
	}
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return "", err
	}
	defer c.Close()
	ask := func(b []byte) []byte {
		c.Write(b)
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		in := make([]byte, 2000)
		n, _ := c.Read(in)
		return in[:n]
	}
	other := make([]byte, 1200)
	copy(other, []byte{0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8, 1, 2, 3, 4, 5, 6, 7, 8, 4, 9, 9, 9, 9})
	got := ask(other)
	if len(got) != 23 || got[0]&0x80 == 0 || !bytes.Equal(got[1:], []byte{0, 0, 0, 0, 4, 9, 9, 9, 9, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 1}) {
		return "", fmt.Errorf("version negotiation: %x", got)
	}
	if got = ask(other[:1199]); len(got) != 0 {
		return "", errors.New("answered a short datagram")
	}
	short := append([]byte{0x40}, bytes.Repeat([]byte{7}, 60)...)
	a, b := ask(short), ask(short)
	if len(a) < 21 || len(a) >= len(short) || a[0]&0xc0 != 0x40 || !bytes.Equal(a[len(a)-16:], b[len(b)-16:]) || bytes.Equal(a[:16], b[:16]) {
		return "", fmt.Errorf("stateless reset: %x, %x", a, b)
	}
	for range 2000 {
		junk := make([]byte, 1+time.Now().Nanosecond()%1400)
		crand.Read(junk)
		c.Write(junk)
	}
	if err := goClient(port, load{1, 1000, 0, 0, 0}, false); err != nil {
		return "", fmt.Errorf("after junk: %w", err)
	}
	return "", nil
}
