// The package under test against quic-go/http3, webtransport-go and curl. QUIC itself is quic-go's on both sides: the
// package has no transport of its own.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

var driveBin, webBin string

func quicConf() *quic.Config {
	return &quic.Config{EnableDatagrams: true, EnableStreamResetPartialDelivery: true, MaxIncomingStreams: 1000, MaxIncomingUniStreams: 1000, MaxIdleTimeout: 20 * time.Second}
}

// Files with a root certificate, and a certificate and key for localhost.
var rootFile, certFile, keyFile string

func makeCerts(dir string) {
	write := func(name, kind string, der []byte) string {
		p := filepath.Join(dir, name)
		check(os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600))
		return p
	}
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &ca.PublicKey, ca)
	check(err)
	rootFile = write("root.pem", "CERTIFICATE", der)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err = x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, ca)
	check(err)
	certFile = write("cert.pem", "CERTIFICATE", der)
	der, err = x509.MarshalPKCS8PrivateKey(key)
	check(err)
	keyFile = write("key.pem", "PRIVATE KEY", der)
}

func serverTLS() *tls.Config {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	check(err)
	return &tls.Config{Certificates: []tls.Certificate{c}, NextProtos: []string{"h3"}}
}

func clientTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func want(what string, got, exp any) error {
	if fmt.Sprint(got) != fmt.Sprint(exp) {
		return fmt.Errorf("%s: got %.200q, want %.200q", what, fmt.Sprint(got), fmt.Sprint(exp))
	}
	return nil
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i * i >> 7)
	}
	return b
}

const big1 = 3 << 20

// ---- our server ----

// serve listens and gives every connection to a drive.
func serve(wt bool, on func(l *link, ev []string)) (string, chan *link) {
	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS(), quicConf())
	check(err)
	links := make(chan *link, 16)
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			l, err := newLink(c, true, wt, on)
			check(err)
			links <- l
		}
	}()
	return fmt.Sprintf("localhost:%d", ln.Addr().(*net.UDPAddr).Port), links
}

func site() func(l *link, ev []string) {
	paths := sync.Map{}
	key := func(l *link, id string) string { return fmt.Sprintf("%p %s", l, id) }
	return func(l *link, ev []string) {
		switch ev[0] {
		case "headers":
			if ev[2] == "trailers" {
				l.run("trailers " + ev[1] + " " + pack("x-echo", get(unpack(ev[3]), "x-sum")))
				paths.Delete(key(l, ev[1]))
				return
			}
			f := unpack(ev[3])
			path := get(f, ":path")
			ok := func(fin string, more ...string) {
				l.run("respond " + ev[1] + " " + fin + " " + pack(append([]string{":status", "200", "server", "h3drive"}, more...)...))
			}
			switch path {
			case "/echo", "/datagram", "/trailers":
				paths.Store(key(l, ev[1]), path)
				ok("0")
			case "/big":
				ok("0", "content-length", fmt.Sprint(big1))
				l.run("send " + ev[1] + " 1 " + hx(pattern(big1)))
			case "/head":
				ok("1", "content-length", "12345")
			case "/hints":
				l.run("respond " + ev[1] + " 0 " + pack(":status", "103", "link", "</a.css>"))
				ok("1")
			case "/dump":
				ok("0")
				l.run("send " + ev[1] + " 1 " + hx([]byte(dump(f))))
			case "/reset":
				ok("0")
				l.run("cancel " + ev[1] + " 268")
			default:
				l.run("respond " + ev[1] + " 1 " + pack(":status", "404"))
			}
		case "data":
			if _, ok := paths.Load(key(l, ev[1])); ok {
				l.run("send " + ev[1] + " 0 " + ev[2])
			}
		case "got_datagram":
			l.run("send_datagram " + ev[1] + " " + ev[2])
		case "end":
			if _, ok := paths.LoadAndDelete(key(l, ev[1])); ok {
				l.run("send " + ev[1] + " 1 -")
			}
		}
	}
}

func fetch(rt http.RoundTripper, method, url string, body io.Reader, more ...string) (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, nil, err
	}
	for i := 0; i < len(more); i += 2 {
		r.Header.Add(more[i], more[i+1])
	}
	res, err := rt.RoundTrip(r)
	if err != nil {
		return nil, nil, err
	}
	b, err := io.ReadAll(res.Body)
	return res, b, err
}

func goClient() error {
	addr, links := serve(false, site())
	return goSuite(addr, links)
}

// goSuite uses a server with everything there is. links is nil when the server is a program of its own.
func goSuite(addr string, links chan *link) error {
	tr := &http3.Transport{TLSClientConfig: clientTLS(), QUICConfig: quicConf(), EnableDatagrams: true, DisableCompression: true}
	defer tr.Close()
	base := "https://" + addr
	long := strings.Repeat("x~é", 700)
	_, b, err := fetch(tr, "GET", base+"/dump", nil, "x-one", "1", "x-one", "2", "x-long", long, "cookie", "a=b")
	if err != nil {
		return err
	}
	for _, s := range []string{":method: GET", ":path: /dump", ":scheme: https", ":authority: " + addr, "x-one: 1", "x-one: 2", "x-long: " + long, "cookie: a=b"} {
		if !strings.Contains("\n"+string(b)+"\n", "\n"+s+"\n") {
			return fmt.Errorf("the server did not see %.60q in %.400q", s, b)
		}
	}
	var l *link
	if links != nil {
		l = <-links
	}
	res, b, err := fetch(tr, "GET", base+"/big", nil)
	if err = errors.Join(err, want("big body", bytes.Equal(b, pattern(big1)), true)); err != nil {
		return err
	}
	if err = want("length", res.ContentLength, big1); err != nil {
		return err
	}
	_, b, err = fetch(tr, "POST", base+"/echo", bytes.NewReader(pattern(big1)))
	if err = errors.Join(err, want("echo", bytes.Equal(b, pattern(big1)), true)); err != nil {
		return err
	}
	res, b, err = fetch(tr, "HEAD", base+"/head", nil)
	if err != nil {
		return err
	}
	if err = want("HEAD", fmt.Sprint(res.StatusCode, res.ContentLength, len(b)), "200 12345 0"); err != nil {
		return err
	}
	res, _, err = fetch(tr, "GET", base+"/none", nil)
	if err != nil || res.StatusCode != 404 {
		return fmt.Errorf("404: %v %v", res, err)
	}
	// Trailers both ways.
	r, _ := http.NewRequest("POST", base+"/trailers", struct{ io.Reader }{strings.NewReader("body")})
	r.Trailer = http.Header{"X-Sum": {"abc"}}
	res, err = tr.RoundTrip(r)
	if err != nil {
		return err
	}
	b, err = io.ReadAll(res.Body)
	if err = errors.Join(err, want("trailers", string(b)+res.Trailer.Get("X-Echo"), "bodyabc")); err != nil {
		return err
	}
	// Interim responses.
	var hint string
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
		hint = fmt.Sprint(code, h.Get("Link"))
		return nil
	}})
	r, _ = http.NewRequestWithContext(ctx, "GET", base+"/hints", nil)
	if res, err = tr.RoundTrip(r); err != nil {
		return err
	}
	res.Body.Close()
	if err = want("interim", hint, "103</a.css>"); err != nil {
		return err
	}
	if _, _, err = fetch(tr, "GET", base+"/reset", nil); err == nil || !strings.Contains(err.Error(), "H3_REQUEST_CANCELLED") {
		return fmt.Errorf("reset: %v", err)
	}
	// A client that loses interest in the middle.
	r, _ = http.NewRequest("GET", base+"/big", nil)
	if res, err = tr.RoundTrip(r); err != nil {
		return err
	}
	io.ReadFull(res.Body, make([]byte, 10))
	res.Body.Close()
	// Many at once.
	errs := make(chan error)
	for i := range 200 {
		go func() {
			body := pattern(100 * i)
			_, b, err := fetch(tr, "POST", base+"/echo", bytes.NewReader(body), "x-number", fmt.Sprint(i))
			errs <- errors.Join(err, want("parallel echo", bytes.Equal(b, body), true))
		}()
	}
	for range 200 {
		err = errors.Join(err, <-errs)
	}
	if err != nil {
		return err
	}
	if err = datagrams(addr, links); err != nil {
		return err
	}
	if links == nil {
		// After this the server takes no more on the connection, and quic-go has to open another.
		for i, path := range []string{"/goaway", "/hints", "/hints"} {
			_, _, err = fetch(tr, "GET", base+path, nil)
			if err != nil && i == 1 && (strings.Contains(err.Error(), "H3_NO_ERROR (local)") || strings.Contains(err.Error(), "H3_REQUEST_REJECTED (remote)")) {
				// GOAWAY came late, after this request went out: quic-go gives it up, or the server refuses it. The next
				// one has to work.
				continue
			}
			if err != nil {
				return fmt.Errorf("around GOAWAY: %w", err)
			}
		}
		return nil
	}
	// Nothing is left behind, and a closing server takes no more requests.
	for range 50 {
		s, err := l.call("active")
		if err != nil {
			return err
		}
		if s == "0" {
			if _, err = l.call("shutdown"); err != nil {
				return err
			}
			time.Sleep(50 * time.Millisecond)
			if _, _, err = fetch(tr, "GET", base+"/hints", nil); err != nil {
				return fmt.Errorf("after GOAWAY: %w", err)
			}
			select {
			case <-links:
				return nil
			case <-time.After(5 * time.Second):
				return errors.New("the client did not move to a new connection after GOAWAY")
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("streams are left after all requests")
}

func datagrams(addr string, links chan *link) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, addr, clientTLS(), quicConf())
	if err != nil {
		return err
	}
	defer qc.CloseWithError(0x100, "")
	if links != nil {
		<-links
	}
	cc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
	select {
	case <-cc.ReceivedSettings():
	case <-ctx.Done():
		return errors.New("no settings")
	}
	if s := cc.Settings(); !s.EnableDatagrams || !s.EnableExtendedConnect {
		return fmt.Errorf("settings: %+v", s)
	}
	s, err := cc.OpenRequestStream(ctx)
	if err != nil {
		return err
	}
	r, _ := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+addr+"/datagram", nil)
	r.Proto = "connect-udp"
	if err = s.SendRequestHeader(r); err != nil {
		return err
	}
	res, err := s.ReadResponse()
	if err != nil {
		return err
	}
	if err = want("extended CONNECT", res.StatusCode, 200); err != nil {
		return err
	}
	// Datagrams may be lost.
	var b []byte
	for range 20 {
		if err = s.SendDatagram([]byte("ping")); err != nil {
			return err
		}
		short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
		b, err = s.ReceiveDatagram(short)
		stop()
		if err == nil {
			break
		}
	}
	if err = errors.Join(err, want("datagram", string(b), "ping")); err != nil {
		return err
	}
	if _, err = s.Write([]byte("tunnel")); err != nil {
		return err
	}
	b = make([]byte, 6)
	_, err = io.ReadFull(s, b)
	return errors.Join(err, want("tunnel", string(b), "tunnel"))
}

func curl() error {
	addr, _ := serve(false, site())
	return curlSuite(addr, "h3drive")
}

// curlForgot tells from curl's own log whether it asked twice without ever sending its control stream. curl 8.14 on
// OpenSSL 3.5's QUIC does that now and then, with loss on one connection in eight, to quic-go as well. Its QPACK streams are
// missing too, so its second request refers to a table that nobody else has: no server can answer.
func curlForgot(logs string) bool {
	files, _ := filepath.Glob(filepath.Join(logs, "*"))
	for _, f := range files {
		text, _ := os.ReadFile(f)
		control, second := false, false
		for _, line := range strings.Split(string(text), "\n") {
			if strings.Contains(line, "packet_sent") {
				control = control || strings.Contains(line, `"stream_id":2,`) || strings.Contains(line, `"stream_id":2}`)
				second = second || strings.Contains(line, `"stream_id":4,`) || strings.Contains(line, `"stream_id":4}`)
			}
		}
		if second && !control {
			return true
		}
	}
	return false
}

// curlSuite asks with curl, two requests on one connection first.
func curlSuite(addr, name string) error {
	f, err := os.CreateTemp("", "h3")
	check(err)
	defer os.Remove(f.Name())
	f.Write(pattern(big1))
	f.Close()
	run := func(args ...string) ([]byte, error) {
		c := exec.Command("curl", append([]string{"-sSk", "--http3-only", "--max-time", "20", "--noproxy", "*"}, args...)...)
		c.Stderr = os.Stderr
		return c.Output()
	}
	var b []byte
	for range 6 {
		logs, e := os.MkdirTemp("", "h3")
		check(e)
		defer os.RemoveAll(logs)
		os.Setenv("QLOGDIR", logs)
		b, err = run("https://"+addr+"/big", "https://"+addr+"/big")
		os.Unsetenv("QLOGDIR")
		if err == nil || !curlForgot(logs) {
			break
		}
	}
	if err = errors.Join(err, want("curl GET", bytes.Equal(b, append(pattern(big1), pattern(big1)...)), true)); err != nil {
		return err
	}
	b, err = run("--data-binary", "@"+f.Name(), "https://"+addr+"/echo")
	if err = errors.Join(err, want("curl POST", bytes.Equal(b, pattern(big1)), true)); err != nil {
		return err
	}
	b, err = run("-o", "/dev/null", "-w", "%{http_version} %{http_code} %header{server}", "-I", "https://"+addr+"/head")
	return errors.Join(err, want("curl HEAD", string(b), "3 200 "+name))
}

// ---- our client ----

type message struct {
	status, trailer, interim string
	fields                   []field
	body                     []byte
	reset                    string
	done                     bool
}

// client is a drive as an HTTP client that gathers whole responses.
type client struct {
	*link
	mu    sync.Mutex
	cond  *sync.Cond
	got   map[string]*message
	ready bool
	log   []string
}

func dialClient(addr string, wt bool) (*client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, addr, clientTLS(), quicConf())
	if err != nil {
		return nil, err
	}
	c := &client{got: map[string]*message{}}
	c.cond = sync.NewCond(&c.mu)
	c.link, err = newLink(qc, false, wt, func(l *link, ev []string) {
		c.mu.Lock()
		defer c.mu.Unlock()
		defer c.cond.Broadcast()
		if ev[0] == "settings" {
			c.ready = true
			return
		}
		if len(ev) < 2 {
			return
		}
		m := c.got[ev[1]]
		if m == nil {
			m = &message{}
			c.got[ev[1]] = m
		}
		switch ev[0] {
		case "headers":
			f := unpack(ev[3])
			switch ev[2] {
			case "interim":
				m.interim = get(f, ":status") + get(f, "link")
			case "trailers":
				m.trailer = dump(f)
			default:
				m.status, m.fields = get(f, ":status"), f
			}
		case "data":
			m.body = append(m.body, unhx(ev[2])...)
		case "end":
			m.done = true
		case "was_reset":
			m.reset, m.done = ev[2], true
		default:
			if ev[0] == "got_datagram" || ev[0] == "session_ended" {
				ev[len(ev)-1] = string(unhx(ev[len(ev)-1]))
			}
			c.log = append(c.log, strings.Join(ev, " "))
		}
	})
	if err != nil {
		return nil, err
	}
	return c, c.wait("settings", func() bool { return c.ready })
}

func (c *client) wait(what string, ok func() bool) error {
	t := time.AfterFunc(20*time.Second, c.cond.Broadcast)
	defer t.Stop()
	end := time.Now().Add(20 * time.Second)
	c.mu.Lock()
	defer c.mu.Unlock()
	for !ok() {
		if time.Now().After(end) {
			return fmt.Errorf("no %s; the log is %q", what, c.log)
		}
		c.cond.Wait()
	}
	return nil
}

func (c *client) message(id string) (*message, error) {
	var m *message
	err := c.wait("response on "+id, func() bool { m = c.got[id]; return m != nil && m.done })
	return m, err
}

func (c *client) logged(s string) error {
	return c.wait(s, func() bool {
		for _, x := range c.log {
			if x == s {
				return true
			}
		}
		return false
	})
}

func request(method, addr, path string, more ...string) string {
	return pack(append([]string{":method", method, ":scheme", "https", ":authority", addr, ":path", path}, more...)...)
}

func startServer(h http.Handler) (*http3.Server, int) {
	srv := &http3.Server{Handler: h, EnableDatagrams: true, QUICConfig: quicConf(), TLSConfig: serverTLS()}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	check(err)
	go srv.Serve(pc)
	return srv, pc.LocalAddr().(*net.UDPAddr).Port
}

func goMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/dump", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-long", r.Header.Get("x-long"))
		fmt.Fprint(w, r.Method, r.Host, r.URL.Path, r.Header.Values("x-one"), r.Header.Get("authorization"))
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) { w.Write(pattern(big1)) })
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Echo")
		http.NewResponseController(w).EnableFullDuplex()
		io.Copy(w, r.Body)
		w.Header().Set("X-Echo", r.Trailer.Get("x-sum"))
	})
	mux.HandleFunc("/hints", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</a.css>")
		w.WriteHeader(103)
		w.WriteHeader(204)
	})
	mux.HandleFunc("/abort", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	mux.HandleFunc("/datagram", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		s := w.(http3.HTTPStreamer).HTTPStream()
		for {
			b, err := s.ReceiveDatagram(r.Context())
			if err != nil {
				return
			}
			s.SendDatagram(append(b, []byte(r.Proto)...))
		}
	})
	mux.HandleFunc("/{size}", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.PathValue("size"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("content-length", strconv.Itoa(n))
		w.Write(pattern(n))
	})
	return mux
}

func goServer() error {
	srv, port := startServer(goMux())
	defer srv.Close()
	addr := fmt.Sprintf("localhost:%d", port)
	c, err := dialClient(addr, false)
	if err != nil {
		return err
	}
	long := strings.Repeat("long value é ", 300) + "."
	id, err := c.call("request 1 " + request("GET", addr, "/dump", "x-one", "1", "x-one", "2", "x-long", long, "authorization", "secret"))
	if err != nil {
		return err
	}
	m, err := c.message(id)
	if err != nil {
		return err
	}
	if err = errors.Join(want("dump", m.status+string(m.body), "200GET"+addr+"/dump[1 2]secret"), want("long header", get(m.fields, "x-long"), long)); err != nil {
		return err
	}
	id, err = c.call("request 1 " + request("GET", addr, "/big"))
	if err != nil {
		return err
	}
	if m, err = c.message(id); err != nil {
		return err
	}
	if err = want("big body", m.status+fmt.Sprint(bytes.Equal(m.body, pattern(big1))), "200true"); err != nil {
		return err
	}
	// Echo with a body in parts and trailers, many at once.
	var ids []string
	for i := range 100 {
		if id, err = c.call("request 0 " + request("POST", addr, "/echo", "x-number", fmt.Sprint(i))); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	for part := range 3 {
		for i, id := range ids {
			if _, err = c.call("send " + id + " 0 " + hx(pattern(i*100+part))); err != nil {
				return err
			}
		}
	}
	for i, id := range ids {
		if _, err = c.call("trailers " + id + " " + pack("x-sum", fmt.Sprint("sum", i))); err != nil {
			return err
		}
	}
	for i, id := range ids {
		m, err := c.message(id)
		if err != nil {
			return err
		}
		exp := append(append(pattern(i*100), pattern(i*100+1)...), pattern(i*100+2)...)
		if err = errors.Join(want("echo", bytes.Equal(m.body, exp), true), want("trailers", m.trailer, fmt.Sprint("x-echo: sum", i))); err != nil {
			return err
		}
	}
	for _, x := range [][2]string{{"/hints", "204103</a.css>"}, {"/none", "404"}} {
		if id, err = c.call("request 1 " + request("GET", addr, x[0])); err != nil {
			return err
		}
		if m, err = c.message(id); err != nil {
			return err
		}
		if err = want(x[0], m.status+m.interim, x[1]); err != nil {
			return err
		}
	}
	if id, err = c.call("request 1 " + request("HEAD", addr, "/dump")); err != nil {
		return err
	}
	if m, err = c.message(id); err != nil {
		return err
	}
	if err = want("HEAD", m.status+fmt.Sprint(len(m.body))+m.reset, "2000"); err != nil {
		return err
	}
	if id, err = c.call("request 1 " + request("GET", addr, "/abort")); err != nil {
		return err
	}
	if m, err = c.message(id); err != nil {
		return err
	}
	if err = want("abort", m.reset, "258"); err != nil { // H3_INTERNAL_ERROR
		return err
	}
	if id, err = c.call("request 0 " + pack(":method", "CONNECT", ":protocol", "connect-udp", ":scheme", "https", ":authority", addr, ":path", "/datagram")); err != nil {
		return err
	}
	if err = c.wait("extended CONNECT", func() bool { return c.got[id] != nil && c.got[id].status == "200" }); err != nil {
		return err
	}
	if _, err = c.call("send_datagram " + id + " " + hx([]byte("ping"))); err != nil {
		return err
	}
	if err = c.logged("got_datagram " + id + " pingconnect-udp"); err != nil {
		return err
	}
	if _, err = c.call("cancel " + id + " 268"); err != nil {
		return err
	}
	go srv.Shutdown(context.Background())
	if err = c.wait("GOAWAY", func() bool {
		return strings.HasPrefix(strings.Join(c.log, "\n"), "got") && strings.Contains(strings.Join(c.log, "\n"), "goaway")
	}); err != nil {
		return err
	}
	if _, err = c.call("request 1 " + request("GET", addr, "/dump")); err == nil {
		return errors.New("a request was sent after GOAWAY")
	}
	return nil
}

// ---- WebTransport ----

func wtClient() error {
	ended := make(chan string, 1)
	addr, _ := serve(true, func(l *link, ev []string) {
		switch ev[0] {
		case "headers":
			if get(unpack(ev[3]), ":path") != "/wt" {
				l.run("respond " + ev[1] + " 1 " + pack(":status", "403"))
				return
			}
			l.run("accept_session " + ev[1])
		case "session":
			id, _ := l.run("open_stream " + ev[1] + " 0")
			l.run("send " + id + " 1 " + hx([]byte("welcome")))
		case "data":
			// Streams that the client opened one way are drained; the others are echoed.
			if num(ev[1])%4 == 0 {
				l.run("send " + ev[1] + " 0 " + ev[2])
			}
		case "end":
			if num(ev[1])%4 == 0 {
				l.run("send " + ev[1] + " 1 -")
			}
		case "was_reset":
			if num(ev[1])%4 == 0 {
				l.run("cancel " + ev[1] + " " + ev[2])
			}
		case "got_datagram":
			l.run("send_datagram " + ev[1] + " " + ev[2])
		case "session_ended":
			ended <- ev[2] + " " + string(unhx(ev[3]))
		}
	})
	return wtSuite(addr, func() string {
		select {
		case e := <-ended:
			return e
		case <-time.After(10 * time.Second):
			return "nothing"
		}
	})
}

// wtSuite uses a WebTransport echo; ended tells how the server saw the session end.
func wtSuite(addr string, ended func() string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	t := &webtransport.Transport{TLSClientConfig: clientTLS()}
	defer t.Close()
	if res, _, err := t.Dial(ctx, "https://"+addr+"/no", nil); err == nil || res == nil || res.StatusCode != 403 {
		return fmt.Errorf("a refused session: %v %v", res, err)
	}
	// Dial closes the connection right after the session, and the close message may be lost with it. So here the
	// connection is ours.
	conf := quicConf()
	conf.RequireStreamCreditRelease = true
	qc, err := quic.DialAddr(ctx, addr, clientTLS(), conf)
	if err != nil {
		return err
	}
	defer qc.CloseWithError(0x100, "")
	cc, err := t.NewClientConn(qc)
	if err != nil {
		return err
	}
	_, s, err := cc.Dial(ctx, "https://"+addr+"/wt", nil)
	if err != nil {
		return err
	}
	u, err := s.AcceptUniStream(ctx)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(u)
	if err = errors.Join(err, want("uni stream", string(b), "welcome")); err != nil {
		return err
	}
	errs := make(chan error)
	for i := range 20 {
		go func() {
			st, err := s.OpenStreamSync(ctx)
			if err != nil {
				errs <- err
				return
			}
			go func() { st.Write(pattern(i * 5000)); st.Close() }()
			b, err := io.ReadAll(st)
			errs <- errors.Join(err, want("WebTransport echo", bytes.Equal(b, pattern(i*5000)), true))
		}()
	}
	for range 20 {
		err = errors.Join(err, <-errs)
	}
	if err != nil {
		return err
	}
	st, err := s.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	st.Write([]byte("x"))
	if _, err = io.ReadFull(st, b[:1]); err != nil {
		return err
	}
	st.CancelWrite(77)
	_, err = st.Read(b)
	var se *webtransport.StreamError
	if !errors.As(err, &se) || !se.Remote || se.ErrorCode != 77 {
		return fmt.Errorf("the reset came back as %v", err)
	}
	if err = s.SendDatagram([]byte("dgram")); err != nil {
		return err
	}
	b, err = s.ReceiveDatagram(ctx)
	if err = errors.Join(err, want("datagram", string(b), "dgram")); err != nil {
		return err
	}
	if err = s.CloseWithError(1234, "bye"); err != nil {
		return err
	}
	// The close message needs a moment before the connection may go.
	time.Sleep(200 * time.Millisecond)
	qc.CloseWithError(0x100, "")
	return want("session close", ended(), "1234 bye")
}

// startSessions is an echo with webtransport-go; the channel tells how a session ended.
func startSessions() (int, func(), chan error) {
	mux := http.NewServeMux()
	h3s := &http3.Server{Handler: mux, TLSConfig: serverTLS(), EnableDatagrams: true}
	webtransport.ConfigureHTTP3Server(h3s)
	srv := &webtransport.Server{H3: h3s, CheckOrigin: func(*http.Request) bool { return true }}
	ended := make(chan error, 1)
	mux.HandleFunc("/wt", func(w http.ResponseWriter, r *http.Request) {
		s, err := srv.Upgrade(w, r)
		if err != nil {
			ended <- err
			return
		}
		go func() {
			for {
				st, err := s.AcceptStream(context.Background())
				if err != nil {
					ended <- err
					return
				}
				go func() { io.Copy(st, st); st.Close() }()
			}
		}()
		go func() {
			u, err := s.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			b, _ := io.ReadAll(u)
			out, err := s.OpenUniStream()
			if err != nil {
				return
			}
			out.Write(append([]byte("re: "), b...))
			out.Close()
		}()
		go func() {
			for {
				b, err := s.ReceiveDatagram(context.Background())
				if err != nil {
					return
				}
				s.SendDatagram(b)
			}
		}()
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	check(err)
	go srv.Serve(pc)
	return pc.LocalAddr().(*net.UDPAddr).Port, func() { srv.Close() }, ended
}

func wtEnd(ended chan error, code webtransport.SessionErrorCode, text string) error {
	select {
	case err := <-ended:
		var se *webtransport.SessionError
		if !errors.As(err, &se) || !se.Remote || se.ErrorCode != code || se.Message != text {
			return fmt.Errorf("the session ended with %v", err)
		}
		return nil
	case <-time.After(10 * time.Second):
		return errors.New("the server did not see the session end")
	}
}

func wtServer() error {
	port, stop, ended := startSessions()
	defer stop()
	addr := fmt.Sprintf("localhost:%d", port)
	c, err := dialClient(addr, true)
	if err != nil {
		return err
	}
	no, err := c.call("connect_session " + addr + " /no")
	if err != nil {
		return err
	}
	if m, err := c.message(no); err != nil || m.status != "404" {
		return fmt.Errorf("a refused session: %+v %v", m, err)
	}
	c.call("cancel " + no + " 268")
	ses, err := c.call("connect_session " + addr + " /wt")
	if err != nil {
		return err
	}
	if err = c.logged("session " + ses); err != nil {
		return err
	}
	var ids []string
	for i := range 20 {
		id, err := c.call("open_stream " + ses + " 1")
		if err != nil {
			return err
		}
		if _, err = c.call("send " + id + " 1 " + hx(pattern(i*5000))); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	for i, id := range ids {
		m, err := c.message(id)
		if err = errors.Join(err, want("WebTransport echo", bytes.Equal(m.body, pattern(i*5000)), true)); err != nil {
			return err
		}
	}
	id, err := c.call("open_stream " + ses + " 0")
	if err != nil {
		return err
	}
	c.call("send " + id + " 1 " + hx([]byte("one way")))
	if err = c.wait("a stream from the server", func() bool {
		for _, m := range c.got {
			if m.done && string(m.body) == "re: one way" {
				return true
			}
		}
		return false
	}); err != nil {
		return err
	}
	c.call("send_datagram " + ses + " " + hx([]byte("dgram")))
	if err = c.logged("got_datagram " + ses + " dgram"); err != nil {
		return err
	}
	if _, err = c.call("close_session " + ses + " 4321 done"); err != nil {
		return err
	}
	return wtEnd(ended, 4321, "done")
}

type test struct {
	name string
	run  func() error
}

func main() {
	switch os.Args[1] {
	case "serve":
		certFile, keyFile = os.Args[3], os.Args[4]
		goServe(os.Args[2])
	case "fetch":
		rootFile = os.Args[5]
		n, _ := strconv.Atoi(os.Args[3])
		k, _ := strconv.Atoi(os.Args[4])
		goFetch(os.Args[2], n, k)
		return
	}
	driveBin, webBin = os.Args[1], os.Args[2]
	dir, err := os.MkdirTemp("", "h3")
	check(err)
	defer os.RemoveAll(dir)
	makeCerts(dir)
	if len(os.Args) > 4 && os.Args[4] == "bench" {
		ref := ""
		if len(os.Args) > 5 {
			ref = os.Args[5]
		}
		bench(ref)
		return
	}
	tests := []test{
		{"over quic-go: quic-go client, our server", goClient},
		{"over quic-go: curl, our server", curl},
		{"over quic-go: our client, quic-go server", goServer},
		{"over quic-go: webtransport-go client, our server", wtClient},
		{"over quic-go: our client, webtransport-go server", wtServer},
	}
	failed := false
	for _, t := range append(tests, webTests(dir, os.Args[3])...) {
		// To look into one of them.
		if !strings.Contains(t.name, os.Getenv("ONLY")) {
			continue
		}
		done := make(chan error, 1)
		start := time.Now()
		go func() { done <- t.run() }()
		var err error
		select {
		case err = <-done:
		case <-time.After(100 * time.Second):
			err = errors.New("timed out")
		}
		if err != nil {
			failed = true
			fmt.Printf("FAIL %s: %v\n", t.name, err)
			continue
		}
		fmt.Printf("ok   %s, %.1f s\n", t.name, time.Since(start).Seconds())
	}
	if failed {
		os.RemoveAll(dir)
		os.Exit(1)
	}
}
