package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// webServer starts our server program. The function waits for its end, or kills it, and gives its last lines.
func webServer(args ...string) (int, func(kill bool) string) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(err)
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	cmd := exec.Command(webBin, append([]string{"server", fmt.Sprint(port), certFile, keyFile}, args...)...)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	check(err)
	check(cmd.Start())
	r := bufio.NewReader(out)
	if line, err := r.ReadString('\n'); err != nil || line != "ready\n" {
		panic("the server says " + line)
	}
	return port, func(kill bool) string {
		if kill {
			cmd.Process.Kill()
		}
		t := time.AfterFunc(40*time.Second, func() { cmd.Process.Kill() })
		defer t.Stop()
		b, _ := io.ReadAll(r)
		cmd.Wait()
		return strings.TrimSpace(string(b))
	}
}

func webClient(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, webBin, append(args, "roots="+rootFile, "seconds=80")...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return s, fmt.Errorf("%w: %.500s", err, s)
	}
	return s, nil
}

// relay passes datagrams on for one client and counts the bytes from the server.
func relay(port int, count *atomic.Int64) (int, func()) {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(err)
	back, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	check(err)
	client := make(chan *net.UDPAddr, 1)
	go func() {
		b := make([]byte, 65536)
		for first := true; ; first = false {
			n, from, err := front.ReadFromUDP(b)
			if err != nil {
				return
			}
			if first {
				client <- from
			}
			back.Write(b[:n])
		}
	}()
	go func() {
		b := make([]byte, 65536)
		to := <-client
		for {
			n, err := back.Read(b)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			count.Add(int64(n))
			front.WriteToUDP(b[:n], to)
		}
	}()
	return front.LocalAddr().(*net.UDPAddr).Port, func() { front.Close(); back.Close() }
}

func through(port int, f *faults) (int, func()) {
	if f == nil {
		return port, func() {}
	}
	return proxy(port, *f)
}

// webTests has our QUIC and HTTP/3 together on one side, and another implementation of both on the other.
func webTests(dir, peers string) []test {
	loss := &faults{loss: 0.05, reorder: 0.1, repeat: 0.02, delay: 3 * time.Millisecond}
	var tests []test
	add := func(name string, run func() error) { tests = append(tests, test{name, run}) }
	server := func(f *faults, run func(addr string) error) func() error {
		return func() error {
			port, stop := webServer("seconds=90")
			defer stop(true)
			p, end := through(port, f)
			defer end()
			return run(fmt.Sprintf("localhost:%d", p))
		}
	}
	client := func(f *faults, run func(url string) error) func() error {
		return func() error {
			srv, port := startServer(goMux())
			defer srv.Close()
			p, end := through(port, f)
			defer end()
			return run(fmt.Sprintf("https://localhost:%d", p))
		}
	}
	echo := func(url string) error {
		s, err := webClient("get", url+"/big", url+"/none", url+"/0", url+"/1", url+"/70000", url+"/hints")
		if err != nil {
			return err
		}
		if err = want("answers", s[:strings.Index(s, "ok ")], strings.ReplaceAll("200 3145728 U/big\n404 19 U/none\n200 0 U/0\n200 1 U/1\n200 70000 U/70000\n204 0 U/hints\n", "U", url)); err != nil {
			// They come in any order.
			for _, x := range []string{"200 3145728 ", "404 19 ", "200 0 ", "200 1 ", "200 70000 ", "204 0 "} {
				if !strings.Contains(s, x) {
					return err
				}
			}
		}
		if _, err = webClient("get", url+"/big", "check=1", "n=3"); err != nil {
			return err
		}
		if _, err = webClient("get", url+"/echo", "body=3000000", "n=4", "trailer=sum", "quiet=1"); err != nil {
			return err
		}
		if _, err = webClient("get", url+"/echo", "body=0", "n=3"); err != nil {
			return err
		}
		// More at once than the server allows.
		s, err = webClient("get", url+"/echo", "body=2000", "n=3000", "parallel=1500", "quiet=1")
		if err != nil {
			return err
		}
		if !strings.Contains(s, "requests 3000 bytes 6000000") {
			return errors.New(s)
		}
		return nil
	}
	// A client that takes 1 MB/s from a stream of 100 MB must not make the server send the rest.
	slow := func(url string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		exec.CommandContext(ctx, webBin, "get", url+"/100000000", "slow=1000000", "roots="+rootFile).Run()
		return nil
	}
	curls := func(reuse bool) func(string) error {
		return func(addr string) error { return curlSuite(addr, "h3web", reuse) }
	}
	suite := func(addr string) error { return goSuite(addr, nil) }
	add("our QUIC: quic-go client, our server", server(nil, suite))
	add("our QUIC: quic-go client, our server, 5% loss", server(loss, suite))
	add("our QUIC: curl, our server", server(nil, curls(true)))
	add("our QUIC: curl, our server, 5% loss", server(loss, curls(false)))
	add("our QUIC: our client, quic-go server", client(nil, echo))
	add("our QUIC: our client, quic-go server, 5% loss", client(loss, echo))
	add("our QUIC: our client, a slow reader", func() error {
		srv, port := startServer(goMux())
		defer srv.Close()
		var passed atomic.Int64
		p, end := relay(port, &passed)
		defer end()
		if err := slow(fmt.Sprintf("https://localhost:%d", p)); err != nil {
			return err
		}
		if n := passed.Load(); n < 5e6 || n > 40e6 {
			return fmt.Errorf("%d bytes were sent to a client that took 4 MB", n)
		}
		return nil
	})
	wt := func(f *faults) func() error {
		return func() error {
			port, stop, ended := startSessions()
			defer stop()
			p, end := through(port, f)
			defer end()
			if _, err := webClient("wt", fmt.Sprintf("https://localhost:%d/wt", p), "streams=40", "size=200000", "datagrams=50", "code=4321"); err != nil {
				return err
			}
			return wtEnd(ended, 4321, "done")
		}
	}
	add("our QUIC: webtransport-go client, our server", func() error {
		// Two connections: one is refused.
		port, last := webServer("guests=2", "seconds=60")
		return wtSuite(fmt.Sprintf("localhost:%d", port), func() string {
			// The program ends when the connections do.
			s := last(false)
			_, s, _ = strings.Cut(s, "session ended ")
			s, _, _ = strings.Cut(s, "\n")
			return s
		})
	})
	add("our QUIC: our client, webtransport-go server", wt(nil))
	add("our QUIC: our client, webtransport-go server, 5% loss", wt(loss))
	add("ngtcp2 client, our server", server(nil, func(addr string) error { return ngClient(dir, peers, addr) }))
	add("ngtcp2 client, our server, 5% loss", server(loss, func(addr string) error { return ngClient(dir, peers, addr) }))
	ng := func(f *faults) func() error {
		return func() error {
			port, stop, err := ngServer(dir, peers)
			if err != nil {
				return err
			}
			defer stop()
			p, end := through(port, f)
			defer end()
			url := fmt.Sprintf("https://localhost:%d", p)
			for _, n := range []string{"0", "1", "5000", "3000000"} {
				s, err := webClient("get", url+"/page-"+n, "check=1", "n=3")
				if err != nil {
					return err
				}
				if strings.Count(s, "200 "+n+" ") != 3 {
					return errors.New(s)
				}
			}
			s, err := webClient("get", url+"/page-5000", "check=1", "n=1000", "quiet=1")
			if err == nil && !strings.Contains(s, "requests 1000 bytes 5000000") {
				err = errors.New(s)
			}
			return err
		}
	}
	add("our client, ngtcp2 server", ng(nil))
	add("our client, ngtcp2 server, 5% loss", ng(loss))
	add("our client, our server", server(nil, func(addr string) error {
		url := "https://" + addr
		if _, err := webClient("get", url+"/echo", "body=3000000", "n=4", "trailer=sum", "quiet=1"); err != nil {
			return err
		}
		_, err := webClient("wt", url+"/wt", "streams=100", "size=50000", "least=20")
		if err != nil && !strings.Contains(err.Error(), "heard 'welcome'") {
			return err
		}
		return nil
	}))
	return tests
}

var sizes = []string{"0", "1", "5000", "300000", "3000000"}

func ngClient(dir, peers, addr string) error {
	got, err := os.MkdirTemp(dir, "got")
	check(err)
	host, port, _ := net.SplitHostPort(addr)
	args := []string{"-q", "--exit-on-all-streams-close", "--download=" + got, "--sni=" + host, "127.0.0.1", port}
	for _, n := range sizes {
		args = append(args, "https://"+addr+"/"+n)
	}
	run := func(args []string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, filepath.Join(peers, "osslclient"), args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %.600s", err, out)
		}
		return nil
	}
	if err = run(args); err != nil {
		return err
	}
	for _, n := range sizes {
		b, err := os.ReadFile(filepath.Join(got, n))
		if err != nil {
			return err
		}
		if !bytes.Equal(b, pattern(int(num(n)))) {
			return fmt.Errorf("page %s differs, %d bytes", n, len(b))
		}
	}
	// Many requests, then a body.
	if err = run([]string{"-q", "--exit-on-all-streams-close", "-n", "500", "--sni=" + host, "127.0.0.1", port, "https://" + addr + "/5000"}); err != nil {
		return err
	}
	file := filepath.Join(got, "300000")
	back := filepath.Join(got, "back")
	os.Mkdir(back, 0o700)
	if err = run([]string{"-q", "--exit-on-all-streams-close", "-d", file, "--download=" + back, "--sni=" + host, "127.0.0.1", port, "https://" + addr + "/echo"}); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(back, "echo"))
	return errors.Join(err, want("echo to ngtcp2", bytes.Equal(b, pattern(300000)), true))
}

func ngServer(dir, peers string) (int, func(), error) {
	docs := filepath.Join(dir, "docs")
	os.MkdirAll(docs, 0o700)
	// A bare number would give generated bytes instead of the file.
	for _, n := range sizes {
		check(os.WriteFile(filepath.Join(docs, "page-"+n), pattern(int(num(n))), 0o600))
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(err)
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	cmd := exec.Command(filepath.Join(peers, "osslserver"), "-q", "--htdocs="+docs, "127.0.0.1", fmt.Sprint(port), keyFile, certFile)
	if err := cmd.Start(); err != nil {
		return 0, nil, err
	}
	time.Sleep(300 * time.Millisecond)
	return port, func() { cmd.Process.Kill(); cmd.Wait() }, nil
}
