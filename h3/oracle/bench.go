package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// goServe is quic-go's server as a program of its own, so that its processor time can be told apart.
func goServe(port string) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:"+port)
	check(err)
	srv := &http3.Server{Handler: goMux(), TLSConfig: serverTLS()}
	fmt.Println("ready")
	check(srv.Serve(pc))
}

// goFetch gets the page n times over one connection.
func goFetch(url string, n, parallel int) {
	pem, err := os.ReadFile(rootFile)
	check(err)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableCompression: true}
	defer tr.Close()
	jobs := make(chan struct{})
	var wg sync.WaitGroup
	for range parallel {
		wg.Go(func() {
			for range jobs {
				req, _ := http.NewRequest("GET", url, nil)
				res, err := tr.RoundTrip(req)
				check(err)
				_, err = io.Copy(io.Discard, res.Body)
				check(err)
				res.Body.Close()
			}
		})
	}
	for range n {
		jobs <- struct{}{}
	}
	close(jobs)
	wg.Wait()
}

type side struct {
	name   string
	server func(port string) []string
	client func(url string, n, parallel int) []string
}

// bench measures requests and bytes between every client and every server over loopback, with the processor time of
// each. ref is a program with the same arguments on top of Blood's own packages, if there is one.
func bench(ref string) {
	self, err := os.Executable()
	check(err)
	sides := []side{
		{"quic-go", func(p string) []string { return []string{self, "serve", p, certFile, keyFile} },
			func(u string, n, k int) []string {
				return []string{self, "fetch", u, fmt.Sprint(n), fmt.Sprint(k), rootFile}
			}},
		{"h3", func(p string) []string { return []string{webBin, "server", p, certFile, keyFile, "seconds=300"} },
			func(u string, n, k int) []string {
				return []string{webBin, "get", u, fmt.Sprintf("n=%d", n), fmt.Sprintf("parallel=%d", k), "quiet=1", "seconds=120", "roots=" + rootFile}
			}},
	}
	if ref != "" {
		sides = append(sides, side{"http.h3 + ngtcp2", func(p string) []string { return []string{ref, "server", p, certFile, keyFile} },
			func(u string, n, k int) []string {
				return []string{ref, "get", u, fmt.Sprint(n), fmt.Sprint(k), rootFile}
			}})
	}
	loads := []struct {
		name        string
		size        int
		n, parallel int
	}{{"small", 100, 400000, 100}, {"big", 50_000_000, 10, 1}}
	for _, l := range loads {
		for _, c := range sides {
			for _, s := range sides {
				// quic-go is there to compare with; the others are only measured against it and themselves.
				if c.name != s.name && c.name != "quic-go" && s.name != "quic-go" {
					continue
				}
				var rates, clients, servers []float64
				var err error
				for range 3 {
					var took, cc, sc time.Duration
					if took, cc, sc, err = once(c, s, l.size, l.n, l.parallel); err != nil {
						break
					}
					unit := float64(l.n)
					if l.name == "big" {
						unit = float64(l.n*l.size) / 1e9
					}
					rates = append(rates, float64(l.n)/took.Seconds())
					clients = append(clients, cc.Seconds()/unit)
					servers = append(servers, sc.Seconds()/unit)
				}
				if err != nil {
					fmt.Printf("%-6s %-17s -> %-17s failed: %v\n", l.name, c.name, s.name, err)
					continue
				}
				r, cc, sc := median(rates), median(clients), median(servers)
				if l.name == "small" {
					fmt.Printf("small  %-17s -> %-17s %7.0f requests/s, processor time of a request: client %5.1f us, server %5.1f us\n", c.name, s.name, r, cc*1e6, sc*1e6)
				} else {
					fmt.Printf("big    %-17s -> %-17s %7.0f MB/s, processor time of a GB: client %5.2f s, server %5.2f s\n", c.name, s.name, r*float64(l.size)/1e6, cc, sc)
				}
			}
		}
	}
}

func median(x []float64) float64 {
	sort.Float64s(x)
	return x[len(x)/2]
}

func once(c, s side, size, n, parallel int) (took, client, server time.Duration, err error) {
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(err)
	port := strconv.Itoa(l.LocalAddr().(*net.UDPAddr).Port)
	l.Close()
	args := s.server(port)
	srv := exec.Command(args[0], args[1:]...)
	srv.Stderr = os.Stderr
	out, err := srv.StdoutPipe()
	check(err)
	check(srv.Start())
	defer func() {
		srv.Process.Kill()
		srv.Wait()
		server = srv.ProcessState.UserTime() + srv.ProcessState.SystemTime()
	}()
	line := make([]byte, 6)
	if _, err = io.ReadFull(out, line); err != nil {
		return
	}
	args = c.client(fmt.Sprintf("https://localhost:%s/%d", port, size), n, parallel)
	cli := exec.Command(args[0], args[1:]...)
	stop := time.AfterFunc(150*time.Second, func() { cli.Process.Kill() })
	defer stop.Stop()
	start := time.Now()
	text, err := cli.CombinedOutput()
	took = time.Since(start)
	if err != nil {
		err = fmt.Errorf("%w: %.300s", err, strings.TrimSpace(string(text)))
	}
	client = cli.ProcessState.UserTime() + cli.ProcessState.SystemTime()
	return
}
