package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
)

// goSide is quic-go as a program of its own, so that its processor time can be told apart. It takes the same
// arguments as quicdrive: server PORT CERT KEY, or client PORT ROOT size=N.
func goSide(args []string) error {
	var err error
	if args[0] == "server" {
		if cert, err = tls.LoadX509KeyPair(args[2], args[3]); err != nil {
			return err
		}
		if goPort, err = strconv.Atoi(args[1]); err != nil {
			return err
		}
		if _, _, err = goServer(false, &quic.Config{MaxIdleTimeout: 10 * time.Second}); err != nil {
			return err
		}
		fmt.Println("ready")
		select {}
	}
	pem, err := os.ReadFile(args[2])
	if err != nil {
		return err
	}
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	port, err := strconv.Atoi(args[1])
	if err != nil {
		return err
	}
	size, err := strconv.Atoi(strings.TrimPrefix(args[len(args)-1], "size="))
	if err != nil {
		return err
	}
	return goClient(port, load{1, size, 0, 0, 0}, false)
}

// bench echoes one stream between every client and every server, with the processor time of each: a big one over
// loopback, or with loss a small one with 5% loss, reordering and a round trip of 10 ms. ref is a program with the
// same arguments on top of Blood's own package, if there is one.
func bench(loss bool, ref string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	sides := []struct {
		name string
		cmd  []string
	}{{"quic-go", []string{self, "side"}}, {"quic", []string{drive}}}
	if ref != "" {
		sides = append(sides, struct {
			name string
			cmd  []string
		}{"pkg/quic", []string{ref}})
	}
	size, f := 200<<20, (*faults)(nil)
	if loss {
		size, f = 3<<20, &faults{loss: 0.05, reorder: 0.1, delay: 5 * time.Millisecond}
	}
	bad := 0
	for _, c := range sides {
		for _, s := range sides {
			var rates, clients, servers []float64
			for range 3 {
				took, client, server, err := echoOnce(c.cmd, s.cmd, size, f)
				if err != nil {
					fmt.Printf("%s to %s failed: %v\n", c.name, s.name, err)
					bad++
					break
				}
				gb := float64(size) / 1e9
				rates = append(rates, gb*1000/took.Seconds())
				clients = append(clients, client.Seconds()/gb)
				servers = append(servers, server.Seconds()/gb)
			}
			if len(rates) == 3 {
				fmt.Printf("%-8s to %-8s %7.2f MB/s each way, processor time of a GB echoed: client %6.2f s, server %6.2f s\n",
					c.name, s.name, median(rates), median(clients), median(servers))
			}
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d pairs failed", bad)
	}
	return nil
}

func median(x []float64) float64 {
	sort.Float64s(x)
	return x[len(x)/2]
}

func echoOnce(client, server []string, size int, f *faults) (took, clientTime, serverTime time.Duration, err error) {
	port := freePort()
	run := func(cmd []string, args ...string) *exec.Cmd {
		c := exec.Command(cmd[0], append(append([]string{}, cmd[1:]...), args...)...)
		c.Stderr = os.Stderr
		return c
	}
	srv := run(server, "server", strconv.Itoa(port), filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	out, err := srv.StdoutPipe()
	if err != nil {
		return
	}
	if err = srv.Start(); err != nil {
		return
	}
	stop := func() {
		srv.Process.Kill()
		srv.Wait()
	}
	if line, e := bufio.NewReader(out).ReadString('\n'); e != nil || line != "ready\n" {
		stop()
		return 0, 0, 0, fmt.Errorf("server says %q", line)
	}
	to := port
	if f != nil {
		p, end := proxy(port, *f)
		defer end()
		to = p
	}
	cl := run(client, "client", strconv.Itoa(to), filepath.Join(dir, "root.pem"), "streams=1", "size="+strconv.Itoa(size))
	start := time.Now()
	err = cl.Run()
	took = time.Since(start)
	stop()
	if err != nil {
		return
	}
	return took, cl.ProcessState.UserTime() + cl.ProcessState.SystemTime(), srv.ProcessState.UserTime() + srv.ProcessState.SystemTime(), nil
}
