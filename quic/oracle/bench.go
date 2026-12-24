package main

import (
	"flag"
	"fmt"
	"time"

	"github.com/quic-go/quic-go"
)

// bench sends one big stream to an echo and back, on loopback.
func bench() {
	l := load{1, 200 << 20, 0, 0, 0}
	report := func(name string, took time.Duration, err error) {
		fmt.Printf("%-32s %6.0f MB/s each way %v\n", name, float64(l.size)/1e6/took.Seconds(), err)
	}
	if flag.Arg(2) == "loss" {
		benchLoss()
		return
	}
	conf := &quic.Config{MaxIdleTimeout: 10 * time.Second}
	port, stop, err := goServer(false, conf)
	if err != nil {
		panic(err)
	}
	start := time.Now()
	err = goClient(port, l, false)
	report("quic-go to quic-go", time.Since(start), err)
	start = time.Now()
	_, err = ourClient(port, "streams=1", fmt.Sprintf("size=%d", l.size))
	report("Blood to quic-go", time.Since(start), err)
	stop()
	port, _, err = ourServer("guests=2", "seconds=60")
	if err != nil {
		panic(err)
	}
	start = time.Now()
	err = goClient(port, l, false)
	report("quic-go to Blood", time.Since(start), err)
	start = time.Now()
	_, err = ourClient(port, "streams=1", fmt.Sprintf("size=%d", l.size))
	report("Blood to Blood", time.Since(start), err)
}

// benchLoss is the same with 5% loss, reordering and a round trip of 10 ms.
func benchLoss() {
	l := load{1, 3 << 20, 0, 0, 0}
	f := faults{loss: 0.05, reorder: 0.1, delay: 5 * time.Millisecond}
	report := func(name string, took time.Duration, err error) {
		fmt.Printf("%-32s %6.2f MB/s each way %v\n", name, float64(l.size)/1e6/took.Seconds(), err)
	}
	args := []string{"streams=1", fmt.Sprintf("size=%d", l.size)}
	port, stop, err := goServer(false, &quic.Config{MaxIdleTimeout: 10 * time.Second})
	if err != nil {
		panic(err)
	}
	p, end := proxy(port, f)
	start := time.Now()
	err = goClient(p, l, false)
	report("quic-go to quic-go", time.Since(start), err)
	start = time.Now()
	_, err = ourClient(p, args...)
	report("Blood to quic-go", time.Since(start), err)
	end()
	stop()
	port, _, err = ourServer("seconds=60")
	if err != nil {
		panic(err)
	}
	p, end = proxy(port, f)
	defer end()
	start = time.Now()
	err = goClient(p, l, false)
	report("quic-go to Blood", time.Since(start), err)
	start = time.Now()
	s, err := ourClient(p, args...)
	report("Blood to Blood", time.Since(start), err)
	fmt.Println(s)
}
