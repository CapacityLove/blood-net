package main

import (
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

// faults are probabilities per datagram, each way.
type faults struct {
	loss, reorder, repeat, damage float64
	delay                         time.Duration
	// After this many datagrams from the client, the server sees it on another port.
	rebind int
}

// proxy stands between one client at a time and the server on port.
func proxy(port int, f faults) (int, func()) {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		panic(err)
	}
	front.SetReadBuffer(4 << 20)
	server := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	var mu sync.Mutex
	var client *net.UDPAddr
	var backs []*net.UDPConn
	pass := func(b []byte, send func([]byte)) {
		if rand.Float64() < f.loss {
			return
		}
		b = append([]byte(nil), b...)
		if rand.Float64() < f.damage {
			b[rand.IntN(len(b))] ^= 1 << rand.IntN(8)
		}
		wait := f.delay
		if rand.Float64() < f.reorder {
			wait += time.Duration(rand.Int64N(int64(4*time.Millisecond) + 1))
		}
		if wait == 0 {
			send(b)
		} else {
			time.AfterFunc(wait, func() { send(b) })
		}
		if rand.Float64() < f.repeat {
			time.AfterFunc(wait+time.Millisecond, func() { send(b) })
		}
	}
	back := func() *net.UDPConn {
		c, err := net.DialUDP("udp4", nil, server)
		if err != nil {
			panic(err)
		}
		c.SetReadBuffer(4 << 20)
		go func() {
			b := make([]byte, 65536)
			for {
				n, err := c.Read(b)
				if err != nil {
					return
				}
				mu.Lock()
				to := client
				mu.Unlock()
				pass(b[:n], func(p []byte) { front.WriteToUDP(p, to) })
			}
		}()
		return c
	}
	backs = append(backs, back())
	go func() {
		b := make([]byte, 65536)
		for count := 1; ; count++ {
			n, from, err := front.ReadFromUDP(b)
			if err != nil {
				return
			}
			mu.Lock()
			client = from
			if f.rebind > 0 && count == f.rebind {
				old := backs[len(backs)-1]
				time.AfterFunc(20*time.Millisecond, func() { old.Close() })
				backs = append(backs, back())
			}
			up := backs[len(backs)-1]
			mu.Unlock()
			pass(b[:n], func(p []byte) { up.Write(p) })
		}
	}()
	return front.LocalAddr().(*net.UDPAddr).Port, func() {
		front.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range backs {
			c.Close()
		}
	}
}
