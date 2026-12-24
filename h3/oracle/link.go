package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/quic-go/quic-go"
)

// drive is a process with one connection of the package under test.
type drive struct {
	in  io.WriteCloser
	out *bufio.Reader
	cmd *exec.Cmd
}

func startDrive() (*drive, error) {
	cmd := exec.Command(driveBin)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	return &drive{in, bufio.NewReaderSize(out, 1<<20), cmd}, cmd.Start()
}

func (d *drive) do(line string) ([]string, error) {
	if _, err := io.WriteString(d.in, line+"\n"); err != nil {
		return nil, err
	}
	var lines []string
	for {
		s, err := d.out.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("the drive stopped at %.80q: %w", line, err)
		}
		s = s[:len(s)-1]
		if s == "." {
			return lines, nil
		}
		lines = append(lines, s)
	}
}

type field struct{ name, value string }

func hx(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func unhx(s string) []byte {
	if s == "-" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func pack(fields ...string) string {
	var parts []string
	for i := 0; i < len(fields); i += 2 {
		parts = append(parts, hx([]byte(fields[i]))+"="+hx([]byte(fields[i+1])))
	}
	return strings.Join(parts, ",")
}

func unpack(s string) []field {
	if s == "-" {
		return nil
	}
	var out []field
	for _, p := range strings.Split(s, ",") {
		n, v, _ := strings.Cut(strings.TrimPrefix(p, "!"), "=")
		out = append(out, field{string(unhx(n)), string(unhx(v))})
	}
	return out
}

func get(fields []field, name string) string {
	for _, f := range fields {
		if f.name == name {
			return f.value
		}
	}
	return ""
}

func dump(fields []field) string {
	var out []string
	for _, f := range fields {
		out = append(out, f.name+": "+f.value)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func num(s string) uint64 {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		panic(err)
	}
	return n
}

// link carries out the actions of a drive on a QUIC connection of quic-go and tells it what arrives.
type link struct {
	d      *drive
	conn   *quic.Conn
	server bool
	work   chan func()
	over   chan struct{}
	once   sync.Once
	outs   map[uint64]*outbox
	ins    map[uint64]interface{ CancelRead(quic.StreamErrorCode) }
	deaf   map[uint64]bool
	on     func(ev []string)
	mu     sync.Mutex
	err    error
	closed string // the action that closed the connection
}

type sender interface {
	io.Writer
	Close() error
	CancelWrite(quic.StreamErrorCode)
	SetReliableBoundary()
	Context() context.Context
}

// outbox writes to one stream, so that a slow one does not hold the others.
type outbox struct {
	mu   sync.Mutex
	wake *sync.Cond
	ops  []func(sender) error
}

func (o *outbox) put(f func(sender) error) {
	o.mu.Lock()
	o.ops = append(o.ops, f)
	o.mu.Unlock()
	o.wake.Signal()
}

func newLink(conn *quic.Conn, server, wt bool, on func(l *link, ev []string)) (*link, error) {
	d, err := startDrive()
	if err != nil {
		return nil, err
	}
	l := &link{d: d, conn: conn, server: server, work: make(chan func(), 1024), over: make(chan struct{}), outs: map[uint64]*outbox{}, ins: map[uint64]interface{ CancelRead(quic.StreamErrorCode) }{}, deaf: map[uint64]bool{}}
	l.on = func(ev []string) { on(l, ev) }
	role, flag := "client", "0"
	if server {
		role = "server"
	}
	if wt {
		flag = "1"
	}
	go func() {
		defer d.cmd.Wait()
		defer d.in.Close()
		for {
			select {
			case f := <-l.work:
				f()
			case <-l.over:
				return
			case <-conn.Context().Done():
				l.stop(context.Cause(conn.Context()))
				return
			}
		}
	}()
	l.post(func() { l.run("new " + role + " " + flag) })
	go func() {
		for {
			s, err := conn.AcceptStream(context.Background())
			if err != nil {
				return
			}
			l.post(func() {
				l.outs[uint64(s.StreamID())] = l.pump(s)
				l.ins[uint64(s.StreamID())] = s
				go l.read(uint64(s.StreamID()), s)
			})
		}
	}()
	go func() {
		for {
			s, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			l.post(func() { l.ins[uint64(s.StreamID())] = s; go l.read(uint64(s.StreamID()), s) })
		}
	}()
	go func() {
		for {
			b, err := conn.ReceiveDatagram(context.Background())
			if err != nil {
				return
			}
			l.post(func() { l.run("datagram " + hx(b)) })
		}
	}()
	return l, nil
}

func (l *link) stop(err error) {
	l.once.Do(func() {
		l.mu.Lock()
		l.err = err
		l.mu.Unlock()
		close(l.over)
	})
}

func (l *link) post(f func()) {
	select {
	case l.work <- f:
	case <-l.over:
	}
}

func (l *link) pump(s sender) *outbox {
	o := &outbox{}
	o.wake = sync.NewCond(&o.mu)
	go func() {
		// The peer may ask us to stop.
		<-s.Context().Done()
		var stop *quic.StreamError
		if errors.As(context.Cause(s.Context()), &stop) && stop.Remote {
			l.post(func() { l.run(fmt.Sprintf("stop %d %d", stop.StreamID, uint64(stop.ErrorCode))) })
		}
	}()
	go func() {
		for {
			o.mu.Lock()
			for len(o.ops) == 0 {
				o.wake.Wait()
			}
			f := o.ops[0]
			o.ops = o.ops[1:]
			o.mu.Unlock()
			if f(s) != nil {
				return
			}
		}
	}()
	return o
}

func (l *link) read(id uint64, r io.Reader) {
	b := make([]byte, 32<<10)
	for {
		n, err := r.Read(b)
		data := hx(b[:n])
		var reset *quic.StreamError
		done := make(chan struct{})
		l.post(func() {
			defer close(done)
			if l.deaf[id] {
				return
			}
			switch {
			case errors.Is(err, io.EOF):
				l.run(fmt.Sprintf("receive %d 1 %s", id, data))
			case errors.As(err, &reset) && reset.Remote:
				l.run(fmt.Sprintf("receive %d 0 %s", id, data))
				l.run(fmt.Sprintf("reset %d %d", id, uint64(reset.ErrorCode)))
			case n > 0:
				l.run(fmt.Sprintf("receive %d 0 %s", id, data))
			}
		})
		select {
		case <-done:
		case <-l.over:
			return
		}
		if err != nil {
			return
		}
	}
}

// run gives the drive a command, carries out its actions, and then tells the handler its events. Only on the work loop.
func (l *link) run(line string) (string, error) {
	lines, err := l.d.do(line)
	if err != nil {
		l.stop(err)
		return "", err
	}
	result := ""
	var events [][]string
	for _, s := range lines {
		w := strings.Split(s, " ")
		switch w[0] {
		case "refused":
			err = errors.New(s)
		case "=":
			result = w[1]
		case "<":
			events = append(events, w[1:])
		case ">":
			if e := l.act(w[1:]); e != nil {
				l.stop(e)
				return "", e
			}
		}
	}
	for _, ev := range events {
		l.on(ev)
	}
	return result, err
}

func (l *link) act(w []string) error {
	switch w[0] {
	case "open":
		var id quic.StreamID
		if w[2] == "true" {
			s, err := l.conn.OpenStream()
			if err != nil {
				return err
			}
			id = s.StreamID()
			l.outs[uint64(id)] = l.pump(s)
			l.ins[uint64(id)] = s
			go l.read(uint64(id), s)
		} else {
			s, err := l.conn.OpenUniStream()
			if err != nil {
				return err
			}
			id = s.StreamID()
			l.outs[uint64(id)] = l.pump(s)
		}
		if uint64(id) != num(w[1]) {
			return fmt.Errorf("stream %d was to be %s", id, w[1])
		}
	case "write":
		b, fin := unhx(w[3]), w[2] == "true"
		l.outs[num(w[1])].put(func(s sender) error {
			if _, err := s.Write(b); err != nil {
				return nil
			}
			if fin {
				return s.Close()
			}
			return nil
		})
	case "reset":
		code, keep := quic.StreamErrorCode(num(w[2])), num(w[3])
		l.outs[num(w[1])].put(func(s sender) error {
			if keep > 0 {
				s.SetReliableBoundary()
			}
			s.CancelWrite(code)
			return nil
		})
	case "stop":
		l.deaf[num(w[1])] = true
		l.ins[num(w[1])].CancelRead(quic.StreamErrorCode(num(w[2])))
	case "datagram":
		return l.conn.SendDatagram(unhx(w[1]))
	case "close":
		l.closed = w[1] + " " + string(unhx(w[2]))
		return l.conn.CloseWithError(quic.ApplicationErrorCode(num(w[1])), string(unhx(w[2])))
	case "credit":
	default:
		return fmt.Errorf("unknown action %v", w)
	}
	return nil
}

// call runs a command from outside the work loop.
func (l *link) call(line string) (string, error) {
	type answer struct {
		s   string
		err error
	}
	c := make(chan answer, 1)
	l.post(func() {
		s, err := l.run(line)
		c <- answer{s, err}
	})
	select {
	case a := <-c:
		return a.s, a.err
	case <-l.over:
		l.mu.Lock()
		defer l.mu.Unlock()
		return "", fmt.Errorf("the connection is over: %v", l.err)
	}
}
