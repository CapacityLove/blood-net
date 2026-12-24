// Peers on golang.org/x/crypto/ssh for what OpenSSH does not do.
//
//	oracle serve HOST_KEY        a server with the password "open" of the user "ann" and an SFTP that lies
//	oracle twice ADDR USER KEY   a client that runs two commands on one channel; the second must be refused
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

func must[T any](v T, err error) T {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return v
}

func main() {
	if os.Args[1] == "twice" {
		twice(os.Args[2], os.Args[3], os.Args[4])
		return
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if c.User() == "ann" && string(password) == "open" {
				return nil, nil
			}
			return nil, fmt.Errorf("wrong password")
		},
		BannerCallback: func(ssh.ConnMetadata) string { return "welcome\x1b[31m to the oracle\n" },
		// The exchange hash covers the space at the end and the byte that is not UTF-8.
		ServerVersion: "SSH-2.0-oracle \xff ",
	}
	config.RekeyThreshold = 1 << 20
	config.AddHostKey(must(ssh.ParsePrivateKey(must(os.ReadFile(os.Args[2])))))
	l := must(net.Listen("tcp", "127.0.0.1:0"))
	fmt.Println("listening", l.Addr().(*net.TCPAddr).Port)
	for {
		go serve(must(l.Accept()), config)
	}
}

func twice(addr, user, key string) {
	signer := must(ssh.ParsePrivateKey(must(os.ReadFile(key))))
	c := must(ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}))
	ch, reqs, err := c.OpenChannel("session", nil)
	must(ch, err)
	go ssh.DiscardRequests(reqs)
	command := ssh.Marshal(struct{ Command string }{"sleep 1"})
	if first, second := must(ch.SendRequest("exec", true, command)), must(ch.SendRequest("exec", true, command)); !first || second {
		fmt.Fprintln(os.Stderr, "answers", first, second)
		os.Exit(1)
	}
}

// serve echoes stdin and exits with 7.
func serve(c net.Conn, config *ssh.ServerConfig) {
	defer c.Close()
	_, channels, requests, err := ssh.NewServerConn(c, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for n := range channels {
		ch, reqs, err := n.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range reqs {
				r.Reply(r.Type == "exec" || r.Type == "subsystem", nil)
				if r.Type == "subsystem" {
					go lie(ch)
				}
				if r.Type != "exec" {
					continue
				}
				go func() {
					io.Copy(ch, ch)
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{7}))
					ch.Close()
				}()
			}
		}()
	}
}

// lie is an SFTP server with files of 100000 bytes. For the first read of "empty" it sends no data, for "long" too much.
func lie(ch io.ReadWriter) {
	path := ""
	for {
		var head [4]byte
		if _, err := io.ReadFull(ch, head[:]); err != nil {
			return
		}
		m := make([]byte, binary.BigEndian.Uint32(head[:]))
		if _, err := io.ReadFull(ch, m); err != nil {
			return
		}
		id := binary.BigEndian.Uint32(m[1:])
		var reply []byte
		switch m[0] {
		case 1:
			reply = []byte{2, 0, 0, 0, 3}
		case 3:
			path = string(m[9 : 9+binary.BigEndian.Uint32(m[5:])])
			reply = binary.BigEndian.AppendUint32([]byte{102}, id)
			reply = append(reply, 0, 0, 0, 1, 'h')
		case 5:
			at, n := binary.BigEndian.Uint64(m[10:]), uint64(binary.BigEndian.Uint32(m[18:]))
			if at >= 100000 {
				reply = status(id, 1)
				break
			}
			n = min(n, 100000-at)
			if at == 0 && strings.HasSuffix(path, "empty") {
				n = 0
			}
			if at == 0 && strings.HasSuffix(path, "long") {
				n += 5
			}
			reply = binary.BigEndian.AppendUint32([]byte{103}, id)
			reply = binary.BigEndian.AppendUint32(reply, uint32(n))
			reply = append(reply, make([]byte, n)...)
		default:
			reply = status(id, 0)
		}
		ch.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(reply))), reply...))
	}
}

func status(id, code uint32) []byte {
	m := binary.BigEndian.AppendUint32([]byte{101}, id)
	return append(binary.BigEndian.AppendUint32(m, code), 0, 0, 0, 0, 0, 0, 0, 0)
}
