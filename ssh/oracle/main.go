// A small server on golang.org/x/crypto/ssh. OpenSSH would need a system user with a password; this one has "ann" with "open".
package main

import (
	"fmt"
	"io"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
)

func main() {
	pem, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	key, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		panic(err)
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if c.User() == "ann" && string(password) == "open" {
				return nil, nil
			}
			return nil, fmt.Errorf("wrong password")
		},
		BannerCallback: func(ssh.ConnMetadata) string { return "welcome to the oracle\n" },
	}
	config.RekeyThreshold = 1 << 20
	config.AddHostKey(key)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	fmt.Println("listening", l.Addr().(*net.TCPAddr).Port)
	for {
		c, err := l.Accept()
		if err != nil {
			panic(err)
		}
		go serve(c, config)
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
				r.Reply(r.Type == "exec", nil)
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
