package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	incus "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
	"golang.org/x/crypto/ssh"
)

func TestForwardTarget(t *testing.T) {
	for _, tc := range []struct {
		host string
		port uint32
		want string
	}{
		{"localhost", 34567, "127.0.0.1"},
		{"127.0.0.1", 1, "127.0.0.1"},
		{"::1", 65535, "::1"},
		{"127.0.0.1", 0, ""},
		{"::1", 65536, ""},
		{"192.0.2.1", 22, ""},
		{"example.org", 443, ""},
	} {
		payload := ssh.Marshal(directTCPIP{Host: tc.host, Port: tc.port})
		got, err := forwardTarget(payload)
		if tc.want == "" {
			if err == nil {
				t.Errorf("accepted %s port %d", tc.host, tc.port)
			}
		} else if err != nil || got.Address != tc.want || got.Port != int(tc.port) {
			t.Errorf("target %s port %d: %+v, %v", tc.host, tc.port, got, err)
		}
	}
	if _, err := forwardTarget([]byte{0}); err == nil {
		t.Error("accepted malformed direct-tcpip payload")
	}
}

type echoGuest struct {
	incus.InstanceServer
	replaced atomic.Bool
}

func (g *echoGuest) GetInstance(name string) (*api.Instance, string, error) {
	box := &api.Instance{Name: name, Type: "container", StatusCode: api.Running}
	box.Config = map[string]string{"volatile.uuid": "original"}
	if g.replaced.Load() {
		box.Config["volatile.uuid"] = "replaced"
	}
	return box, "", nil
}

func (g *echoGuest) GetInstancePortForwardConn(name string, target api.InstancePortForwardPost) (net.Conn, error) {
	if name != "alice" || target.Address != "127.0.0.1" || target.Port != 34567 {
		return nil, errors.New("unexpected target")
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		io.Copy(server, server)
	}()
	return client, nil
}

func TestSessionWithConcurrentForwards(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	guest := &echoGuest{}
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, chans, global, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			done <- err
			return
		}
		go ssh.DiscardRequests(global)
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		done <- serveChannels(guest, &account{name: "alice", uuid: "original"}, chans, timer)
	}()
	client, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{
		User: "alice", HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if _, err := client.NewSession(); err == nil {
		t.Fatal("accepted a second session")
	}
	if _, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Fatal("accepted reverse forwarding")
	}
	const addr = "localhost:34567"
	first, err := client.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	second, err := client.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	if _, err := io.WriteString(second, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(second, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	second.Close()
	guest.replaced.Store(true)
	_, err = client.Dial("tcp", addr)
	var rejected *ssh.OpenChannelError
	if !errors.As(err, &rejected) || rejected.Reason != ssh.Prohibited {
		t.Fatalf("forward to replacement: %v", err)
	}
	client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
