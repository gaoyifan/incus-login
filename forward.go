package main

import (
	"io"
	"time"

	incus "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
	"golang.org/x/crypto/ssh"
)

const maxForwards = 32

// Field order follows RFC 4254 section 7.2.
type directTCPIP struct {
	Host       string
	Port       uint32
	Origin     string
	OriginPort uint32
}

func forwardTarget(payload []byte) (api.InstancePortForwardPost, error) {
	var dest directTCPIP
	if ssh.Unmarshal(payload, &dest) != nil || dest.Port == 0 || dest.Port > 65535 {
		return api.InstancePortForwardPost{}, denied
	}
	// Resolve localhost here so the gateway never does a host DNS lookup.
	switch dest.Host {
	case "localhost":
		dest.Host = "127.0.0.1"
	case "127.0.0.1", "::1":
	default:
		return api.InstancePortForwardPost{}, denied
	}
	return api.InstancePortForwardPost{Address: dest.Host, Port: int(dest.Port)}, nil
}

func forward(d incus.InstanceServer, a *account, incoming ssh.NewChannel, timer *time.Timer) {
	target, err := forwardTarget(incoming.ExtraData())
	if err != nil || containerID(d, a.name) != a.uuid {
		incoming.Reject(ssh.Prohibited, "forwarding denied")
		return
	}
	dst, err := d.GetInstancePortForwardConn(a.name, target)
	if err != nil {
		incoming.Reject(ssh.ConnectionFailed, "guest connection failed")
		return
	}
	defer dst.Close()
	ch, requests, err := incoming.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	timer.Stop()
	go func() {
		ssh.DiscardRequests(requests)
		dst.Close()
	}()
	go func() {
		_, err := io.Copy(dst, ch)
		if w, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			w.CloseWrite()
		} else {
			dst.Close()
		}
	}()
	io.Copy(ch, dst)
	ch.CloseWrite()
}
