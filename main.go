// One process serves one accepted TCP connection. systemd owns the listening port.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	incus "github.com/lxc/incus/v7/client"
	"golang.org/x/crypto/ssh"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: incus-login HOST_KEY (accepted TCP socket on stdin)")
	}
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	// Also bounds Incus calls made before authentication and idle pre-session clients.
	timer := time.AfterFunc(30*time.Second, func() { os.Exit(1) })
	defer timer.Stop()
	c, err := net.FileConn(os.Stdin)
	if err != nil {
		return err
	}
	os.Stdin.Close()
	defer c.Close()
	pem, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return err
	}
	// Wait for a public key offer. Read the guest files only once per connection.
	var d incus.InstanceServer
	var a *account
	cfg := &ssh.ServerConfig{MaxAuthTries: 6}
	cfg.AddHostKey(signer)
	cfg.PublicKeyCallback = func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if d == nil {
			client, err := incus.ConnectIncusUnix("", &incus.ConnectionArgs{SkipGetEvents: true})
			if err != nil {
				return nil, denied
			}
			d = client.UseProject("default")
			a, _ = lookup(d, m.User())
		}
		if a == nil || a.name != m.User() || !a.permits(k) {
			return nil, denied
		}
		return &ssh.Permissions{Extensions: map[string]string{"key": ssh.FingerprintSHA256(k)}}, nil
	}
	conn, chans, global, err := ssh.NewServerConn(c, cfg)
	if d != nil {
		defer d.Disconnect()
	}
	if err != nil {
		return fmt.Errorf("%s: SSH authentication failed", c.RemoteAddr())
	}
	defer conn.Close()
	if a == nil || conn.User() != a.name {
		return denied
	}
	log.Printf("login user=%s remote=%s key=%s", a.name, c.RemoteAddr(), conn.Permissions.Extensions["key"])
	go ssh.DiscardRequests(global)
	return serveChannels(d, a, chans, timer)
}

// Remote-SSH opens forwarded channels while the bootstrap session is running.
func serveChannels(d incus.InstanceServer, a *account, chans <-chan ssh.NewChannel, timer *time.Timer) error {
	var sessionStarted bool
	forwards := make(chan struct{}, maxForwards)
	for incoming := range chans {
		switch incoming.ChannelType() {
		case "session":
			if sessionStarted {
				incoming.Reject(ssh.Prohibited, "one session per connection")
				continue
			}
			ch, requests, err := incoming.Accept()
			if err != nil {
				return err
			}
			sessionStarted = true
			go func() {
				defer ch.Close()
				if err := session(d, a, ch, requests, timer); err != nil {
					log.Print(err)
				}
			}()
		case "direct-tcpip":
			select {
			case forwards <- struct{}{}:
				go func() {
					defer func() { <-forwards }()
					forward(d, a, incoming, timer)
				}()
			default:
				incoming.Reject(ssh.ResourceShortage, "too many forwarded connections")
			}
		default:
			incoming.Reject(ssh.Prohibited, "unsupported channel")
		}
	}
	return nil
}

type pty struct {
	Term                            string
	Width, Height, PixelsX, PixelsY uint32
	Modes                           string
}

func writeMOTD(w io.Writer, request, term, path string) error {
	if request != "shell" || term == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		// Older installs keep the host key in a root-only directory.
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) {
			log.Print(err)
		}
		return nil
	}
	if len(data) == 0 {
		return nil
	}
	// This output bypasses the guest PTY's newline translation.
	msg := strings.ReplaceAll(string(data), "\r\n", "\n")
	if !strings.HasSuffix(msg, "\n") {
		msg += "\n"
	}
	_, err = io.WriteString(w, strings.ReplaceAll(msg, "\n", "\r\n"))
	return err
}

func session(d incus.InstanceServer, a *account, ch ssh.Channel, requests <-chan *ssh.Request, timer *time.Timer) error {
	var t pty
	for r := range requests {
		var arg struct{ Value string }
		var command []string
		switch r.Type {
		case "pty-req":
			var v pty
			if t.Term == "" && ssh.Unmarshal(r.Payload, &v) == nil && v.Term != "" && len(v.Term) <= 128 {
				t = v
				r.Reply(true, nil)
				continue
			}
		case "shell":
			if len(r.Payload) == 0 {
				command = []string{a.shell, "-l"}
			}
		case "exec":
			if ssh.Unmarshal(r.Payload, &arg) == nil {
				command = []string{a.shell, "-c", arg.Value}
			}
		case "subsystem":
			if t.Term == "" && ssh.Unmarshal(r.Payload, &arg) == nil && arg.Value == "sftp" {
				command = []string{"/usr/lib/openssh/sftp-server"}
			}
		}
		if command == nil {
			r.Reply(false, nil)
			continue
		}
		// Reject a same-name replacement during the SSH handshake.
		if containerID(d, a.name) != a.uuid {
			r.Reply(false, nil)
			return denied
		}
		if err := r.Reply(true, nil); err != nil {
			return err
		}
		if err := writeMOTD(ch, r.Type, t.Term, "/etc/incus-login/motd"); err != nil {
			return err
		}
		timer.Stop()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		resize := make(chan [2]uint32, 1)
		go watch(ctx, cancel, requests, resize)
		code, err := execute(ctx, d, a, ch, command, t, resize)
		if err != nil {
			code = 255
		}
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(code)}))
		return err
	}
	return errors.New("closed before session start")
}

func watch(ctx context.Context, cancel context.CancelFunc, requests <-chan *ssh.Request, resize chan<- [2]uint32) {
	defer cancel()
	for r := range requests {
		var v struct{ W, H, X, Y uint32 }
		ok := r.Type == "window-change" && ssh.Unmarshal(r.Payload, &v) == nil
		r.Reply(ok, nil)
		if ok {
			select {
			case resize <- [2]uint32{v.W, v.H}:
			case <-ctx.Done():
				return
			}
		}
	}
}
