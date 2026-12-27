package main

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/gorilla/websocket"
	incus "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
	"golang.org/x/crypto/ssh"
)

func execute(ctx context.Context, d incus.InstanceServer, a *account, ch ssh.Channel, command []string, t pty, resize <-chan [2]uint32) (int, error) {
	req := api.InstanceExecPost{
		Command: command, WaitForWS: true, User: a.uid, Group: a.gid, Cwd: a.home,
		Interactive: t.Term != "", Width: int(t.Width), Height: int(t.Height),
		Environment: map[string]string{"HOME": a.home, "SHELL": a.shell, "USER": a.name, "LOGNAME": a.name},
	}
	if req.Interactive {
		req.Environment["TERM"] = t.Term
	}
	args := &incus.InstanceExecArgs{Stdin: ch, Stdout: ch, Stderr: ch.Stderr(), DataDone: make(chan bool)}
	args.Control = func(ws *websocket.Conn) {
		defer ws.Close()
		for {
			select {
			case <-ctx.Done():
				return
			case size := <-resize:
				msg := api.InstanceExecControl{Command: "window-resize", Args: map[string]string{
					"width": strconv.Itoa(int(size[0])), "height": strconv.Itoa(int(size[1])),
				}}
				ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if ws.WriteJSON(msg) != nil {
					return
				}
			}
		}
	}
	op, err := d.ExecInstance(a.name, req, args)
	if err != nil {
		return 0, err
	}
	if err = op.WaitContext(ctx); err != nil {
		if ctx.Err() != nil {
			_ = op.Cancel()
		}
		return 0, err
	}
	select {
	case <-args.DataDone:
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-time.After(30 * time.Second):
		return 0, errors.New("output timeout")
	}
	status, ok := op.Get().Metadata["return"].(float64)
	if !ok || status < 0 || status > 255 {
		return 0, errors.New("missing exit status")
	}
	return int(status), args.DataErr
}
