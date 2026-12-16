package console

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
	"peertty/internal/active"
	"peertty/internal/builtinssh"
)

const BuiltinLinkCommand = "_builtin-link"

func withBuiltin(ctx context.Context, key string, s active.State, run func(*ssh.Client) error) error {
	if !s.Builtin || s.Role != "control" || s.Phase != "ready" || s.ID == "" || s.OneShot {
		return errors.New("没有可用的内置 SSH 授权")
	}
	c, err := active.Pipe(ctx, key, s.ID)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	client, err := builtinssh.Connect(ctx, c, s.User, s.Alias, s.Identity, s.KnownHosts)
	if err != nil {
		return err
	}
	defer client.Close()
	return run(client)
}

func BuiltinLink(ctx context.Context, args []string, in *os.File, out, diag io.Writer) error {
	key, id := os.Getenv("PEERTTY_LINK_KEY"), os.Getenv("PEERTTY_LINK_ID")
	if !filepath.IsAbs(key) || id == "" || len(args) == 0 || args[0] != "tty" && args[0] != "exec" || args[0] == "exec" && len(args) < 2 {
		return errors.New("请使用 peertty link")
	}
	s, err := active.Status(ctx, key)
	if err != nil {
		return err
	}
	if s.ID != id {
		return active.ErrInactive
	}
	return withBuiltin(ctx, key, s, func(client *ssh.Client) error {
		return builtinssh.Terminal(ctx, client, in, out, diag, args[0] == "tty", args[1:])
	})
}
