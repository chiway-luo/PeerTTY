package builtinssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// Connect accepts only the per-grant identity and single host pin produced by
// the local worker. No agent, system configuration or password fallback.
func Connect(ctx context.Context, c net.Conn, user, alias, identity, known string) (*ssh.Client, error) {
	if user == "" || alias == "" || identity == "" || known == "" {
		return nil, errors.New("缺少本次授权的 SSH 账号或密钥")
	}
	data, err := os.ReadFile(known)
	if err != nil {
		return nil, err
	}
	marker, names, key, _, rest, err := ssh.ParseKnownHosts(data)
	if err != nil || marker != "" || len(names) != 1 || names[0] != alias || key.Type() != ssh.KeyAlgoED25519 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("本次 SSH 主机公钥无效")
	}
	data, err = os.ReadFile(identity)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	raw, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		return nil, err
	}
	if _, ok := raw.(*ed25519.PrivateKey); !ok {
		return nil, errors.New("本次 SSH 登录密钥类型错误")
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{User: user, HostKeyCallback: ssh.FixedHostKey(key), HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err = c.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return nil, err
	}
	conn, channels, requests, err := ssh.NewClientConn(c, net.JoinHostPort(alias, "22"), cfg)
	if err != nil {
		return nil, fmt.Errorf("内置 SSH 登录失败: %w", err)
	}
	if err = c.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return ssh.NewClient(conn, channels, requests), nil
}

func dimensions(out io.Writer, in *os.File) (int, int) {
	f, ok := out.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		f = in
	}
	if f != nil {
		w, h, err := term.GetSize(int(f.Fd()))
		if err == nil && w > 0 && h > 0 && w <= 4096 && h <= 4096 && w*h <= 1<<20 {
			return w, h
		}
	}
	return 80, 24
}

// Terminal runs in its own local process. A blocked stdin read cannot steal
// keystrokes from the menu when the remote command exits or is revoked.
func Terminal(ctx context.Context, client *ssh.Client, in *os.File, out, diag io.Writer, tty bool, args []string) (result error) {
	s, err := client.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	s.Stdin = in
	s.Stdout = out
	s.Stderr = diag
	if tty {
		w, h := dimensions(out, in)
		kind := os.Getenv("TERM")
		if !validTerm(kind) || kind == "dumb" {
			kind = "xterm-256color"
		}
		if err = s.RequestPty(kind, h, w, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
			return err
		}
		if in != nil && term.IsTerminal(int(in.Fd())) {
			fd := int(in.Fd())
			saved, err := term.MakeRaw(fd)
			if err != nil {
				return err
			}
			defer func() { result = errors.Join(result, term.Restore(fd, saved)) }()
		}
		watch, stop := context.WithCancel(ctx)
		defer stop()
		go func() {
			tick := time.NewTicker(200 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-watch.Done():
					return
				case <-tick.C:
					cols, rows := dimensions(out, in)
					if cols != w || rows != h {
						if s.WindowChange(rows, cols) != nil {
							return
						}
						w, h = cols, rows
					}
				}
			}
		}()
	}
	if len(args) == 0 {
		if err = s.Shell(); err != nil {
			return err
		}
		return s.Wait()
	}
	return s.Run(strings.Join(args, " "))
}
