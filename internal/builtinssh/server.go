// Package builtinssh terminates SSH on a single, already approved PeerTTY
// stream. It never listens for connections or authenticates OS passwords.
package builtinssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"os/user"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
	"peertty/internal/grant"
)

const handshakeTimeout = 30 * time.Second

type Account struct {
	Name, Home, Shell string
}

// Current is used both in the menu and in the worker. The operator cannot
// supply the host account, executable path, or elevated credentials.
func Current() (Account, error) {
	u, err := user.Current()
	if err != nil {
		return Account{}, err
	}
	a, err := account(u)
	if err != nil {
		return Account{}, err
	}
	if a.Home == "" || a.Name == "" || len(a.Name) > 256 || strings.HasPrefix(a.Name, "-") || strings.ContainsFunc(a.Name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return Account{}, errors.New("当前账号不支持内置 SSH，请使用普通用户或系统 SSH 模式")
	}
	return a, nil
}

type Server struct {
	account Account
	signer  ssh.Signer
	public  ed25519.PublicKey
}

func NewServer() (*Server, error) {
	a, err := Current()
	if err != nil {
		return nil, err
	}
	return newServer(a)
}

func newServer(a Account) (*Server, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	return &Server{a, signer, pub}, nil
}

func (s *Server) User() string                 { return s.account.Name }
func (s *Server) PublicKey() ed25519.PublicKey { return s.public }

// Serve owns conn. One SSH transport can open exactly one session, so the
// worker's stream count also bounds shells, commands and SFTP sessions.
func (s *Server) Serve(ctx context.Context, conn net.Conn, approved ed25519.PublicKey) error {
	defer conn.Close()
	if err := grant.CheckLifetime(ctx); err != nil {
		return err
	}
	if len(approved) != ed25519.PublicKeySize {
		return errors.New("未批准本次 SSH 登录公钥")
	}
	expected, err := ssh.NewPublicKey(approved)
	if err != nil {
		return err
	}
	cfg := &ssh.ServerConfig{MaxAuthTries: 3, PublicKeyAuthAlgorithms: []string{ssh.KeyAlgoED25519},
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != s.account.Name || !bytes.Equal(key.Marshal(), expected.Marshal()) {
				return nil, errors.New("SSH 账号或公钥与本次授权不匹配")
			}
			return nil, grant.CheckLifetime(ctx)
		}}
	cfg.AddHostKey(s.signer)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return err
	}
	server, channels, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return fmt.Errorf("内置 SSH 认证失败: %w", err)
	}
	defer server.Close()
	go ssh.DiscardRequests(requests)
	for nc := range channels {
		if nc.ChannelType() != "session" || len(nc.ExtraData()) != 0 {
			_ = nc.Reject(ssh.Prohibited, "only session channels are available")
			continue
		}
		if err := grant.CheckLifetime(ctx); err != nil {
			return err
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			return err
		}
		defer ch.Close()
		go func() {
			for other := range channels {
				_ = other.Reject(ssh.Prohibited, "one session per stream")
			}
		}()
		return s.session(ctx, conn, ch, reqs)
	}
	return io.EOF
}

type size struct{ Cols, Rows, Width, Height uint32 }

func (d size) valid() bool {
	return d.Cols > 0 && d.Rows > 0 && d.Cols <= 4096 && d.Rows <= 4096 && d.Cols*d.Rows <= 1<<20
}

type terminal struct {
	Type                      string
	Cols, Rows, Width, Height uint32
	Modes                     string
}
type task struct {
	tty     *terminal
	command string
	files   bool
}

func (t *task) accept(r *ssh.Request) (ok, start bool) {
	var value struct{ Value string }
	switch r.Type {
	case "pty-req":
		var p terminal
		if t.tty != nil || ssh.Unmarshal(r.Payload, &p) != nil || !(size{Cols: p.Cols, Rows: p.Rows}).valid() || !validTerm(p.Type) {
			return false, false
		}
		t.tty = &p
		return true, false
	case "shell":
		return len(r.Payload) == 0, len(r.Payload) == 0
	case "exec":
		if ssh.Unmarshal(r.Payload, &value) != nil || value.Value == "" || strings.IndexByte(value.Value, 0) >= 0 {
			return false, false
		}
		t.command = value.Value
		return true, true
	case "subsystem":
		if t.tty != nil || ssh.Unmarshal(r.Payload, &value) != nil || value.Value != "sftp" {
			return false, false
		}
		t.files = true
		return true, true
	}
	// Reject environment overrides, agent/X11 forwarding and unknown requests.
	return false, false
}

func validTerm(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.+", r)) {
			return false
		}
	}
	return true
}

func (s *Server) session(ctx context.Context, conn net.Conn, ch ssh.Channel, requests <-chan *ssh.Request) error {
	var t task
	for req := range requests {
		ok, start := t.accept(req)
		if start {
			if err := grant.CheckLifetime(ctx); err != nil {
				return err
			}
			if err := conn.SetDeadline(time.Time{}); err != nil {
				return err
			}
		}
		if err := req.Reply(ok, nil); err != nil {
			return err
		}
		if !start {
			continue
		}
		run, cancel := context.WithCancel(ctx)
		defer cancel()
		resize := make(chan size, 1)
		go func() {
			defer cancel()
			for req := range requests {
				var d size
				ok := req.Type == "window-change" && t.tty != nil && ssh.Unmarshal(req.Payload, &d) == nil && d.valid()
				if ok {
					select {
					case <-resize:
					default:
					}
					resize <- d
				}
				_ = req.Reply(ok, nil)
			}
		}()
		status, err := s.account.run(run, ch, t, resize)
		if err != nil && run.Err() == nil {
			_, _ = fmt.Fprintln(ch.Stderr(), "PeerTTY:", err)
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
		return err
	}
	return io.EOF
}
