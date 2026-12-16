package builtinssh

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"peertty/internal/localssh"
)

// During SFTP tests the helper executable is the Go test binary.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == SFTPCommand {
		if err := ServeFiles(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// A TCP pair provides the buffering for the simultaneous SSH version writes.
// In the application the two sides instead have separate DataChannel pumps.
func connectTest(t *testing.T, a Account, change string) (*ssh.Client, context.CancelFunc, <-chan error) {
	t.Helper()
	server, err := newServer(a)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	private, known := filepath.Join(dir, "key"), filepath.Join(dir, "known")
	login, err := localssh.NewLoginKey(private)
	if err != nil {
		t.Fatal(err)
	}
	host, user := server.PublicKey(), server.User()
	switch change {
	case "host":
		host = login
	case "login":
		login = host
	case "user":
		user += "-other"
	case "missing":
		login = nil
	}
	if err := localssh.PinLoginHost(known, "test", host); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	clientConn, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clientConn.Close() })
	serverConn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, serverConn, login) }()
	client, err := Connect(ctx, clientConn, user, "test", private, known)
	if change != "" {
		if err == nil {
			client.Close()
			t.Fatalf("accepted mismatched %s", change)
		}
		clientConn.Close()
		return nil, cancel, done
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client, cancel, done
}

func TestOnlyApprovedIdentity(t *testing.T) {
	a := Account{Name: "test user"}
	for _, change := range []string{"host", "login", "missing", "user"} {
		t.Run(change, func(t *testing.T) {
			_, _, done := connectTest(t, a, change)
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("stuck handshake")
			}
		})
	}
	client, cancel, done := connectTest(t, a, "")
	if _, _, err := client.OpenChannel("direct-tcpip", nil); err == nil {
		t.Fatal("accepted port forwarding")
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err = session.Setenv("PATH", "other"); err == nil {
		t.Fatal("accepted environment override")
	}
	if err = session.RequestSubsystem("unknown"); err == nil {
		t.Fatal("accepted unknown subsystem")
	}
	if _, err = client.NewSession(); err == nil {
		t.Fatal("accepted second shell")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("idle session not closed on revoke")
	}
}

func TestTerminalRequests(t *testing.T) {
	var action task
	for _, kind := range []string{"env", "x11-req", "auth-agent-req@openssh.com", "signal", "exec", "pty-req", "subsystem", "shell"} {
		if ok, _ := action.accept(&ssh.Request{Type: kind, Payload: []byte{1}}); ok {
			t.Fatalf("accepted %q", kind)
		}
	}
	for _, p := range []terminal{{Type: "xterm", Rows: 1}, {Type: "bad\n", Cols: 80, Rows: 24}, {Type: "x", Cols: 4096, Rows: 4096}} {
		if ok, _ := action.accept(&ssh.Request{Type: "pty-req", Payload: ssh.Marshal(p)}); ok {
			t.Fatal("invalid dimensions or term")
		}
	}
	pty := &ssh.Request{Type: "pty-req", Payload: ssh.Marshal(terminal{Type: "xterm-256color", Cols: 80, Rows: 24})}
	if ok, start := action.accept(pty); !ok || start {
		t.Fatal("valid PTY rejected")
	}
	if ok, _ := action.accept(pty); ok {
		t.Fatal("duplicate PTY accepted")
	}
	if ok, _ := action.accept(&ssh.Request{Type: "subsystem", Payload: ssh.Marshal(struct{ Value string }{"sftp"})}); ok {
		t.Fatal("SFTP with PTY accepted")
	}
	if ok, start := action.accept(&ssh.Request{Type: "shell"}); !ok || !start {
		t.Fatal("shell rejected")
	}
}

func TestCurrentUserShellAndFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a shell, a real PTY and child processes")
	}
	a, err := Current()
	if err != nil {
		t.Skipf("requires a supported terminal account: %v", err)
	}
	a.Home = t.TempDir()
	if runtime.GOOS != "windows" {
		a.Shell = "/bin/sh"
	}
	t.Run("exec", func(t *testing.T) {
		client, _, _ := connectTest(t, a, "")
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		command := "printf test-ok; exit 17"
		if runtime.GOOS == "windows" {
			command = "Write-Output test-ok; exit 17"
		}
		b, err := session.Output(command)
		var status *ssh.ExitError
		if !errors.As(err, &status) || status.ExitStatus() != 17 || strings.TrimSpace(string(b)) != "test-ok" {
			t.Fatalf("exec %q %v", b, err)
		}
	})
	t.Run("pty", func(t *testing.T) {
		client, _, _ := connectTest(t, a, "")
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err = session.RequestPty("xterm", 30, 110, nil); err != nil {
			t.Fatal(err)
		}
		command := "printf pty-ready"
		if runtime.GOOS == "windows" {
			command = "Write-Output pty-ready"
		}
		b, err := session.CombinedOutput(command)
		if err != nil || !strings.Contains(string(b), "pty-ready") {
			t.Fatalf("PTY %q %v", b, err)
		}
	})
	t.Run("sftp", func(t *testing.T) {
		src := filepath.Join(t.TempDir(), "test file")
		if err := os.WriteFile(src, []byte("ssh-ok"), 0600); err != nil {
			t.Fatal(err)
		}
		client, _, _ := connectTest(t, a, "")
		if err := Copy(t.Context(), client, false, []string{src, ":relative"}); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(a.Home, "relative"))
		if err != nil || string(data) != "ssh-ok" {
			t.Fatalf("SFTP %q: %v", data, err)
		}
	})
}

func TestExpiredGrantRejectsHandshake(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	server, err := newServer(Account{Name: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer b.Close()
	if err := server.Serve(ctx, a, make(ed25519.PublicKey, ed25519.PublicKeySize)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
