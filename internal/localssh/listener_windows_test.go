package localssh

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWindowsGuardVerifiesItsLoopbackListenerAndClient(t *testing.T) {
	const helper = "PEERTTY_TEST_GUARD_LISTENER"
	if os.Getenv(helper) == "1" {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		fmt.Fprintln(os.Stdout, ln.Addr().(*net.TCPAddr).Port)
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, conn); err != nil {
			t.Fatal(err)
		}
		return
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := backgroundCommand(ctx, exe, "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), helper+"=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || port <= 0 {
		t.Fatalf("fixture port %q, %v", line, err)
	}
	pid := cmd.Process.Pid
	if ok, err := ownsListener(pid, port); !ok || err != nil {
		t.Fatalf("expected the child's listener: %v, %v", ok, err)
	}
	if ok, err := ownsListener(pid, 0); ok || err == nil {
		t.Fatalf("accepted a different listener port: %v, %v", ok, err)
	}
	if ok, err := ownsClientConnection(0, pid, port, 0); ok || err != nil {
		t.Fatalf("reported an attachment before connect: %v, %v", ok, err)
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	clientPort := conn.LocalAddr().(*net.TCPAddr).Port
	if ok, err := ownsClientConnection(0, pid, port, clientPort); !ok || err != nil {
		t.Fatalf("expected the parent's attached socket: %v, %v", ok, err)
	}
	if ok, err := ownsClientConnection(0, pid, port, 0); ok || err == nil {
		t.Fatalf("accepted another client port: %v, %v", ok, err)
	}
}

func TestWindowsEffectiveListenAddress(t *testing.T) {
	for _, tc := range []struct {
		config  string
		allowed bool
	}{
		{" port 2222\r\n LISTENADDRESS 127.0.0.1:2222\r\n", true},
		{"port 2222", false},
		{"listenaddress", false},
		{"listenaddress 127.0.0.1:22", false},
		{"listenaddress 127.0.0.1:2222\nlistenaddress 0.0.0.0:2222", false},
	} {
		if err := checkWindowsLoopback([]byte(tc.config), 2222); (err == nil) != tc.allowed {
			t.Errorf("effective config %q: %v", tc.config, err)
		}
	}
}
