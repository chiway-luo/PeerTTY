package transport

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pion/transport/v5/stdnet"
	"golang.org/x/sys/unix"
)

func TestScopedLinuxNamespace(t *testing.T) {
	if !sameNetworkNamespace(os.Getpid()) || sameNetworkNamespace(0) || sameNetworkNamespace(-1) {
		t.Fatal("network namespace check must require proof of a local peer")
	}
}

// Use a real local socket so the same peer credential and frame checks run
// even when the machine running the test does not run systemd-resolved.
func TestResolvedLinkLookup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, tc := range []struct {
		name string
		v6   bool
		body string
		want string
	}{
		{"ipv4", false, `{"parameters":{"addresses":[{"ifindex":8,"family":2,"address":[10,0,0,9]},{"ifindex":9,"family":2,"address":[10,0,0,1]}]}}`, "10.0.0.1"},
		{"ipv6", true, `{"parameters":{"addresses":[{"ifindex":9,"family":10,"address":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,2]}]}}`, "2001:db8::2"},
		{"other link", false, `{"parameters":{"addresses":[{"ifindex":2,"family":2,"address":[10,0,0,1]}]}}`, ""},
		{"missing link", false, `{"parameters":{"addresses":[{"family":2,"address":[10,0,0,1]}]}}`, ""},
		{"wrong family", true, `{"parameters":{"addresses":[{"ifindex":9,"family":2,"address":[10,0,0,1]}]}}`, ""},
		{"bad size", false, `{"parameters":{"addresses":[{"ifindex":9,"family":2,"address":[10,0,0]}]}}`, ""},
		{"no server", false, `{"error":"io.systemd.Resolve.NoNameServers","parameters":{}}`, ""},
		{"truncated", false, "{", ""},
		{"cancelled", false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			result := make(chan netip.Addr, 1)
			go func() { result <- resolvedLookup(path)(ctx, 9, "stun.example", tc.v6) }()
			_ = l.(*net.UnixListener).SetDeadline(time.Now().Add(time.Second))
			c, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(time.Second))
			frame, err := bufio.NewReader(c).ReadBytes(0)
			if err != nil {
				t.Fatal(err)
			}
			var request struct {
				Method     string
				Parameters struct {
					Ifindex, Family int
					Name            string
				}
			}
			family := unix.AF_INET
			if tc.v6 {
				family = unix.AF_INET6
			}
			if json.Unmarshal(frame[:len(frame)-1], &request) != nil || request.Method != "io.systemd.Resolve.ResolveHostname" ||
				request.Parameters.Ifindex != 9 || request.Parameters.Name != "stun.example" || request.Parameters.Family != family {
				t.Fatalf("unexpected request %q", frame)
			}
			if tc.body == "" {
				cancel()
			} else if _, err = c.Write(append([]byte(tc.body), 0)); err != nil {
				t.Fatal(err)
			}
			var want netip.Addr
			if tc.want != "" {
				want = netip.MustParseAddr(tc.want)
			}
			select {
			case got := <-result:
				if got != want {
					t.Fatalf("got %v, want %v", got, want)
				}
			case <-time.After(time.Second):
				t.Fatal("resolver did not finish on response or cancellation")
			}
		})
	}
}

func TestLinuxCandidateBinding(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	base, err := stdnet.NewNet()
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("127.0.0.1")
	for _, tc := range []struct {
		name  string
		local map[int][]netip.Addr
		bind  net.IP
		want  int
	}{
		{"scoped", map[int][]netip.Addr{lo.Index: {ip}}, net.IP(ip.AsSlice()), lo.Index},
		{"ambiguous", map[int][]netip.Addr{lo.Index: {ip}, lo.Index + 1: {ip}}, net.IP(ip.AsSlice()), 0},
		{"wildcard", map[int][]netip.Addr{lo.Index: {ip}}, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := candidateInterfaceNet(base, tc.local).ListenUDP("udp4", &net.UDPAddr{IP: tc.bind})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			fd, err := conn.(*net.UDPConn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var got int
			var optErr error
			err = fd.Control(func(s uintptr) { got, optErr = unix.GetsockoptInt(int(s), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX) })
			if optErr == unix.ENOPROTOOPT {
				t.Skip("no SO_BINDTOIFINDEX")
			}
			if err != nil || optErr != nil || got != tc.want {
				t.Fatalf("index %d, expected %d, control %v, sockopt %v", got, tc.want, err, optErr)
			}
		})
	}
}
