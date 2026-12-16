package transport

import (
	"net"
	"testing"
	"time"

	"github.com/pion/transport/v5"
)

func TestDiscoveryAvoidsReassigningARecentPortToAnotherService(t *testing.T) {
	var ports discoveryPorts
	now := time.Now()
	a, b := endpoint(service, 3478), endpoint(secondService, 3478)
	if !ports.reserve(6200, a, now) || ports.reserve(6200, b, now) || !ports.reserve(6201, b, now) {
		t.Fatal("allowed two discovery destinations to share a recent source port")
	}
	used := now.Add(time.Second)
	if !ports.reserve(6200, a, used) || ports.reserve(6200, b, used.Add(2*time.Minute)) {
		t.Fatal("an active search reassigned a port during a prolonged outage")
	}
	used = used.Add(2 * time.Minute)
	ports.release(used)
	ports.release(used.Add(10 * time.Second))
	if ports.reserve(6200, b, used.Add(time.Minute-time.Millisecond)) ||
		!ports.reserve(6200, b, used.Add(time.Minute)) {
		t.Fatal("retention did not expire one minute after the search ended")
	}
	for i := range len(ports) {
		if !ports.reserve(uint16(6300+i), a, used.Add(time.Minute+time.Duration(i+1)*time.Second)) {
			t.Fatal("new source port rejected")
		}
	}
	if !ports.reserve(6200, a, used.Add(90*time.Second)) || ports.reserve(6301, b, used.Add(90*time.Second)) {
		t.Fatal("did not evict the oldest entry")
	}
}

type discoveryBinding struct {
	socketLifecycleFixture
	port int
}

func (c *discoveryBinding) LocalAddr() net.Addr { return &net.UDPAddr{Port: c.port} }
func (c *discoveryBinding) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, net.ErrClosed
}

func TestDiscoveryReleasesRejectedBindings(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ports []int
		want  int
	}{
		{"second bind succeeds", []int{6200, 6205}, 6205},
		{"bind error after conflict", []int{6200, -1}, 0},
		{"invalid binding", []int{0}, 0},
		{"bounded retries", []int{6200, 6201, 6202, 6203, 6204}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var search returnSearch
			now := time.Now()
			for port := 6200; port < 6205; port++ {
				search.recentPorts.reserve(uint16(port), endpoint(service, 3478), now)
			}
			var sockets []*discoveryBinding
			binds := 0
			r := &roaming{done: make(chan struct{})}
			defer close(r.done)
			r.listen = func(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
				if network != "udp4" || addr.Port != 0 || len(addr.IP) != 0 || binds >= len(tc.ports) {
					t.Fatal("unexpected bind")
				}
				for _, s := range sockets {
					if s.closes != 0 {
						t.Fatal("released a rejected port before binding its replacement")
					}
				}
				port := tc.ports[binds]
				binds++
				if port < 0 {
					return nil, net.ErrClosed
				}
				s := &discoveryBinding{port: port}
				sockets = append(sockets, s)
				return s, nil
			}
			open := search.discoveryOpener(r, endpoint(secondService, 3478), now, nil)
			s, err := open("udp4")
			if binds != len(tc.ports) {
				t.Fatalf("made %d bind attempts, want %d", binds, len(tc.ports))
			}
			if tc.want != 0 {
				if err != nil || s == nil || s.LocalAddr().(*net.UDPAddr).Port != tc.want || sockets[len(sockets)-1].closes != 0 {
					t.Fatalf("did not keep the first usable socket: %v", err)
				}
				s.Close()
			} else if err == nil || s != nil {
				t.Fatal("expected discovery bind failure")
			}
			for _, socket := range sockets {
				if socket.closes != 1 || socket.writes != 0 {
					t.Fatalf("port %d: %d closes, %d writes", socket.port, socket.closes, socket.writes)
				}
			}
		})
	}
}
