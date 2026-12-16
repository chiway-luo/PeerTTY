package transport

import (
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pion/transport/v5"
)

// Emulate an allocator that immediately reuses a released source port
// while the gateway still retains a mapping for the previous STUN server.
type recyclingNet struct {
	transport.Net
	seen   atomic.Uint32
	reused *atomic.Bool
}

func (n *recyclingNet) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	if network == "udp4" && addr != nil && addr.Port == 0 && (len(addr.IP) == 0 || addr.IP.IsUnspecified()) {
		for i := range 20 {
			c, err := n.Net.ListenUDP(network, &net.UDPAddr{IP: addr.IP, Port: 6200 + i})
			if err == nil {
				bit := uint32(1) << i
				if n.seen.Or(bit)&bit != 0 {
					n.reused.Store(true)
				}
				return c, nil
			}
		}
	}
	return n.Net.ListenUDP(network, addr)
}

func TestRoamingPortReuse(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_MATRIX") != "1" {
		t.Skip("set PEERTTY_NETWORK_MATRIX=1 to recycle discovery ports")
	}
	for _, v6 := range []bool{false, true} {
		for _, gap := range []int{17, 34} {
			t.Run(fmt.Sprintf("%s/gap%02d", handoverFamily(v6), gap), func(t *testing.T) {
				p := &handoverNetwork{idle: 2400 * time.Millisecond, delay: 45 * time.Millisecond,
					recyclePorts: true, twoServers: true, splitPorts: true, wifiSource: 1, stationSource: 2}
				exerciseHandover(t, handoverCase{network: p, rewritten: true, initialIPv6: v6,
					oldDiscovery: true, mappedPair: true, gap: time.Duration(gap) * time.Second})
			})
		}
	}
}

// Keep the same private IPv4 address on two independent networks. A
// network change notification or a different interface address is not
// required to trigger recovery. Only the virtual sockets see these errors.
func TestRoamingSocketFault(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_STRESS") != "1" {
		t.Skip("set PEERTTY_NETWORK_STRESS=1 to exercise socket failures")
	}
	for _, role := range []string{"device", "controller"} {
		for _, gap := range []int{0, 8} {
			for _, kind := range []string{"old_send", "new_bind", "new_read", "new_send"} {
				t.Run(fmt.Sprintf("%s/gap%d_%s", role, gap, kind), func(t *testing.T) {
					f := &stationFault{kind: kind}
					defer func() {
						t.Logf("socket error %s injected=%d", kind, f.injected.Load())
						if f.injected.Load() < f.minimum() {
							t.Error("socket failure not exercised")
						}
					}()
					p := &handoverNetwork{idle: 2400 * time.Millisecond, delay: 65 * time.Millisecond,
						controllerMoves: role == "controller"}
					exerciseHandover(t, handoverCase{network: p, rewritten: true, mappedPair: true,
						gap: time.Duration(gap) * time.Second, fault: f})
				})
			}
		}
	}
}

type stationFault struct {
	kind     string
	injected atomic.Int64
}

func (f *stationFault) minimum() int64 {
	if f.kind == "old_send" {
		return 1
	}
	return 2
}

// The previous socket no longer owns a route. New sockets may have
// transient errors during reconfiguration. Bound those errors across
// sockets so opening a replacement does not restart the fault.
func (f *stationFault) fail(kind string) bool {
	if f.kind != kind {
		return false
	}
	for {
		n := f.injected.Load()
		if kind != "old_send" && n >= f.minimum() {
			return false
		}
		if f.injected.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

type faultSocket struct {
	transport.UDPConn
	station *movingStation
	onB     bool
}

func (f *stationFault) listen(n *movingStation, onB bool, network string, addr *net.UDPAddr,
	listen func(string, *net.UDPAddr) (transport.UDPConn, error)) (transport.UDPConn, error) {
	if onB && f.fail("new_bind") {
		return nil, os.NewSyscallError("bind", syscall.EADDRNOTAVAIL)
	}
	conn, err := listen(network, addr)
	if err != nil {
		return nil, err
	}
	return &faultSocket{conn, n, onB}, nil
}

func (c *faultSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.onB && c.station.fault.fail("new_read") {
		return 0, nil, os.NewSyscallError("recvfrom", syscall.ECONNRESET)
	}
	return c.UDPConn.ReadFrom(b)
}

func (c *faultSocket) WriteTo(b []byte, dst net.Addr) (int, error) {
	s := c.station
	if !c.onB && (s.offline.Load() || s.moved.Load()) && s.fault.fail("old_send") {
		return 0, os.NewSyscallError("sendto", syscall.ENETDOWN)
	}
	if c.onB && s.fault.fail("new_send") {
		return 0, os.NewSyscallError("sendto", syscall.ENOBUFS)
	}
	return c.UDPConn.WriteTo(b, dst)
}
