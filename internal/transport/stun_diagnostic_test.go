package transport

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/pion/transport/v5/stdnet"
)

func TestDiagnosticRechecksTheSamePortOnConfirmedPaths(t *testing.T) {
	base, err := stdnet.NewNet()
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddr("127.0.0.1")
	names := map[string]string{src.String(): "test0"}
	var seen atomic.Int32
	endpoint := func(mapped int) netip.AddrPort {
		return startFakeSTUN(t, func(from *net.UDPAddr) (net.IP, int, bool) {
			seen.CompareAndSwap(0, int32(from.Port))
			if from.AddrPort().Addr().Unmap() != src || int32(from.Port) != seen.Load() {
				t.Errorf("source port or interface changed: %s", from)
			}
			return net.IPv4(203, 0, 113, 8), mapped, true
		})
	}
	var a stunAttempts
	first := endpoint(42003)
	a.confirm(src, first)
	if len(a.replied) != 0 {
		t.Fatal("private test address selected for public comparison")
	}
	remote := netip.MustParseAddrPort("1.1.1.1:3478")
	a.confirm(src, remote)
	a.confirm(src, remote)
	if len(a.replied[src]) != 1 {
		t.Fatal("counted one server twice")
	}
	if msg, changed := a.compare(t.Context(), base, names); msg != "" || changed {
		t.Fatal(msg)
	}
	// Stand in for two verified STUN responses without
	// contacting external services in the test.
	a.replied[src] = []netip.AddrPort{first, endpoint(42004)}
	msg, changed := a.compare(t.Context(), base, names)
	if !changed || msg != "test0 映射端口随目的地变化" || seen.Load() == 0 {
		t.Fatalf("unexpected comparison: %q %v", msg, changed)
	}
}
