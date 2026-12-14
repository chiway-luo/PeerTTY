package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v4"
)

func TestAutomaticSTUNScopesFollowEachSystemResolver(t *testing.T) {
	ip := netip.MustParseAddr
	local := map[int][]netip.Addr{1: {ip("192.0.2.8"), ip("2001:db8::8")}, 2: {ip("198.18.0.1")}, 3: {ip("192.0.2.9")}}
	urls := []string{"stun:stun.example:3478"}
	var calls atomic.Int32
	lookup := func(ctx context.Context, index int, host string, v6 bool) netip.Addr {
		calls.Add(1)
		if host != "stun.example" {
			t.Error(host)
		}
		if v6 && index == 0 {
			return netip.Addr{}
		}
		if v6 {
			return ip("2001:db8::11")
		}
		if index == 2 || index == 0 {
			return ip("198.18.0.50")
		}
		return ip("203.0.113.7")
	}
	got, sources := scopedSTUN(t.Context(), urls, local, lookup)
	want := []string{urls[0], "stun:203.0.113.7:3478", "stun:[2001:db8::11]:3478"}
	if !slices.Equal(got, want) || calls.Load() != 6 || len(sources) != 2 {
		t.Fatalf("URLs %v, sources %v, calls %d", got, sources, calls.Load())
	}
	v4 := sources[netip.MustParseAddrPort("203.0.113.7:3478")]
	if len(v4) != 2 || !slices.Contains(v4, local[1][0]) || !slices.Contains(v4, local[3][0]) {
		t.Fatalf("IPv4 sources %v", v4)
	}
	if got := sources[netip.MustParseAddrPort("[2001:db8::11]:3478")]; !slices.Equal(got, local[1][1:]) {
		t.Fatalf("IPv6 sources %v", got)
	}
	if got, _ := scopedSTUN(t.Context(), urls, map[int][]netip.Addr{1: local[1]}, lookup); !slices.Equal(got, urls) || calls.Load() != 6 {
		t.Fatal("single link changed ordinary resolution")
	}
	for _, result := range []netip.Addr{{}, ip("198.18.0.50")} {
		got, sources := scopedSTUN(t.Context(), urls, local, func(context.Context, int, string, bool) netip.Addr { return result })
		if !slices.Equal(got, urls) || len(sources) != 0 {
			t.Fatal("common or missing DNS answers changed the original servers")
		}
	}
}

func TestSTUNComparesWithTheDefaultGatherer(t *testing.T) {
	if withDefaultLookup(nil) != nil {
		t.Fatal("missing OS support should skip extra lookups")
	}
	count := 0
	scoped := netip.MustParseAddr("203.0.113.2")
	lookup := withDefaultLookup(func(context.Context, int, string, bool) netip.Addr { count++; return scoped })
	if got := lookup(t.Context(), 0, "192.0.2.11", false); got.String() != "192.0.2.11" || count != 0 {
		t.Fatalf("default %v / %d", got, count)
	}
	if got := lookup(t.Context(), 7, "stun.example", false); got != scoped || count != 1 {
		t.Fatalf("scoped %v / %d", got, count)
	}
}

type locallyBoundUDP struct {
	*memoryUDP
	addr *net.UDPAddr
}

func (c *locallyBoundUDP) LocalAddr() net.Addr { return c.addr }

func TestScopedDiscoveryUsesOnlyItsOwnInterface(t *testing.T) {
	dst := netip.MustParseAddrPort("203.0.113.7:3478")
	physical := netip.MustParseAddrPort("192.0.2.8:12345")
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	base := &locallyBoundUDP{&memoryUDP{writes: make(chan recordedDatagram, 4)}, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("198.18.0.1:12345"))}
	s := &gatheringSocket{UDPConn: base, ctx: ctx, stop: stop, signaling: &signalingNet{interval: time.Hour, scopedSources: stunSources{dst: {physical.Addr()}}}}
	request := stun.MustBuild(stun.BindingRequest, stun.TransactionID)
	if _, err := s.WriteTo(request.Raw, net.UDPAddrFromAddrPort(dst)); !errors.Is(err, errOtherSTUNInterface) || len(base.writes) != 0 || len(s.servers) != 0 {
		t.Fatalf("off-link discovery sent or registered: %v", err)
	}
	peer := stun.MustBuild(stun.BindingRequest, stun.TransactionID, stun.NewUsername("local:remote"), stun.NewShortTermIntegrity("test"))
	if _, err := s.WriteTo(peer.Raw, net.UDPAddrFromAddrPort(dst)); err != nil || len(base.writes) != 1 {
		t.Fatalf("ICE checks incorrectly filtered: %v", err)
	}
	base.addr = net.UDPAddrFromAddrPort(physical)
	if _, err := s.WriteTo(request.Raw, net.UDPAddrFromAddrPort(dst)); err != nil || len(base.writes) != 2 || len(s.servers) != 1 {
		t.Fatalf("on-link discovery not registered: %v", err)
	}
}
