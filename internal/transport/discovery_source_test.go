package transport

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5/deadline"
	"github.com/pion/webrtc/v4"
)

// A UDP proxy can deliver another machine's datagrams on the STUN
// mapping, reporting the original discovery service as their source.
func TestMappedSocketDoesNotSendPeerChecksBackToDiscoveryService(t *testing.T) {
	a, b := roamingPair(t, t.Context())
	raw := &routeSearchFixture{}
	socket := &roamSocket{owner: b, UDPConn: raw, bound: netip.MustParseAddrPort("198.18.0.1:53100"), queue: make(chan roamPacket, 3), read: deadline.New(), done: make(chan struct{})}
	c := &gatheringSocket{UDPConn: socket, started: true}
	server := netip.MustParseAddrPort("198.18.0.18:3478")
	other := netip.MustParseAddrPort("192.0.2.30:3478")
	query := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	c.recordDiscoveryLocked(server, query)
	c.confirmServer(server, stun.NewTransactionID())
	if socket.discoverySource(server) {
		t.Fatal("unmatched STUN transaction registered a service")
	}
	c.confirmServer(server, query.TransactionID)

	// Both a grant-bound challenge and an ICE request can arrive from
	// the substituted address. Neither may make the service a new peer.
	token := make([]byte, 16)
	bad := a.keys.Load().seal(pathChallenge, token)
	bad[len(bad)-1] ^= 1
	b.receiveOn(wirePath{socket, server}, bad, 0)
	p := &Peer{roam: b, pc: &webrtc.PeerConnection{}, interfaces: map[string]string{"198.18.0.1": "vpn0"}}
	if b.rewritten.Load() != nil || b.inbound.Load() || !strings.Contains(p.WaitingDetail(), "尚未收到") {
		t.Fatal("unauthenticated traffic triggered a network diagnosis")
	}
	b.receiveOn(wirePath{socket, server}, a.keys.Load().seal(pathChallenge, token), 0)
	if dst := raw.targets(); len(dst) != 0 || len(b.challenges) != 0 || len(b.confirmed) != 0 {
		t.Errorf("started a peer exchange with the discovery service: %v", dst)
	}
	if got := p.WaitingDetail(); !strings.Contains(got, "STUN") || !strings.Contains(got, "vpn0") || strings.Contains(got, "198.18.") {
		t.Errorf("expected an interface-only diagnosis, got %q", got)
	}
	scoped := netip.MustParseAddr("fe80::1%vpn0")
	b.rewritten.Store(&scoped)
	p.interfaces["fe80::1"] = "vpn0"
	if got := p.WaitingDetail(); !strings.Contains(got, "vpn0") || strings.Contains(got, "fe80") {
		t.Errorf("missing interface for scoped socket: %q", got)
	}
	p.interfaces["fe80::1"] = ""
	if got := p.WaitingDetail(); strings.Contains(got, "vpn0") || strings.Contains(got, "fe80") {
		t.Errorf("exposed an ambiguous interface or its address: %q", got)
	}
	check := stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.NewUsername("a:b"), stun.NewShortTermIntegrity("test"))
	socket.deliver(check.Raw, net.UDPAddrFromAddrPort(server))
	socket.deliver(check.Raw, net.UDPAddrFromAddrPort(other))
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	defer c.SetReadDeadline(time.Time{})
	n, src, err := c.ReadFrom(make([]byte, 1500))
	if err != nil || n != len(check.Raw) || src.String() != other.String() {
		t.Errorf("wrong ICE source passed to Pion: %v %v", src, err)
	}
	b.rewritten.Store(nil)
	b.receiveOn(wirePath{socket, other}, a.keys.Load().seal(pathChallenge, token), 0)
	if dst := raw.targets(); len(dst) != 2 || dst[0] != other || dst[1] != other {
		t.Errorf("legitimate peer on matching port lost: %v", dst)
	}
	if got := p.WaitingDetail(); !strings.Contains(got, "已收到对端探测") || strings.Contains(got, "STUN") {
		t.Fatal("one-way probe was misdiagnosed", got)
	}
}

func TestMappingMaintenanceIsScopedToConfirmedAdvertisedSockets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r, _ := roamingPair(t, ctx)
		server := netip.MustParseAddrPort("192.0.2.51:3478")
		peer := netip.MustParseAddrPort("198.51.100.31:48131")
		r.mapped = []netip.AddrPort{peer}
		add := func(port uint16, mapped, confirmed bool) (*roamSocket, *routeSearchFixture) {
			addr := netip.AddrPortFrom(netip.MustParseAddr("10.0.1.2"), port)
			wire := &routeSearchFixture{}
			s := &roamSocket{UDPConn: wire, bound: addr, mapped: mapped, done: make(chan struct{})}
			if confirmed {
				s.services.Store(&[]netip.AddrPort{server})
			}
			r.sockets[addr] = s
			return s, wire
		}
		accepted, sent := add(20001, true, true)
		_, unadvertised := add(20002, false, true)
		_, unverified := add(20003, true, false)
		_, other := add(20004, true, true)
		done := make(chan struct{})
		go func() { defer close(done); r.maintainMappings(15 * time.Second) }()
		synctest.Wait()
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if !slices.Equal(sent.targets(), []netip.AddrPort{server, server}) ||
			len(unadvertised.targets()) != 0 || len(unverified.targets()) != 0 {
			t.Fatal("unexpected address or socket in mapping refresh")
		}
		close(accepted.done)
		time.Sleep(15 * time.Second)
		synctest.Wait()
		cancel()
		<-done
		time.Sleep(time.Minute)
		if len(sent.targets()) != 2 || len(other.targets()) != 3 {
			t.Fatal("mapping maintenance outlived socket or grant")
		}
	})
}

func TestRecoveryDetailRequiresRecentAuthenticatedTraffic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := roamingPair(t, t.Context())
		p := &Peer{roam: b}
		probe := func() []byte { return a.keys.Load().seal(pathChallenge, make([]byte, 16)) }
		s := &roamSocket{UDPConn: &routeDatagrams{}}
		server := netip.MustParseAddrPort("192.0.2.1:3478")
		s.services.Store(&[]netip.AddrPort{server})
		path := wirePath{s, netip.MustParseAddrPort("192.0.2.2:45005")}
		b.logical = path
		want := func(part string) {
			t.Helper()
			if got := p.RecoveryDetail(); !strings.Contains(got, part) || strings.Contains(got, "192.0.2.") {
				t.Fatalf("want %q in %q", part, got)
			}
		}
		b.inbound.Store(true) // Initial ICE receipt is irrelevant now.
		b.receiveOn(path, []byte("invalid"), 0)
		want("未成功发出")
		b.challenge(path, time.Now())
		want("未收到对端")
		b.receiveOn(wirePath{s, server}, probe(), 0)
		want("STUN")
		packet := probe()
		b.receiveOn(path, packet, 0)
		want("尚未验证")
		token := b.challenges[path].token
		b.receiveOn(path, a.keys.Load().seal(pathResponse, token[:]), 0)
		want("已验证 UDP")
		time.Sleep(pathLifetime)
		b.receiveOn(path, packet, 0)
		want("未成功发出")
		b.close()
		if p.RecoveryDetail() != "" {
			t.Fatal("reported old probes after closure")
		}
	})
}

func TestIPv6AdviceRequiresAnEstablishedPathAndCurrentIPv4Recovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := roamingPair(t, t.Context())
		defer r.close()
		p := &Peer{roam: r}
		path := wirePath{&roamSocket{}, netip.MustParseAddrPort("[2001:db8::1]:5555")}
		check := func(want bool) {
			t.Helper()
			detail := p.RecoveryDetail()
			if strings.Contains(detail, "IPv6") != want || strings.Contains(detail, "2001:db8:") {
				t.Fatalf("unexpected advice %q", detail)
			}
		}
		r.logical = path
		r.returns.sent = time.Now()
		check(false)
		r.nominated = true
		check(true)
		r.physical = wirePath{&roamSocket{}, netip.MustParseAddrPort("192.0.2.2:4444")}
		check(false)
		r.physical = path
		r.returns.seen = time.Now()
		check(true)
		r.lastProof = time.Now()
		check(false)
		time.Sleep(pathLifetime)
		check(false)
	})
}

func TestMappingCycleRotatesAdvertisedPortsAndSkipsUnusableSources(t *testing.T) {
	r, _ := roamingPair(t, t.Context())
	service := netip.MustParseAddrPort("192.0.2.7:3478")
	for i := range 5 {
		r.mapped = append(r.mapped, netip.AddrPortFrom(netip.MustParseAddr("203.0.113.9"), uint16(40001+i)))
	}
	r.mapped = append(r.mapped, service, netip.MustParseAddrPort("[2001:db8::7]:40006"))
	var fixtures []*routeSearchFixture
	bases := make(map[candidateEndpoint]netip.AddrPort)
	for i := range 4 {
		f := &routeSearchFixture{}
		fixtures = append(fixtures, f)
		base := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.3"), uint16(52000+i))
		s := &roamSocket{UDPConn: f, bound: base, done: make(chan struct{})}
		r.sockets[base] = s
		s.services.Store(&[]netip.AddrPort{service})
		protocol := "udp"
		if i == 3 {
			protocol = "tcp"
		}
		bases[candidateEndpoint{protocol, "198.51.100.3", 43210 + i}] = base
		if i == 2 {
			close(s.done)
		}
	}
	r.markLocalSockets(localICE{bases: bases})
	cycle := r.mappingCycle()
	now := time.Now()
	cycle.probe(r, now)
	if sent := len(fixtures[0].targets()) + len(fixtures[1].targets()); sent == 0 || sent > 8 {
		t.Fatal("unexpected first batch", sent)
	}
	for i := 1; i < 3; i++ {
		cycle.probe(r, now)
	}
	for i, f := range fixtures {
		got := f.targets()
		if i >= 2 {
			if len(got) > 0 {
				t.Errorf("closed or unmapped socket was used: %v", got)
			}
			continue
		}
		if !slices.Equal(got, r.mapped[:5]) {
			t.Errorf("socket %d did not challenge only eligible mapped targets: %v", i, got)
		}
	}
}

func TestMappedSearchSharesBudgetAndStopsWithGrant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r, _ := roamingPair(t, ctx)
		defer r.close()
		v4, v6 := &routeSearchFixture{}, &routeSearchFixture{}
		add := func(f *routeSearchFixture, addr string) {
			base := netip.MustParseAddrPort(addr)
			r.sockets[base] = &roamSocket{UDPConn: f, mapped: true, bound: base}
			for i := range 8 {
				r.mapped = append(r.mapped, netip.AddrPortFrom(base.Addr().Next(), uint16(41000+i)))
			}
		}
		add(v4, "10.0.0.2:51000")
		add(v6, "[2001:db8::2]:51000")
		r.logical = wirePath{&roamSocket{}, netip.MustParseAddrPort("10.0.0.4:32000")}
		var healthy atomic.Bool
		go r.search(healthy.Load)
		synctest.Wait()
		check := func(after time.Duration, want int) {
			t.Helper()
			time.Sleep(after)
			synctest.Wait()
			for _, f := range []*routeSearchFixture{v4, v6} {
				got := f.targets()
				if len(got) != want {
					t.Fatalf("expected %d mapped attempts, got %v", want, got)
				}
				for i, ep := range got {
					if ep.Addr().Is4() != (f == v4) || int(ep.Port()) != 41000+i {
						t.Fatal("wrong family or repeated pair", got)
					}
				}
			}
		}
		check(time.Second, 0)
		check(time.Second, 4)
		check(2*time.Second, 8)
		healthy.Store(true)
		check(2*time.Second, 8)
		cycle := r.mappingCycle()
		cancel()
		cycle.probe(r, time.Now().Add(3*time.Second))
		check(3*time.Second, 8)
	})
}

func TestMappedSocketsProveRoundTripBeforeCarryingData(t *testing.T) {
	_, left, right := fixtureNetwork(t)
	a, b := roamingPair(t, t.Context())
	defer a.close()
	defer b.close()
	// ICE's first pair can't carry any traffic. Only the ports that
	// obtained mappings can actually exchange datagrams on this router.
	endpoint := func(r *roaming, network *interfaceFixture, ip string) *roamSocket {
		t.Helper()
		conn, err := network.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
		if err != nil {
			t.Fatal(err)
		}
		base := normalizeAddrPort(conn.LocalAddr().(*net.UDPAddr).AddrPort())
		s := r.newSocket(conn, true, base)
		t.Cleanup(func() { _ = s.Close() })
		// A port mapped by UPnP has a related address but no discovery service.
		r.markLocalSockets(localICE{bases: map[candidateEndpoint]netip.AddrPort{{"udp", ip, int(base.Port())}: base}})
		r.logical = wirePath{&roamSocket{queue: make(chan roamPacket, 1)}, netip.MustParseAddrPort("192.0.2.8:42000")}
		return s
	}
	one := endpoint(a, left, "10.70.0.11")
	two := endpoint(b, right, "10.70.0.21")
	a.mapped = []netip.AddrPort{two.bound}
	b.mapped = []netip.AddrPort{one.bound}
	if sent, err := a.write(a.logical, []byte("too soon")); sent || err != nil {
		t.Fatalf("sent before a return proof: %v, %v", sent, err)
	}
	// The receiver must reply and send its own check, even if it
	// hasn't started the next search batch yet.
	cycle := a.mappingCycle()
	cycle.probe(a, time.Now())
	proved := func(r *roaming, local, remote *roamSocket) bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.physical == (wirePath{local, remote.bound}) && !r.confirmed[r.physical].IsZero()
	}
	timeout := time.After(3 * time.Second)
	for !proved(a, one, two) || !proved(b, two, one) {
		select {
		case <-timeout:
			t.Fatal("failed to prove the two original mapped ports")
		case <-time.After(5 * time.Millisecond):
		}
	}
	p := &Peer{roam: a, pc: &webrtc.PeerConnection{}}
	if got := p.WaitingDetail(); !strings.Contains(got, "UDP 往返") || p.Connected() {
		t.Fatal("a UDP proof must be distinguished from an established channel", got)
	}
	check := func(from, to *roaming, want string) {
		t.Helper()
		if used, err := from.write(from.logical, []byte(want)); !used || err != nil {
			t.Fatalf("mapped path write: used=%v err=%v", used, err)
		}
		select {
		case got := <-to.logical.socket.queue:
			if string(got.data) != want || got.from.AddrPort() != to.logical.addr {
				t.Fatal("wrong application data or logical ICE source")
			}
		case <-timeout:
			t.Fatal("no data on proven mapped path")
		}
	}
	check(a, b, "request")
	check(b, a, "response")
}
