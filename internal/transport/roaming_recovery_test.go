package transport

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestReturnHintArrivesBeforeLocalLossIsDetected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, peer := roamingPair(t, t.Context())
		defer peer.close()
		defer r.close()
		wire := &routeSearchFixture{}
		local := &roamSocket{owner: r, bound: endpoint("10.1.0.2", 4000), UDPConn: wire, mapped: true}
		tunnel := &roamSocket{owner: r, bound: endpoint("10.2.0.2", 4001), UDPConn: &routeSearchFixture{}, mapped: true}
		server := endpoint("93.184.216.35", 3478)
		tunnel.services.Store(&[]netip.AddrPort{server})
		r.sockets[local.bound], r.sockets[tunnel.bound] = local, tunnel
		r.logical = wirePath{local, endpoint("93.184.216.36", 5010)}
		r.returns.supported = true
		r.enableReturnHints(nil)
		var healthy atomic.Bool
		healthy.Store(true)
		go r.searchWith(healthy.Load, func(string) (*roamSocket, error) { return nil, errors.New("offline") })
		synctest.Wait()
		addr := endpoint("93.184.216.37", 5020)
		data := peer.keys.Load().seal(pathReturnCheck, appendReturnAddress(make([]byte, 16), addr))
		r.receiveOn(wirePath{tunnel, server}, data, 0)
		time.Sleep(pathSearchInterval)
		synctest.Wait()
		if len(wire.targets()) != 0 {
			t.Fatal("probed an unverified hint on a healthy connection")
		}
		healthy.Store(false)
		r.signalReturn()
		synctest.Wait()
		if got := wire.targets(); len(got) != 1 || got[0] != addr || r.physical.socket != nil {
			t.Fatal("lost the early hint or accepted it without verification")
		}
		healthy.Store(true)
		time.Sleep(pathSearchInterval)
		synctest.Wait()
		if r.returns.address.IsValid() {
			t.Fatal("an attempted hint survived recovery")
		}
	})
}

func TestRebindingRequiresFreshReturnProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := roamingPair(t, t.Context())
		defer r.close()
		local := netip.MustParseAddrPort("192.0.2.4:15001")
		peer := netip.MustParseAddrPort("198.51.100.2:15002")
		moved := netip.MustParseAddrPort("198.51.100.2:15003")
		service := netip.MustParseAddrPort("192.0.2.10:3478")
		wire := &routeSearchFixture{}
		s := &roamSocket{UDPConn: wire, bound: local}
		s.services.Store(&[]netip.AddrPort{service})
		r.sockets[local] = s
		r.logical = wirePath{s, peer}
		r.observeRebinding(local, moved, time.Now())
		r.nominated = true
		r.observeRebinding(peer, moved, time.Now())
		r.observeRebinding(local, peer, time.Now())
		r.observeRebinding(local, service, time.Now())
		r.observeRebinding(local, netip.MustParseAddrPort("127.0.0.1:12345"), time.Now())
		if r.observed.socket != nil {
			t.Fatal("remembered a premature, unrelated or discovery endpoint")
		}
		r.observeRebinding(local, moved, time.Now())
		var up atomic.Bool
		up.Store(true)
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.searchWith(up.Load, func(string) (*roamSocket, error) { return nil, errors.New("offline") })
		}()
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if len(wire.targets()) != 0 {
			t.Fatal("new address displaced a healthy ICE path")
		}
		up.Store(false)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		want := wirePath{s, moved}
		r.mu.Lock()
		_, pending := r.challenges[want]
		switched := r.physical.socket != nil || len(r.confirmed) != 0
		r.mu.Unlock()
		if !pending || switched {
			t.Fatal("a changed source requires an independent challenge before use")
		}
		time.Sleep(2 * pathLifetime)
		synctest.Wait()
		r.close()
		<-done
		if _, ok := r.challenges[want]; ok {
			t.Fatal("kept probing an expired ICE observation")
		}
	})
}

func TestRecoveryRetainsSelectedSocketUntilReplacement(t *testing.T) {
	r, _ := roamingPair(t, t.Context())
	var spares recoverySockets
	open := func(string) (*roamSocket, error) {
		return &roamSocket{UDPConn: &socketLifecycleFixture{}, done: make(chan struct{})}, nil
	}
	now := time.Now()
	spares.refresh(r, "udp4", now, open)
	first := spares.probe
	dst := netip.MustParseAddrPort("198.51.100.1:12121")
	r.physical = wirePath{first, dst}
	spares.refresh(r, "udp4", now.Add(pathLifetime), open)
	second := spares.probe
	if second == first || spares.selected != first || first.retired {
		t.Fatal("refresh discarded the selected data socket")
	}
	r.physical = wirePath{second, dst}
	old := wirePath{first, dst}
	r.challenges[old] = routeChallenge{issued: now}
	r.confirmed[old] = now
	spares.refresh(r, "udp4", now.Add(2*pathLifetime), open)
	r.challenge(old, now.Add(3*pathLifetime))
	if !first.retired || second.retired || len(r.challenges) != 0 || len(r.confirmed) != 0 {
		t.Fatal("retired socket retained proof or was probed again")
	}
	third := spares.probe
	spares.refresh(r, "udp4", now.Add(3*pathLifetime), func(string) (*roamSocket, error) {
		return nil, errors.New("offline")
	})
	if spares.selected != second || spares.probe != third {
		t.Fatal("failed refresh discarded open sockets")
	}
	spares.close()
	for _, socket := range []*roamSocket{first, second, third} {
		if socket.UDPConn.(*socketLifecycleFixture).closes != 1 {
			t.Fatal("spare socket was not closed exactly once")
		}
	}
}

func TestPreviousReturnPortExpiresAndDoesNotAdvertiseAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := roamingPair(t, t.Context())
		defer r.close()
		peer := netip.MustParseAddrPort("93.184.216.36:44100")
		mapped := netip.MustParseAddrPort("93.184.216.34:44500")
		original := &socketLifecycleFixture{}
		sock := &roamSocket{UDPConn: original, done: make(chan struct{}), owner: r}
		sock.discovery = returnDiscovery{mapped: mapped, sent: time.Now()}
		r.returns.targets = []netip.AddrPort{peer}
		path := wirePath{sock, peer}
		r.challenge(path, time.Now())
		open := func(string) (*roamSocket, error) {
			return &roamSocket{UDPConn: &socketLifecycleFixture{}, done: make(chan struct{}), owner: r}, nil
		}
		s := recoverySockets{probe: sock}
		defer s.close()
		time.Sleep(2 * time.Second)
		s.refresh(r, "udp4", time.Now(), open)
		if s.previous != sock || sock.discovery.mapped.IsValid() || original.closes != 0 {
			t.Fatal("previously advertised port should only be listening for replies")
		}
		r.challenge(path, time.Now())
		if !r.returns.sent.Equal(time.Now().Add(-2 * time.Second)) {
			t.Fatal("a new check reused the old mapping")
		}
		time.Sleep(pathLifetime - 2*time.Second)
		s.retireUnused(r, time.Now(), nil)
		if _, pending := r.challenges[path]; pending || s.previous != nil || !sock.retired || original.closes != 1 {
			t.Fatal("unanswered port outlived the last hint's response window")
		}
	})
}

func TestFailedReturnHintDoesNotKeepAnExtraSocket(t *testing.T) {
	r, _ := roamingPair(t, t.Context())
	defer r.close()
	wire := &socketLifecycleFixture{writeErr: errors.New("offline")}
	sock := &roamSocket{UDPConn: wire, done: make(chan struct{}), owner: r}
	peer := netip.MustParseAddrPort("93.184.216.36:44100")
	sock.discovery = returnDiscovery{mapped: netip.MustParseAddrPort("93.184.216.34:44500"), sent: time.Now()}
	r.returns.targets = []netip.AddrPort{peer}
	r.challenge(wirePath{sock, peer}, time.Now())
	var s recoverySockets
	s.retireUnused(r, time.Now(), sock)
	if wire.writes != 1 || wire.closes != 1 || s.previous != nil || !r.returns.sent.IsZero() {
		t.Fatal("failed advertisement retained a socket")
	}
}

func TestNewOutageRefreshesRecoverySocket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := roamingPair(t, t.Context())
		defer r.close()
		r.logical = wirePath{&roamSocket{UDPConn: &routeSearchFixture{}}, netip.MustParseAddrPort("192.0.2.3:15000")}
		var up atomic.Bool
		up.Store(true)
		var opens atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.searchWith(up.Load, func(string) (*roamSocket, error) {
				opens.Add(1)
				return &roamSocket{UDPConn: &routeSearchFixture{}, done: make(chan struct{})}, nil
			})
		}()
		synctest.Wait()
		for _, step := range []struct {
			online bool
			count  int32
		}{{true, 0}, {false, 1}, {false, 1}, {true, 1}, {false, 2}} {
			up.Store(step.online)
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if opens.Load() != step.count {
				t.Fatalf("opened %d sockets, want %d", opens.Load(), step.count)
			}
		}
		r.close()
		<-done
	})
}
