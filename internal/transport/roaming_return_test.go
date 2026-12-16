package transport

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v4"
)

// The tests use in-memory packet recorders and simulated public addresses.
func TestReturnPortStillReceivesChecksForLastAdvertisedMapping(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		moving, fixed := roamingPair(t, t.Context())
		defer moving.close()
		defer fixed.close()
		peer := netip.MustParseAddrPort("93.184.216.36:42100")
		server := netip.MustParseAddrPort("93.184.216.35:3478")
		mapped := netip.MustParseAddrPort("93.184.216.34:46001")
		moving.logical = wirePath{&roamSocket{}, peer}
		moving.returns.servers = []netip.AddrPort{server}
		moving.returns.targets = []netip.AddrPort{peer}
		open := func(string) (*roamSocket, error) {
			return &roamSocket{UDPConn: &routeSearchFixture{}, owner: moving, done: make(chan struct{})}, nil
		}
		var cycle returnCycle
		defer cycle.close()
		step := func() { cycle.step(moving, time.Now(), open) }
		step()
		old := cycle.probe
		response := stun.MustBuild(stun.NewTransactionIDSetter(old.discovery.id), stun.BindingSuccess,
			&stun.XORMappedAddress{IP: mapped.Addr().AsSlice(), Port: int(mapped.Port())})
		old.readReturnMapping(response.Raw, server)
		cycle.probeReady(moving, time.Now())
		path := wirePath{old, peer}
		first := moving.challenges[path]
		time.Sleep(pathLifetime - 2*time.Second)
		step()
		if moving.returns.sent != time.Now() {
			t.Fatal("last advertised mapping was not sent")
		}
		time.Sleep(2 * time.Second)
		cycle.refresh(moving, "udp4", time.Now(), open)
		if cycle.probe == old {
			t.Fatal("fresh discovery must still start on schedule")
		}

		// The other side's rate-limited check arrives just after rotation.
		// The prior token has expired. Only a new exchange can prove this path.
		time.Sleep(200 * time.Millisecond)
		send := func(kind byte, body []byte) {
			moving.receiveOn(path, fixed.keys.Load().seal(kind, body), 0)
		}
		send(pathResponse, first.token[:])
		send(pathChallenge, make([]byte, 16))
		fresh, ok := moving.challenges[path]
		if !ok || first.token == fresh.token || moving.physical.socket != nil {
			t.Fatal("no fresh challenge on the last advertised port after rotation")
		}
		send(pathResponse, fresh.token[:])
		if moving.physical != path {
			t.Fatal("fresh proof on the previous port was lost")
		}
		time.Sleep(pathLifetime)
		step()
		if old.retired || cycle.selected != old {
			t.Fatal("discarded the now-active path on next rotation")
		}
	})
}

func TestReturnCycleRetriesOfflineDiscoveryOnNewSocket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := roamingPair(t, t.Context())
		defer r.close()
		server := endpoint("93.184.216.35", 3478)
		addr := endpoint("93.184.216.34", 5110)
		r.returns.servers = []netip.AddrPort{server}
		r.returns.targets = []netip.AddrPort{endpoint("93.184.216.37", 5200)}
		var cycle returnCycle
		defer cycle.close()
		open := func(string) (*roamSocket, error) {
			return &roamSocket{UDPConn: &routeSearchFixture{}, owner: r, done: make(chan struct{})}, nil
		}
		step := func() { cycle.step(r, time.Now(), open) }
		step()
		offline := cycle.probe
		time.Sleep(time.Second)
		step()
		if cycle.probe != offline || len(offline.UDPConn.(*routeSearchFixture).targets()) != 1 {
			t.Fatal("replaced a pending transaction before a reply could arrive")
		}
		time.Sleep(time.Second)
		step()
		if cycle.probe == offline || !offline.retired || cycle.previous != nil {
			t.Fatal("held on to an unadvertised socket from the disconnected network")
		}
		peer := Peer{roam: r}
		if detail := peer.RecoveryDetail(); !strings.Contains(detail, "映射超时") || strings.Contains(detail, server.Addr().String()) {
			t.Fatal("missing or unsafe discovery timeout detail", detail)
		}
		reply := func(s *roamSocket) {
			msg := stun.MustBuild(stun.NewTransactionIDSetter(s.discovery.id), stun.BindingSuccess,
				&stun.XORMappedAddress{IP: addr.Addr().AsSlice(), Port: int(addr.Port())})
			s.readReturnMapping(msg.Raw, server)
		}
		reply(offline)
		if offline.discovery.mapped.IsValid() {
			t.Fatal("retired mapping accepted a late reply")
		}
		reply(cycle.probe)
		if strings.Contains(peer.RecoveryDetail(), "映射超时") {
			t.Fatal("a failed query hid a valid response")
		}
		cycle.probeReady(r, time.Now())
		if cycle.probe.discovery.mapped != addr || r.returns.sent.IsZero() {
			t.Fatal("fresh network did not advertise the new mapping")
		}
	})
}

func TestReturnCycleRechecksAPortOnceBeforeReplacement(t *testing.T) {
	for _, reply := range []bool{true, false} {
		name := "unanswered"
		if reply {
			name = "confirmed"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, _ := roamingPair(t, t.Context())
				defer r.close()
				server := netip.MustParseAddrPort("93.184.216.35:3478")
				alternate := netip.MustParseAddrPort("93.184.216.36:3478")
				mapped := netip.MustParseAddrPort("93.184.216.34:46001")
				peer := netip.MustParseAddrPort("93.184.216.37:41000")
				r.returns.servers = []netip.AddrPort{server, alternate}
				r.returns.targets = []netip.AddrPort{peer}
				open := func(string) (*roamSocket, error) {
					return &roamSocket{UDPConn: &routeSearchFixture{}, owner: r, done: make(chan struct{})}, nil
				}
				var cycle returnCycle
				defer cycle.close()
				step := func() { cycle.step(r, time.Now(), open) }
				step()
				first := cycle.probe
				response := func() []byte {
					return stun.MustBuild(stun.NewTransactionIDSetter(first.discovery.id), stun.BindingSuccess,
						&stun.XORMappedAddress{IP: mapped.Addr().AsSlice(), Port: int(mapped.Port())}).Raw
				}
				prior := response()
				first.readReturnMapping(prior, server)
				time.Sleep(pathLifetime - 2*time.Second)
				step()
				sent := r.returns.sent
				time.Sleep(2 * time.Second)
				step()
				if cycle.probe != first || first.discovery.server != server || first.discovery.mapped.IsValid() {
					t.Fatal("expected a fresh check of the same port and server")
				}
				first.readReturnMapping(prior, server)
				cycle.probeReady(r, time.Now())
				if first.discovery.mapped.IsValid() || !r.returns.sent.Equal(sent) {
					t.Fatal("previous transaction was reused to advertise a stale mapping")
				}
				if reply {
					first.readReturnMapping(response(), server)
					cycle.probeReady(r, time.Now())
					time.Sleep(2 * time.Second)
					step()
					if cycle.probe != first || !r.returns.sent.After(sent) {
						t.Fatal("port was replaced despite fresh confirmation")
					}
					time.Sleep(pathLifetime - 2*time.Second)
				} else {
					time.Sleep(2 * time.Second)
				}
				step()
				if cycle.probe == first || cycle.probe.discovery.server != alternate {
					t.Fatal("expected a bounded retry and rotation to the next service")
				}
			})
		})
	}
}

func TestReturnDiscoveryChecksSourceTransactionAndLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r, _ := roamingPair(t, ctx)
		server := netip.MustParseAddrPort("93.184.216.35:3478")
		mapped := netip.MustParseAddrPort("93.184.216.34:45001")
		tx := stun.NewTransactionID()
		response := func(addr netip.AddrPort, id [stun.TransactionIDSize]byte) []byte {
			return stun.MustBuild(stun.NewTransactionIDSetter(id), stun.BindingSuccess, &stun.XORMappedAddress{IP: net.IP(addr.Addr().AsSlice()), Port: int(addr.Port())}).Raw
		}
		makeSocket := func() *roamSocket {
			return &roamSocket{owner: r, discovery: returnDiscovery{server: server, sent: time.Now(), id: tx}}
		}
		s := makeSocket()
		s.readReturnMapping(response(mapped, stun.NewTransactionID()), server)
		s.readReturnMapping(response(mapped, tx), mapped)
		s.readReturnMapping(response(server, tx), server)
		s.readReturnMapping([]byte("invalid"), server)
		for _, address := range []string{"10.0.0.2:48000", "127.0.0.1:48000", "192.0.2.2:45002", "100.64.0.1:1080", "93.184.216.34:80", "[2001:db8::1]:55001"} {
			s.readReturnMapping(response(netip.MustParseAddrPort(address), tx), server)
		}
		if s.discovery.mapped.IsValid() || s.discoverySource(server) {
			t.Fatal("accepted an unrelated or unusable STUN response")
		}
		s.readReturnMapping(response(mapped, tx), server)
		s.readReturnMapping(response(netip.MustParseAddrPort("93.184.216.34:56001"), tx), server)
		if s.discovery.mapped != mapped || !s.discoverySource(server) {
			t.Fatal("transaction not bound to the first validated result")
		}
		s = makeSocket()
		time.Sleep(pathLifetime)
		s.readReturnMapping(response(mapped, tx), server)
		if s.discovery.mapped.IsValid() {
			t.Fatal("accepted a stale mapping")
		}
		s = makeSocket()
		cancel()
		s.readReturnMapping(response(mapped, tx), server)
		if s.discovery.mapped.IsValid() {
			t.Fatal("accepted a mapping after grant cancellation")
		}
	})
}

func TestReturnHintNeverSubstitutesForProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := roamingPair(t, t.Context())
		srv := netip.MustParseAddrPort("93.184.216.35:3478")
		addr := netip.MustParseAddrPort("93.184.216.34:49111")
		local := netip.MustParseAddrPort("10.0.0.2:21212")
		old := netip.MustParseAddrPort("93.184.216.39:41234")
		own := netip.MustParseAddrPort("93.184.216.36:44321")
		wire := &routeSearchFixture{}
		wifi := &roamSocket{owner: b, UDPConn: wire, bound: local, mapped: true}
		tunnel := &roamSocket{owner: b, UDPConn: &routeSearchFixture{}, bound: netip.MustParseAddrPort("10.1.0.3:10301"), mapped: true}
		tunnel.services.Store(&[]netip.AddrPort{srv})
		b.sockets[local] = wifi
		b.sockets[tunnel.bound] = tunnel
		b.mapped = []netip.AddrPort{old}
		b.logical = wirePath{wifi, old}
		alias := wirePath{tunnel, srv}
		bases := map[candidateEndpoint]netip.AddrPort{{"udp", own.Addr().String(), int(own.Port())}: local}
		makeProbe := func(target netip.AddrPort) []byte {
			return a.keys.Load().seal(pathReturnCheck, appendReturnAddress(make([]byte, 16), target))
		}
		b.enableReturnHints(bases)
		b.receiveOn(alias, makeProbe(addr), 0)
		if b.returns.excluded != nil || b.returns.address.IsValid() {
			t.Fatal("extension enabled for an older peer")
		}
		b.returns.supported = true
		b.enableReturnHints(bases)
		if !slices.Equal(b.returns.servers, []netip.AddrPort{srv}) || !slices.Equal(b.returns.targets, []netip.AddrPort{old}) {
			t.Fatal("lost the verified server or signed mapping")
		}
		bad := makeProbe(addr)
		bad[len(bad)-1] ^= 1
		b.receiveOn(alias, bad, 0)
		b.receiveOn(alias, a.keys.Load().seal(pathReturnCheck, []byte{1}), 0)
		for _, badAddr := range []netip.AddrPort{srv, own, local, netip.MustParseAddrPort("93.184.216.40:53")} {
			b.receiveOn(alias, makeProbe(badAddr), 0)
		}
		if b.returns.address.IsValid() {
			t.Fatal("invalid hint acquired a return candidate")
		}
		packet := makeProbe(addr)
		b.receiveOn(alias, bytes.Clone(packet), 0)
		b.receiveOn(alias, makeProbe(old), 0)
		p := Peer{roam: b}
		if b.returns.address != addr || !strings.Contains(p.RecoveryDetail(), "IPv4") || len(b.challenges) != 0 || len(tunnel.UDPConn.(*routeSearchFixture).targets()) != 0 {
			t.Fatal("hint directly emitted traffic or got replaced by a burst")
		}
		ports := []*roamSocket{wifi, tunnel}
		b.checkReturn(time.Now(), ports)
		b.checkReturn(time.Now(), ports)
		path := wirePath{wifi, addr}
		ch, ok := b.challenges[path]
		if !ok || len(b.challenges) != 1 || !slices.Equal(wire.targets(), []netip.AddrPort{addr}) || b.physical.socket != nil || len(b.confirmed) != 0 {
			t.Fatal("expected exactly one verification and no trusted route")
		}
		reply := func(src wirePath) { b.receiveOn(src, a.keys.Load().seal(pathResponse, ch.token[:]), 0) }
		reply(alias)
		reply(wirePath{tunnel, addr})
		b.receiveOn(path, a.keys.Load().seal(pathResponse, make([]byte, 16)), 0)
		if b.physical.socket != nil {
			t.Fatal("incorrect source, socket or token established a route")
		}
		reply(path)
		if b.physical != path {
			t.Fatal("valid proof did not establish a direct path")
		}
		time.Sleep(pathLifetime)
		b.receiveOn(alias, packet, 0)
		if b.returns.nextCheck(time.Now(), wifi, ports).socket != nil {
			t.Fatal("replay reactivated a stale hint")
		}
		b.close()
		b.receiveOn(alias, makeProbe(old), 0)
		if b.returns.address != addr {
			t.Fatal("accepted a new address after closure")
		}
	})
}
