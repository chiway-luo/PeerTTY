package transport

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v4"
)

func TestReturnOldExitRotatesAfterOneWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := roamingPair(t, t.Context())
		defer r.close()
		old := endpoint("93.184.216.38", 4123)
		server := endpoint("93.184.216.35", 3478)
		r.returns.excluded = map[netip.Addr]bool{old.Addr(): true}
		r.returns.servers = []netip.AddrPort{server}
		r.returns.targets = []netip.AddrPort{endpoint("93.184.216.36", 5123)}
		open := func(string) (*roamSocket, error) {
			return &roamSocket{UDPConn: &routeSearchFixture{}, owner: r, done: make(chan struct{})}, nil
		}
		var cycle returnCycle
		defer cycle.close()
		step := func() { cycle.step(r, time.Now(), open) }
		step()
		first := cycle.probe
		first.discovery.mapped = old
		time.Sleep(pathLifetime - pathSearchInterval)
		step()
		until := first.discovery.listenUntil
		if cycle.probe != first || !until.After(time.Now()) {
			t.Fatal("a new port on the original public IP needs its full first attempt")
		}
		time.Sleep(pathSearchInterval)
		step()
		if cycle.probe == first || first.retired || cycle.previous != first || first.discovery.listenUntil != until {
			t.Fatal("expected a fresh socket while keeping the last advertised port reachable")
		}
		time.Sleep(time.Until(until))
		cycle.retireUnused(r, time.Now(), nil)
		if !first.retired {
			t.Fatal("unselected old port stayed open beyond its response window")
		}
	})
}

func TestPairedOldExitRefreshPreservesPendingReceivers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := roamingPair(t, t.Context())
		defer r.close()
		h := &r.returns
		h.paired = true
		old := endpoint("93.184.216.38", 4123)
		h.excluded = map[netip.Addr]bool{old.Addr(): true}
		h.servers = []netip.AddrPort{endpoint("93.184.216.35", 3478), endpoint("93.184.216.40", 3478)}
		h.targets = []netip.AddrPort{endpoint("93.184.216.36", 5123)}
		open := func(string) (*roamSocket, error) {
			return &roamSocket{UDPConn: &routeSearchFixture{}, owner: r, done: make(chan struct{})}, nil
		}
		var cycles returnSearch
		defer cycles.close()
		step := func() {
			cycles.retireUnused(r, time.Now())
			cycles.step(r, time.Now(), open)
		}
		step()
		first, other := cycles.ports[0].probe, cycles.ports[1].probe
		first.discovery.mapped = old
		other.discovery.mapped = endpoint("93.184.216.34", 4124)
		cycles.probeReady(r, time.Now())
		for range 2 {
			time.Sleep(pathSearchInterval)
			step()
			if cycles.ports[0].probe != first || cycles.ports[1].probe != other {
				t.Fatal("a socket was retired before three probe intervals")
			}
		}
		until := first.discovery.listenUntil
		time.Sleep(pathSearchInterval)
		step()
		next := cycles.ports[0].probe
		if next == first || cycles.ports[1].probe != other {
			t.Fatal("only the original exit should get an early refresh")
		}
		next.discovery.mapped = old
		cycles.probeReady(r, time.Now())
		for range 3 {
			time.Sleep(pathSearchInterval)
			step()
			if cycles.ports[0].probe != next || cycles.ports[0].previous != first || first.retired || first.discovery.listenUntil != until {
				t.Fatal("a second early refresh displaced a pending receiver")
			}
		}
		time.Sleep(time.Until(until))
		cycles.retireUnused(r, time.Now())
		if !first.retired || next.retired {
			t.Fatal("only the expired receiver should be retired")
		}
	})
}

func TestBothServicesCanLeaveAStaleExitWithoutDroppingReceivers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := roamingPair(t, t.Context())
		defer r.close()
		oldIP := netip.MustParseAddr("93.184.216.38")
		r.returns = returnHints{paired: true, bundle: true, excluded: map[netip.Addr]bool{oldIP: true},
			servers: []netip.AddrPort{endpoint("93.184.216.35", 3478), endpoint("93.184.216.40", 3478)},
			targets: []netip.AddrPort{endpoint("93.184.216.36", 5123)}}
		open := func(string) (*roamSocket, error) {
			return &roamSocket{UDPConn: &routeSearchFixture{}, owner: r, done: make(chan struct{})}, nil
		}
		var search returnSearch
		defer search.close()
		step := func() {
			search.retireUnused(r, time.Now())
			search.step(r, time.Now(), open)
		}
		mapPorts := func(ip netip.Addr, port uint16) [2]*roamSocket {
			pair := [2]*roamSocket{search.ports[0].probe, search.ports[1].probe}
			for i, s := range pair {
				s.discovery.mapped = netip.AddrPortFrom(ip, port+uint16(i))
			}
			search.probeReady(r, time.Now())
			return pair
		}
		ticks := func(n int) {
			for range n {
				time.Sleep(pathSearchInterval)
				step()
			}
		}
		step()
		first := mapPorts(oldIP, 4200)
		ticks(3)
		second := mapPorts(oldIP, 4300)
		ticks(2)
		third := mapPorts(netip.MustParseAddr("93.184.216.34"), 4400)
		for i, cycle := range search.ports {
			if first[i] == second[i] || second[i] == third[i] || cycle.previous != second[i] || cycle.older != first[i] {
				t.Fatal("failed to leave the stale network together")
			}
			if first[i].retired || second[i].retired || first[i].discovery.mapped.IsValid() || second[i].discovery.mapped.IsValid() {
				t.Fatal("old receivers must be reachable but no longer advertised")
			}
		}
		for _, pair := range [][2]*roamSocket{first, second} {
			until := pair[0].discovery.listenUntil
			if !until.After(time.Now()) || until.Sub(time.Now()) > pathLifetime {
				t.Fatal("unexpected response deadline")
			}
			time.Sleep(time.Until(until))
			search.retireUnused(r, time.Now())
			if !pair[0].retired || !pair[1].retired || third[0].retired || third[1].retired {
				t.Fatal("did not retire exactly the expired receivers")
			}
		}
	})
}

func TestMigratedApplicationRecordsUseBoundedIdenticalCopies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a, b := roamingPair(t, ctx)
		defer a.close()
		defer b.close()
		a.startupDone.Store(true) // a long-running terminal after the handshake
		a.logical = wirePath{&roamSocket{}, endpoint("192.0.2.10", 4100)}
		a.nominated = true
		queue := make(chan roamPacket, 3)
		b.logical = wirePath{&roamSocket{queue: queue}, endpoint("192.0.2.11", 4101)}
		out := &startupUDPFixture{}
		path := wirePath{&roamSocket{UDPConn: out}, endpoint("198.51.100.10", 5200)}
		prove := func(p wirePath) {
			a.challenge(p, time.Now())
			ch, ok := a.challenges[p]
			if !ok {
				t.Fatal("missing challenge")
			}
			a.receiveOn(p, b.keys.Load().seal(pathResponse, ch.token[:]), 0)
			if a.physical != p {
				t.Fatal("expected the verified path to be selected")
			}
		}
		record := startupRecord()
		record[0] = 23
		if used, _ := a.write(a.logical, record); used || len(out.data) != 0 {
			t.Fatal("data before independent validation")
		}
		prove(path)
		send := func(data []byte, want int) [][]byte {
			t.Helper()
			start := len(out.data)
			used, err := a.write(a.logical, data)
			if !used || err != nil || len(out.data)-start != want {
				t.Fatalf("used=%t err=%v datagrams=%d want=%d", used, err, len(out.data)-start, want)
			}
			wire := out.data[start:]
			if want == 2 && (!bytes.Equal(wire[0], wire[1]) || out.to[start].String() != out.to[start+1].String()) {
				t.Fatal("a copy changed the sequence, ciphertext or destination")
			}
			return wire
		}
		send(startupRecord(), 1)
		send([]byte{23, 0xfe, 0xfd}, 1)
		send(append(bytes.Clone(record), make([]byte, startupDatagramMax)...), 1)
		check := stun.MustBuild(stun.TransactionID, stun.BindingRequest,
			stun.NewUsername("fixture:peer"), stun.NewShortTermIntegrity("test")).Raw
		reply := stun.MustBuild(stun.TransactionID, stun.BindingSuccess, stun.NewShortTermIntegrity("test")).Raw
		send(stun.MustBuild(stun.TransactionID, stun.BindingRequest).Raw, 1)
		send(stun.MustBuild(stun.TransactionID, stun.BindingSuccess).Raw, 1)
		send(stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.NewShortTermIntegrity("test")).Raw, 1)
		send(stun.MustBuild(stun.TransactionID, stun.BindingRequest,
			stun.NewUsername(string(make([]byte, iceCopyMax))), stun.NewShortTermIntegrity("test")).Raw, 1)
		for range 2 {
			send(check, 2)
			send(reply, 2)
		}
		send(check, 1)
		send(reply, 1)
		b.confirmed[path] = time.Now()
		for i := range 4 {
			wire := send(record, 2)
			if i != 0 { // lose only the first datagram of the first record
				b.receiveOn(path, wire[0], 0)
			}
			b.receiveOn(path, wire[1], 0)
			if len(queue) != 1 || !bytes.Equal((<-queue).data, record) {
				t.Fatal("a lost datagram or duplicate changed application delivery")
			}
		}
		time.Sleep(pathSearchInterval)
		prove(path)
		send(record, 1) // a keepalive must not reopen the budget
		time.Sleep(5 * time.Second)
		alternate := wirePath{path.socket, endpoint("198.51.100.11", 5201)}
		prove(alternate)
		send(record, 1) // switching quickly shares the same budget
		send(check, 1)
		send(reply, 1)
		time.Sleep(5 * time.Second)
		prove(path)
		send(record, 2)
		send(check, 2)
		time.Sleep(pathLifetime)
		send(reply, 1)
		send(record, 1)
		prove(alternate)
		cancel()
		send(record, 1) // permit final revocation traffic, without extra copies
		send(check, 1)
	})
}
