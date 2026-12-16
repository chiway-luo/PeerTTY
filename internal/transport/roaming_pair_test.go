package transport

import (
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/webrtc/v4"
)

func TestReturnPairRequiresBothSignedCapabilities(t *testing.T) {
	r, _ := roamingPair(t, t.Context())
	defer r.close()
	base := fixtureSessionHeader + fixtureDataMedia + "a=candidate:1 1 udp 100 93.184.216.34 5001 typ srflx raddr 10.0.3.2 rport 5000\r\n"
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{base, false}, {base + "a=" + returnAttribute + ":1\r\n", false},
		{base + "a=" + returnPairAttribute + ":1\r\n", false},
		{r.advertise(base), true},
	} {
		remote, err := prepareRemoteICE(&webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: tc.raw})
		if err != nil {
			t.Fatal(err)
		}
		r.setRemote(remote, false)
		if r.returns.paired != tc.want {
			t.Fatal("unexpected support for dual discovery")
		}
	}
}

func TestReturnPairSharesOneAddressAndOneRateLimit(t *testing.T) {
	now := time.Now()
	a, b, c := endpoint("93.184.216.34", 4011), endpoint("93.184.216.34", 4012), endpoint("93.184.216.34", 4013)
	d := endpoint("93.184.216.36", 4012)
	h := returnHints{excluded: map[netip.Addr]bool{}}
	if !h.observe(a, now) || h.observe(b, now) {
		t.Fatal("legacy peer acquired a second port")
	}
	h.paired = true
	if h.observe(d, now) || !h.observe(b, now) || h.observe(a, now) || h.observe(b, now) || h.observe(c, now) || h.observe(d, now) {
		t.Fatal("additional port must be unique, on the same address, and rate limited")
	}
	first, second := &roamSocket{}, &roamSocket{}
	ports := []*roamSocket{first, second}
	// Alternation must cover the whole product, including the diagonal.
	for i, want := range []wirePath{{first, a}, {first, b}, {second, a}, {second, b}} {
		at := now.Add(time.Duration(i) * pathSearchInterval)
		if got := h.nextCheck(at, nil, ports); got != want {
			t.Fatalf("skipped pair %d", i)
		}
		if h.nextCheck(at.Add(pathSearchInterval-time.Nanosecond), nil, ports).socket != nil {
			t.Fatal("second port multiplied the probe budget")
		}
	}
	h.observe(b, now.Add(pathLifetime-time.Second))
	if got := h.nextCheck(now.Add(pathLifetime), nil, ports); got.addr != b {
		t.Fatal("did not skip expired primary")
	}
	if !h.observe(d, now.Add(pathLifetime)) || h.other.address.IsValid() {
		t.Fatal("old IP survived a change of network")
	}
	h.clearObservation()
	if h.nextCheck(now.Add(2*pathLifetime), nil, ports).socket != nil {
		t.Fatal("probe after recovery")
	}
}

func TestReturnPairCoversOrdinaryMappingsBeforeReserves(t *testing.T) {
	now := time.Now()
	a, b := endpoint("93.184.216.34", 4011), endpoint("93.184.216.34", 4012)
	socket := func(ip string, port int) *roamSocket { return &roamSocket{bound: endpoint(ip, port)} }
	tunnel, wifi := "10.1.0.2", "10.2.0.2"
	first, second := socket(wifi, 5210), socket(wifi, 5211)
	alias := socket(tunnel, 5110)
	reserve := socket(wifi, 5310)
	h := returnHints{
		paired: true, excluded: map[netip.Addr]bool{}, aliased: alias.bound.Addr(),
		local: []wirePath{{socket: reserve}, {socket: socket(wifi, 5311)}},
		hosts: []*roamSocket{socket(wifi, 5410)},
	}
	sources := []*roamSocket{alias, socket(tunnel, 5111), first, second}
	original := slices.Clone(sources)
	if !h.observe(a, now) {
		t.Fatal("missing primary")
	}
	for i, want := range []wirePath{{first, a}, {first, b}, {second, a}, {second, b}, {reserve, a}} {
		at := now.Add(time.Duration(i) * pathSearchInterval)
		if i == 1 && !h.observe(b, at.Add(-time.Millisecond)) {
			t.Fatal("missing delayed second hint")
		}
		if got := h.nextCheck(at, alias, sources); got != want {
			t.Fatalf("missed pair at step %d", i)
		}
	}
	if !slices.Equal(original, sources) {
		t.Fatal("changed the regular ICE probe rotation")
	}
}

func TestReturnPairLateHintCatchesUpBeforeAnotherReserve(t *testing.T) {
	now := time.Now()
	a, b := endpoint("93.184.216.34", 4011), endpoint("93.184.216.34", 4012)
	port := func(n int) *roamSocket { return &roamSocket{bound: endpoint("10.2.0.2", n)} }
	first, second := port(5201), port(5202)
	one, two := port(5301), port(5302)
	h := returnHints{paired: true, excluded: map[netip.Addr]bool{},
		local: []wirePath{{socket: one}, {socket: two}}}
	sources := []*roamSocket{first, second}
	if !h.observe(a, now) {
		t.Fatal("primary hint rejected")
	}
	// Both ordinary sockets on a have already been tried by the time b
	// reaches the VPN. The only working pair may be (second,b).
	want := []wirePath{{first, a}, {second, a}, {one, a}, {first, b}, {second, b}, {two, a}, {one, b}}
	for i, expected := range want {
		at := now.Add(time.Duration(i) * pathSearchInterval)
		if i == 3 && !h.observe(b, at.Add(-time.Second)) {
			t.Fatal("late hint rejected")
		}
		h.observe(a, at)
		if got := h.nextCheck(at, nil, sources); got != expected {
			t.Fatalf("wrong source or destination after %v", at.Sub(now))
		}
		if h.nextCheck(at.Add(pathSearchInterval-time.Nanosecond), nil, sources).socket != nil {
			t.Fatal("late hint bypassed the shared limit")
		}
	}
}

func TestPairedTargetsSpreadFirstBatchAcrossSignedExits(t *testing.T) {
	const wifi, tunnel = "93.184.216.36", "93.184.216.37"
	h := returnHints{remote: []netip.AddrPort{endpoint(wifi, 5010), endpoint(wifi, 5011)}}
	h.targets = append(slices.Clone(h.remote), endpoint(wifi, 5020), endpoint(wifi, 5021))
	for i := range 6 {
		h.targets = append(h.targets, endpoint(tunnel, 5030+i))
	}
	signed := slices.Clone(h.targets)
	both := h.pairedTargets()
	for i, order := range both {
		if len(order) != len(signed) {
			t.Fatal("changed signed destinations")
		}
		for _, dst := range signed {
			if !slices.Contains(order, dst) {
				t.Fatal("skipped destination", dst)
			}
		}
		for _, dst := range []netip.AddrPort{h.remote[i], endpoint(wifi, 5020+i), endpoint(tunnel, 5030+i)} {
			if !slices.Contains(order[:4], dst) {
				t.Fatalf("port %d missed %v on first batch", i, dst)
			}
		}
		for _, dst := range signed[:4] {
			if !slices.Contains(order[:8], dst) {
				t.Fatalf("port %d needs more than two ticks to cover Wi-Fi", i)
			}
		}
	}
	if !slices.Equal(signed, h.targets) {
		t.Fatal("reordered authentication list")
	}
	for _, dst := range signed {
		if !slices.Contains(both[0][:8], dst) && !slices.Contains(both[1][:8], dst) {
			t.Fatal("both sockets postponed the same signed port beyond two batches", dst)
		}
	}
}

func TestPairedTargetsCoverEachGroupBeforeRepeating(t *testing.T) {
	for n := 1; n <= 32; n++ {
		var h returnHints
		for j := range n {
			h.targets = append(h.targets, endpoint("93.184.216.37", 5000+j))
		}
		a := h.pairedTargets()
		half := (n + 1) / 2
		for _, dst := range h.targets {
			if !slices.Contains(a[0][:half], dst) && !slices.Contains(a[1][:half], dst) {
				t.Fatalf("port %d missed the first rotation across %d signed targets", dst.Port(), n)
			}
			if !slices.Contains(a[0], dst) || !slices.Contains(a[1], dst) {
				t.Fatalf("port %d missed one socket across %d signed targets", dst.Port(), n)
			}
		}
	}
}

func TestAuthenticatedChallengeTriggersOneRetryOnSignedPort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, peer := roamingPair(t, t.Context())
		defer r.close()
		defer peer.close()
		wire := &routeSearchFixture{}
		s := &roamSocket{owner: r, UDPConn: wire}
		s.discovery = returnDiscovery{mapped: endpoint("93.184.216.34", 4020), sent: time.Now()}
		dst := endpoint("93.184.216.37", 5100)
		r.returns.targets = []netip.AddrPort{dst}
		path := wirePath{s, dst}
		r.challenge(path, time.Now())
		ch := r.challenges[path]
		send := func() { r.receiveOn(path, peer.keys.Load().seal(pathChallenge, make([]byte, 16)), 0) }
		time.Sleep(10 * time.Millisecond)
		send()
		retry := r.challenges[path]
		if wire.writes != 3 || !retry.triggered || ch.token != retry.token || ch.issued != retry.issued || r.physical.socket != nil {
			t.Fatal("a reciprocal check should retry the outstanding token once without proving a route")
		}
		send()
		if wire.writes != 4 || r.challenges[path] != retry {
			t.Fatal("extra challenge triggered a second early retry")
		}
	})
}

func TestReturnSearchBoundsDiscoveryAndCleansUpBothPorts(t *testing.T) {
	for _, tc := range []struct {
		name           string
		paired         bool
		services, want int
	}{
		{"legacy", false, 2, 1}, {"one service", true, 1, 1}, {"two services", true, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, _ := roamingPair(t, t.Context())
				defer r.close()
				h := &r.returns
				h.paired = tc.paired
				h.servers = []netip.AddrPort{endpoint("93.184.216.35", 3478), endpoint("93.184.216.36", 3478)}[:tc.services]
				for i := range 8 {
					h.targets = append(h.targets, endpoint("93.184.216.37", 5100+i))
				}
				var sockets []*roamSocket
				open := func(string) (*roamSocket, error) {
					s := &roamSocket{UDPConn: &routeSearchFixture{}, done: make(chan struct{}), owner: r}
					sockets = append(sockets, s)
					return s, nil
				}
				var search returnSearch

				search.step(r, time.Now(), open)
				if len(sockets) != tc.want {
					t.Fatalf("opened %d sockets", len(sockets))
				}
				for i, s := range sockets {
					d := s.discovery
					if d.server != h.servers[i] {
						t.Fatal("two discovery sockets shared one service")
					}
					m := stun.MustBuild(stun.NewTransactionIDSetter(d.id), stun.BindingSuccess,
						&stun.XORMappedAddress{IP: netip.MustParseAddr("93.184.216.34").AsSlice(), Port: 4080 + i})
					s.readReturnMapping(m.Raw, d.server)
					search.probeReady(r, time.Now())
				}
				search.probeReady(r, time.Now())
				for _, s := range sockets {
					if got := len(s.UDPConn.(*routeSearchFixture).targets()) - 1; got != 8/tc.want {
						t.Fatalf("shared budget: sent %d", got)
					}
				}
				time.Sleep(pathSearchInterval)
				search.step(r, time.Now(), open)
				for _, s := range sockets {
					dsts := s.UDPConn.(*routeSearchFixture).targets()
					for _, a := range h.targets {
						if !slices.Contains(dsts, a) {
							t.Fatal("starved a signed destination")
						}
					}
				}
				search.reset()
				search.step(r, time.Now(), open)
				if len(sockets) != 2*tc.want {
					t.Fatal("outage reused old sockets")
				}
				time.Sleep(pathLifetime)
				search.retireUnused(r, time.Now())
				search.close()
				for _, s := range sockets {
					if s.UDPConn.(*routeSearchFixture).closes != 1 {
						t.Fatal("socket lifetime")
					}
				}
			})
		})
	}
}
