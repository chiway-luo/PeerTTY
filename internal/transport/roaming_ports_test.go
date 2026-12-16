package transport

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/webrtc/v4"
)

func TestReturnPortsOnlyExtendAnExistingSignedMapping(t *testing.T) {
	signed := netip.MustParseAddrPort("93.184.216.34:5001")
	extra := netip.MustParseAddrPort("93.184.216.34:41000")
	parse := func(capability bool, ports ...string) remoteICE {
		t.Helper()
		raw := fixtureSessionHeader + fixtureDataMedia
		if capability {
			raw += "a=" + returnAttribute + ":1\r\n"
		}
		for _, p := range ports {
			raw += "a=" + returnPortAttribute + ":" + p + "\r\n"
		}
		raw += "a=candidate:1 1 udp 100 93.184.216.34 5001 typ srflx raddr 10.0.3.2 rport 5000\r\n" +
			"a=candidate:2 1 udp 90 93.184.216.39 8001 typ host\r\n"
		got, err := prepareRemoteICE(&webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: raw})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.contacts) != 2 || !slices.Equal(got.mapped, []netip.AddrPort{signed}) {
			t.Fatal("recovery attribute altered ordinary ICE")
		}
		return got
	}
	for _, bad := range []string{"", "93.184.216.34:22", "93.184.216.39:8001", "[::1]:5555", "10.0.1.2:41000", "93.184.216.40:41000", "93.184.216.34:99999"} {
		if len(parse(true, bad).returnPorts) != 0 {
			t.Errorf("accepted %q", bad)
		}
	}
	if len(parse(false, extra.String()).returnPorts) > 0 {
		t.Fatal("older peer enabled a return port")
	}
	got := parse(true, extra.String(), extra.String(), "93.184.216.34:41001", "93.184.216.34:41002")
	if len(got.returnPorts) != 2 || got.returnPorts[0] != extra {
		t.Fatalf("invalid port admission %v", got.returnPorts)
	}
	r, _ := roamingPair(t, t.Context())
	defer r.close()
	r.setRemote(got, false)
	r.enableReturnHints(nil)
	if !slices.Equal(r.returns.targets, []netip.AddrPort{extra, got.returnPorts[1], signed}) {
		t.Fatal("did not prioritize the extra ports")
	}
}

func TestReturnNetworksRequireTwoDistinctConfirmedServersOnTheSameExit(t *testing.T) {
	r, _ := roamingPair(t, t.Context())
	defer r.close()
	bases := map[candidateEndpoint]netip.AddrPort{}
	add := func(port int, local, public, service string, mapped bool) {
		b := endpoint(local, port)
		s := &roamSocket{bound: b, mapped: mapped}
		if service != "" {
			s.services.Store(&[]netip.AddrPort{netip.MustParseAddrPort(service)})
		}
		r.sockets[b] = s
		bases[candidateEndpoint{"udp", public, port}] = b
	}
	const wifi = "10.0.0.2"
	const ip = "93.184.216.34"
	const first = "93.184.216.35:3478"
	const second = "93.184.216.36:3478"
	add(41000, wifi, ip, first, true)
	add(41001, wifi, ip, "93.184.216.35:19302", true)
	add(41002, wifi, ip, "198.18.0.2:3478", true)
	add(41003, wifi, ip, "", true)
	add(41004, wifi, ip, second, false)
	add(41005, "10.0.0.3", ip, second, true)
	add(41006, wifi, "93.184.216.40", second, true)
	if len(r.returnNetworks(bases)) != 0 {
		t.Fatal("unusable or unrelated servers qualified")
	}
	add(41007, wifi, ip, second, true)
	paths := r.returnNetworks(bases)
	if len(paths) != 1 || paths[0].local.String() != wifi || paths[0].public.String() != ip || !slices.Equal(paths[0].servers, []netip.AddrPort{netip.MustParseAddrPort(first), netip.MustParseAddrPort(second)}) {
		t.Fatalf("unexpected services %v", paths)
	}
}

func TestReturnPortSelectionRequiresSameMappingAndClosesWithGrant(t *testing.T) {
	for _, same := range []bool{false, true} {
		r, _ := roamingPair(t, t.Context())
		ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
		srv := func(offset int) netip.AddrPort {
			return startFakeSTUN(t, func(*net.UDPAddr) (net.IP, int, bool) { return net.IPv4(93, 184, 216, 36), 41000 + offset, true })
		}
		var offset int
		if !same {
			offset = 1
		}
		pair := returnNetwork{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("93.184.216.36"), []netip.AddrPort{srv(0), srv(offset)}}
		sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(pair.local, 0)))
		if err != nil {
			t.Fatal(err)
		}
		ok := r.keepReturnPort(ctx, sock, pair, time.Second)
		stop()
		if !ok {
			sock.Close()
		}
		if ok != same || strings.Contains(r.advertise(""), returnPortAttribute) != same {
			t.Fatalf("unexpected eligibility same=%v kept=%v", same, ok)
		}
		r.close()
		r.close()
		if ok {
			select {
			case <-r.returns.local[0].socket.done:
			default:
				t.Fatal("reserved port outlived grant")
			}
			if _, err = sock.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(pair.servers[0])); err == nil {
				t.Fatal("port was not closed")
			}
		}
	}
}

func TestReturnRotationSurvivesChangingPeerPort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := roamingPair(t, t.Context())
		defer r.close()
		netA := &roamSocket{UDPConn: &routeSearchFixture{}, owner: r}
		netB := &roamSocket{UDPConn: &routeSearchFixture{}, owner: r}
		list := []*roamSocket{netA, netB}
		extra := &roamSocket{UDPConn: &socketLifecycleFixture{}, owner: r, done: make(chan struct{})}
		h := &r.returns
		h.local = []wirePath{{extra, netip.MustParseAddrPort("93.184.216.34:40011")}}
		h.excluded = map[netip.Addr]bool{}
		for i, want := range []*roamSocket{extra, netB, netA, extra} {
			addr := netip.AddrPortFrom(netip.MustParseAddr("93.184.216.35"), uint16(50001+i))
			if !h.observe(addr, time.Now()) {
				t.Fatal("fresh address ignored")
			}
			if got := h.nextCheck(time.Now(), netB, list); got.socket != want || got.addr != addr {
				t.Fatalf("starvation at rotation %d", i)
			}
			if h.nextCheck(time.Now(), netB, list).socket != nil {
				t.Fatal("burst to unproven hint")
			}
			time.Sleep(pathLifetime)
		}
		h.clearObservation()
		if h.next != 0 || h.address.IsValid() {
			t.Fatal("rotation did not reset on recovery")
		}
	})
}

func TestReturnChecksIncludeOnlyOpenSignedIPv4HostPorts(t *testing.T) {
	r, _ := roamingPair(t, t.Context())
	defer r.close()
	add := func(port int) *roamSocket {
		base := endpoint("10.0.0.3", port)
		s := &roamSocket{owner: r, bound: base, done: make(chan struct{}), UDPConn: &routeSearchFixture{}}
		r.sockets[base] = s
		return s
	}
	first, second, mapped := add(4010), add(4020), add(4030)
	add(4040) // not advertised
	add(4050) // only TCP
	add(4060) // already tied to an unrelated discovery service
	r.sockets[endpoint("10.0.0.3", 4060)].services.Store(&[]netip.AddrPort{endpoint("93.184.216.38", 3478)})
	add(4070) // only component 2
	add(4080) // closed after gathering
	raw := strings.Join([]string{
		"a=candidate:1 1 udp 100 10.0.0.3 4020 typ host",
		"a=candidate:2 1 udp 100 10.0.0.3 4010 typ host",
		"a=candidate:3 1 udp 100 10.0.0.3 4010 typ host",
		"a=candidate:4 1 udp 100 10.0.0.3 4030 typ host",
		"a=candidate:5 1 udp 100 93.184.216.36 5030 typ srflx raddr 10.0.0.3 rport 4030",
		"a=candidate:6 1 tcp 100 10.0.0.3 4050 typ host tcptype passive",
		"a=candidate:7 1 udp 100 10.0.0.3 4060 typ host",
		"a=candidate:8 2 udp 100 10.0.0.3 4070 typ host",
		"a=candidate:9 1 udp 100 10.0.0.3 4080 typ host",
		"a=candidate:10 1 udp 100 10.0.0.3 4090 typ host",
		"a=candidate:11 1 udp 100 127.0.0.1 4100 typ host",
		"a=candidate:12 1 udp 100 2001:db8::3 4200 typ host",
	}, "\r\n")
	r.markLocalSockets(inspectLocalICE(raw))
	close(r.sockets[endpoint("10.0.0.3", 4080)].done)
	m := r.mappingCycle()
	if !slices.Equal(m[0].sources, []*roamSocket{mapped}) || len(r.returns.hosts) != 3 {
		t.Fatal("host ports must not change the STUN mapping cycle")
	}
	h := &r.returns
	h.excluded = map[netip.Addr]bool{}
	now := time.Now()
	peer := endpoint("93.184.216.34", 45111)
	if !h.observe(peer, now) {
		t.Fatal("missing return hint")
	}
	for i, want := range []*roamSocket{mapped, first, second, mapped} {
		at := now.Add(time.Duration(i) * pathSearchInterval)
		if path := h.nextCheck(at, nil, m[0].sources); path.socket != want || path.addr != peer {
			t.Fatalf("wrong source or destination at %d", i)
		}
		if h.nextCheck(at.Add(pathSearchInterval-time.Millisecond), nil, m[0].sources).socket != nil {
			t.Fatal("adding host ports bypassed the grant's probe budget")
		}
	}
	h.clearObservation()
	if h.nextCheck(now.Add(pathLifetime), nil, m[0].sources).socket != nil {
		t.Fatal("used a cleared hint")
	}
}
