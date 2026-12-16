package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/webrtc/v4"
)

func TestReturnBundleRequiresAllSignedCapabilities(t *testing.T) {
	a, b := roamingPair(t, t.Context())
	defer a.close()
	defer b.close()
	base := fixtureSessionHeader + fixtureDataMedia + "a=candidate:1 1 udp 100 93.184.216.34 5001 typ srflx raddr 10.0.3.2 rport 5000\r\n"
	sdp := a.advertise(base)
	for _, absent := range []string{"", returnAttribute, returnPairAttribute, returnBundleAttribute} {
		raw := strings.Replace(sdp, "a="+absent+":1\r\n", "", 1)
		desc, err := prepareRemoteICE(&webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: raw})
		if err != nil {
			t.Fatal(err)
		}
		b.setRemote(desc, false)
		if b.returns.bundle != (absent == "") {
			t.Fatalf("unexpected opt-in with %q absent", absent)
		}
	}
}

func TestReturnBundleOnlyAdvertisesLiveSiblingOnSameIP(t *testing.T) {
	now := time.Now()
	a := endpoint("93.184.216.34", 4401)
	b := endpoint("93.184.216.34", 4402)
	h := returnHints{supported: true, paired: true, bundle: true}
	token := bytes.Repeat([]byte{17}, 16)
	want := appendReturnAddress(bytes.Clone(token), a)
	for _, other := range []*roamSocket{
		nil, {}, {retired: true, discovery: returnDiscovery{mapped: b, sent: now}},
		{discovery: returnDiscovery{mapped: b, sent: now.Add(-pathLifetime)}},
		{discovery: returnDiscovery{mapped: a, sent: now}},
		{discovery: returnDiscovery{mapped: endpoint("93.184.216.36", 4402), sent: now}},
		{discovery: returnDiscovery{mapped: endpoint("93.184.216.34", 53), sent: now}},
	} {
		if got, port := h.appendCheck(token, a, other, now); port != nil || !bytes.Equal(got, want) {
			t.Fatal("unexpected second mapping")
		}
	}
	other := &roamSocket{discovery: returnDiscovery{mapped: b, sent: now}}
	check, port := h.appendCheck(token, a, other, now)
	if hints, ok := h.decodeCheck(check); !ok || port != other || hints != [2]netip.AddrPort{a, b} || !bytes.Equal(check[:16], token) {
		t.Fatal("failed to encode both ports on one check")
	}
	for _, bad := range [][]byte{nil, check[:21], check[:23], append(bytes.Clone(check), 0),
		binary.BigEndian.AppendUint16(bytes.Clone(want), a.Port()),
		binary.BigEndian.AppendUint16(bytes.Clone(want), 53),
		binary.BigEndian.AppendUint16(appendReturnAddress(token, endpoint("10.0.0.2", 4401)), b.Port())} {
		if _, ok := h.decodeCheck(bad); ok {
			t.Fatal("accepted malformed bundle")
		}
	}
	h.bundle = false
	if _, ok := h.decodeCheck(check); ok {
		t.Fatal("accepted bundle without negotiation")
	}
	single, port := h.appendCheck(token, a, other, now)
	if hints, ok := h.decodeCheck(single); !ok || hints != [2]netip.AddrPort{a, {}} || port != nil || !bytes.Equal(single, want) {
		t.Fatal("changed legacy return check")
	}
}

type bundleWire struct {
	routeSearchFixture
	last []byte
}

func (w *bundleWire) WriteTo(b []byte, dst net.Addr) (int, error) {
	w.last = bytes.Clone(b)
	return w.routeSearchFixture.WriteTo(b, dst)
}

func TestReturnBundleRequiresIndependentProofOnSecondPort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := roamingPair(t, t.Context())
		defer a.close()
		defer b.close()
		first, second := endpoint("93.184.216.34", 4401), endpoint("93.184.216.34", 4402)
		exit, srv := endpoint("93.184.216.37", 6501), endpoint("93.184.216.35", 3478)
		config := returnHints{supported: true, paired: true, bundle: true, targets: []netip.AddrPort{exit}}
		a.returns, b.returns = config, config
		b.returns.excluded = map[netip.Addr]bool{srv.Addr(): true}
		out, direct, vpn := &bundleWire{}, &routeSearchFixture{}, &routeSearchFixture{}
		s := &roamSocket{owner: a, UDPConn: out, discovery: returnDiscovery{mapped: first, sent: time.Now()}}
		other := &roamSocket{owner: a, discovery: returnDiscovery{mapped: second, sent: time.Now()}}
		wifi := &roamSocket{owner: b, UDPConn: direct, bound: endpoint("10.0.0.2", 5500), mapped: true}
		alias := &roamSocket{owner: b, UDPConn: vpn, bound: endpoint("10.0.1.2", 5600), mapped: true}
		alias.services.Store(&[]netip.AddrPort{srv})
		b.logical = wirePath{wifi, endpoint("93.184.216.38", 4511)}
		dst := wirePath{s, exit}
		out.writeErr = errors.New("offline")
		a.sendProbe(dst, time.Now(), regularProbe, other)
		if !other.discovery.listenUntil.IsZero() || !s.discovery.listenUntil.IsZero() {
			t.Fatal("failed write extended port lifetime")
		}
		time.Sleep(pathSearchInterval)
		out.writeErr = nil
		a.sendProbe(dst, time.Now(), regularProbe, other)
		if other.discovery.listenUntil != time.Now().Add(pathLifetime) || other.discovery.listenUntil != s.discovery.listenUntil {
			t.Fatal("sibling can retire before the verification arrives")
		}
		bad := bytes.Clone(out.last)
		bad[len(bad)-1] ^= 1
		b.receiveOn(wirePath{alias, srv}, bad, 0)
		if b.returns.address.IsValid() || b.returns.other.address.IsValid() {
			t.Fatal("modified hint was accepted")
		}
		b.receiveOn(wirePath{alias, srv}, bytes.Clone(out.last), 0)
		if b.returns.address != first || b.returns.other.address != second || vpn.writes != 0 || direct.writes != 0 {
			t.Fatal("expected two hints and no unsolicited reply")
		}
		check := func() { b.checkReturn(time.Now(), []*roamSocket{wifi}) }
		check()
		check()
		if !slices.Equal(direct.targets(), []netip.AddrPort{first}) {
			t.Fatal("bundle bypassed per-grant limit")
		}
		time.Sleep(pathSearchInterval)
		check()
		path := wirePath{wifi, second}
		ch, ok := b.challenges[path]
		if !ok || !slices.Equal(direct.targets(), []netip.AddrPort{first, second}) {
			t.Fatal("second port was never independently checked")
		}
		reply := func(src wirePath) { b.receiveOn(src, a.keys.Load().seal(pathResponse, ch.token[:]), 0) }
		reply(wirePath{wifi, first})
		if b.physical.socket != nil || len(b.confirmed) != 0 {
			t.Fatal("proof for one port was accepted on another")
		}
		reply(path)
		if b.physical != path || len(b.confirmed) != 1 {
			t.Fatal("correct return proof did not select the second socket")
		}
		time.Sleep(pathLifetime)
		b.receiveOn(wirePath{alias, srv}, out.last, 0)
		if b.returns.fresh(time.Now()) || b.returns.other.fresh(time.Now()) {
			t.Fatal("replayed bundle revived expired hints")
		}
	})
}

func TestReturnBundleOnOneWayIngress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := roamingPair(t, t.Context())
		defer a.close()
		defer b.close()
		src, peer := endpoint("93.184.216.34", 4401), endpoint("93.184.216.34", 4402)
		first, second := &routeSearchFixture{}, &routeSearchFixture{}
		in := &roamSocket{owner: b, UDPConn: first, bound: endpoint("10.0.1.2", 1200), mapped: true}
		out := &roamSocket{owner: b, UDPConn: second, bound: endpoint("10.0.2.2", 1300), mapped: true}
		b.logical = wirePath{out, endpoint("93.184.216.38", 4901)}
		b.returns = returnHints{supported: true, paired: true, bundle: true, excluded: map[netip.Addr]bool{}}
		makeProbe := func(addr netip.AddrPort) []byte {
			body := binary.BigEndian.AppendUint16(appendReturnAddress(make([]byte, 16), addr), peer.Port())
			return a.keys.Load().seal(pathReturnCheck, body)
		}
		incoming := wirePath{in, src}
		b.receiveOn(incoming, makeProbe(endpoint("93.184.216.39", 4401)), 0)
		b.receiveOn(incoming, makeProbe(endpoint("93.184.216.34", 4410)), 0)
		if b.returns.address.IsValid() || b.returns.other.address.IsValid() {
			t.Fatal("mismatched source selected an alternate destination")
		}
		packet := makeProbe(src)
		b.receiveOn(incoming, bytes.Clone(packet), 0)
		if b.returns.address != src || b.returns.other.address != peer || len(second.targets()) != 0 ||
			len(first.targets()) == 0 || !b.lastAliased.IsZero() || b.lastProbeSeen.IsZero() {
			t.Fatal("the ingress must still reply normally and schedule both ports for independent verification")
		}
		b.checkReturn(time.Now(), []*roamSocket{out})
		b.checkReturn(time.Now(), []*roamSocket{out})
		if !slices.Equal(second.targets(), []netip.AddrPort{src}) || len(b.confirmed) != 0 || b.physical.socket != nil {
			t.Fatal("bypassed the return budget or selected an unverified path")
		}
		time.Sleep(pathLifetime)
		b.receiveOn(incoming, packet, 0)
		if b.returns.fresh(time.Now()) || b.returns.other.fresh(time.Now()) {
			t.Fatal("replay renewed an ingress hint")
		}
	})
}

func TestReturnRetryUsesOneScheduledSlotForAnUnansweredCheck(t *testing.T) {
	for _, outcome := range []string{"lost", "answered", "expired", "retired", "cleared"} {
		t.Run(outcome, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, peer := roamingPair(t, t.Context())
				defer r.close()
				defer peer.close()
				first, second := endpoint("93.184.216.34", 4401), endpoint("93.184.216.34", 4402)
				h := &r.returns
				h.paired, h.excluded = true, map[netip.Addr]bool{}
				h.observe(first, time.Now())
				h.observe(second, time.Now())
				wire := &routeSearchFixture{}
				wifi := &roamSocket{owner: r, UDPConn: wire, done: make(chan struct{})}
				ports := []*roamSocket{wifi, {owner: r, UDPConn: wire}}
				path := wirePath{wifi, first}
				check := func() bool { return r.checkReturn(time.Now(), ports) }
				if !check() {
					t.Fatal("initial return check missing")
				}
				initial := r.challenges[path]
				inbound := func() {
					r.receiveOn(path, peer.keys.Load().seal(pathChallenge, make([]byte, 16)), 0)
				}
				time.Sleep(100 * time.Millisecond)
				inbound()
				if wire.writes != 2 || check() || r.physical.socket != nil {
					t.Fatal("reciprocal request caused immediate extra traffic or selected a path")
				}
				switch outcome {
				case "answered":
					r.receiveOn(path, peer.keys.Load().seal(pathResponse, initial.token[:]), 0)
				case "retired":
					wifi.retired = true
					_ = wifi.Close()
				case "cleared":
					h.clearObservation()
				case "expired":
					time.Sleep(pathLifetime)
				}
				time.Sleep(pathSearchInterval - 100*time.Millisecond)
				if outcome == "cleared" || outcome == "expired" {
					if check() || wire.writes != 2 {
						t.Fatal("stale check triggered traffic")
					}
					return
				}
				if !check() || wire.writes != 3 {
					t.Fatal("did not spend exactly one scheduled slot")
				}
				if outcome != "lost" {
					if wire.targets()[2] != second {
						t.Fatal("retried a completed or retired check")
					}
					return
				}
				retried := r.challenges[path]
				if wire.targets()[2] != first || initial.token != retried.token || initial.issued != retried.issued {
					t.Fatal("missed the reciprocal path or extended the original proof window")
				}
				inbound()
				time.Sleep(pathSearchInterval)
				if !check() || wire.writes != 5 || wire.targets()[4] != second {
					t.Fatal("repeated request starved the second destination")
				}
			})
		})
	}
}
