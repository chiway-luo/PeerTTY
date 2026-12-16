package transport

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/webrtc/v4"
)

func TestQuietPairStartsSearchBeforeReportingLoss(t *testing.T) {
	start := time.Now()
	var samples iceRoundTrips
	pair := webrtc.ICECandidatePairStats{LocalCandidateID: "one", RemoteCandidateID: "two", ResponsesReceived: 9}
	samples.healthy(start, pair, true)
	early := start.Add(2 * iceKeepaliveInterval)
	if samples.quiet(early.Add(-time.Millisecond)) || !samples.quiet(early) || !samples.healthy(early, pair, true) {
		t.Fatal("early search changed the disconnect window")
	}
	pair.ResponsesReceived++
	if !samples.healthy(early, pair, true) || samples.quiet(early) {
		t.Fatal("a fresh round trip must stop early recovery")
	}
}

func TestICEHealthRequiresFreshRoundTripsOnTheSelectedPair(t *testing.T) {
	start := time.Now()
	var replies iceRoundTrips
	pair := webrtc.ICECandidatePairStats{LocalCandidateID: "local", RemoteCandidateID: "first", ResponsesReceived: 12}
	if !replies.healthy(start, pair, true) {
		t.Fatal("newly established grant needs a window for ongoing keepalives")
	}
	pair.PacketsReceived += 200 // Peer requests and inbound SSH can still arrive.
	if !replies.healthy(start.Add(roundTripTimeout-time.Millisecond), pair, true) ||
		replies.healthy(start.Add(roundTripTimeout), pair, true) {
		t.Fatal("one-way traffic changed the round-trip timeout")
	}
	pair.RemoteCandidateID = "alternative"
	pair.ResponsesReceived = 50
	now := start.Add(roundTripTimeout + time.Second)
	if replies.healthy(now, pair, false) || replies.healthy(now, pair, true) {
		t.Fatal("missing stats or historical responses on another pair restored the route")
	}
	pair.ResponsesReceived++
	if !replies.healthy(now, pair, true) || !replies.healthy(now.Add(2*iceKeepaliveInterval), pair, false) {
		t.Fatal("a fresh response must restore the grant and tolerate brief loss")
	}
	pair.ResponsesReceived = 0
	if replies.healthy(now.Add(roundTripTimeout), pair, true) {
		t.Fatal("a counter reset refreshed the route")
	}
}

// Advertise only the loopback gateway. It has one fixed destination in
// each direction and discards traffic from every other local socket.
func gatewaySDP(t *testing.T, raw string, gateway netip.AddrPort) (string, netip.AddrPort) {
	t.Helper()
	var result strings.Builder
	var endpoint netip.AddrPort
	for _, line := range strings.SplitAfter(raw, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "a=candidate:"); ok {
			c, err := ice.UnmarshalCandidate(value)
			if err != nil {
				t.Fatal(err)
			}
			if c.Component() != 1 || c.NetworkType() != ice.NetworkTypeUDP4 || c.Address() != "127.0.0.1" {
				continue
			}
			endpoint = netip.AddrPortFrom(gateway.Addr().Unmap(), uint16(c.Port()))
			fields := strings.Fields(value)
			fields[5] = strconv.Itoa(int(gateway.Port()))
			line = "a=candidate:" + strings.Join(fields, " ") + "\r\n"
		}
		result.WriteString(line)
	}
	if !endpoint.IsValid() {
		t.Fatal("missing IPv4 loopback UDP candidate")
	}
	return result.String(), endpoint
}

func TestGrantRecoversFromOneWayPacketLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("exercises ICE keepalives across a one-way UDP outage")
	}
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	newGrant := func() *Peer {
		p, err := NewGrant(ctx, "none")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		return p
	}
	host, controller := newGrant(), newGrant()
	gateway, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gateway.Close() })
	address := gateway.LocalAddr().(*net.UDPAddr).AddrPort()
	offer, err := host.Offer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	offer, hostAddr := gatewaySDP(t, offer, address)
	answer, err := controller.Answer(ctx, offer)
	if err != nil {
		t.Fatal(err)
	}
	answer, controllerAddr := gatewaySDP(t, answer, address)
	var cut atomic.Bool
	var dropped, reverse atomic.Int32
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := gateway.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			var to netip.AddrPort
			switch normalizeAddrPort(from) {
			case hostAddr:
				if cut.Load() {
					dropped.Add(1)
					continue
				}
				to = controllerAddr
			case controllerAddr:
				if cut.Load() {
					reverse.Add(1)
				}
				to = hostAddr
			default:
				continue
			}
			if _, err := gateway.WriteToUDPAddrPort(buf[:n], to); err != nil {
				return
			}
		}
	}()
	if err := host.Accept(answer); err != nil {
		t.Fatal(err)
	}
	receipt := make([]byte, ed25519.SignatureSize)
	for _, peer := range []*Peer{host, controller} {
		if err := peer.BindGrant(receipt); err != nil {
			t.Fatal(err)
		}
	}
	tx, _, err := host.Channel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rx, _, err := controller.Channel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if err := tx.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := rx.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	waitBoth := func(up bool) {
		t.Helper()
		until := time.Now().Add(roundTripTimeout + 4*iceKeepaliveInterval)
		for host.Connected() != up || controller.Connected() != up || (!up && !host.noRoundTrip.Load()) {
			if ctx.Err() != nil || time.Now().After(until) {
				t.Fatalf("wanted connected=%t, host=%t controller=%t", up, host.Connected(), controller.Connected())
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	waitBoth(true)
	cut.Store(true)
	const message = "queued on the original channel"
	if _, err = tx.Write([]byte(message)); err != nil {
		t.Fatal(err)
	}
	waitBoth(false)
	if dropped.Load() == 0 || reverse.Load() == 0 {
		t.Fatalf("missing one-way outage: dropped=%d reverse=%d", dropped.Load(), reverse.Load())
	}
	cut.Store(false)
	waitBoth(true)
	buf := make([]byte, 64)
	if n, err := rx.Read(buf); err != nil || string(buf[:n]) != message {
		t.Fatalf("original stream returned %q, err=%v", buf[:n], err)
	}
}
