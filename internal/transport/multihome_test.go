package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/vnet"
)

// Two independently addressable interfaces inside one process. The router
// never forwards to the operating system, a public STUN service or a VPN.
type interfaceFixture struct {
	transport.Net
	ifaces []*transport.Interface
}

func (n *interfaceFixture) Interfaces() ([]*transport.Interface, error) { return n.ifaces, nil }

func (n *interfaceFixture) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	c, err := n.Net.ListenUDP(network, addr)
	if err != nil {
		return c, err
	}
	// A zero-delay in-process trip can finish in one Windows clock tick.
	// ICE treats zero RTT as unmeasured, so model two measurable links.
	switch addr.IP.String() {
	case "10.70.0.11":
		return delayedFixture{c, 20 * time.Millisecond}, nil
	case "10.70.0.12":
		return delayedFixture{c, 70 * time.Millisecond}, nil
	}
	return c, nil
}

type delayedFixture struct {
	transport.UDPConn
	delay time.Duration
}

func (c delayedFixture) WriteTo(b []byte, to net.Addr) (int, error) {
	packet := bytes.Clone(b)
	time.AfterFunc(c.delay, func() { _, _ = c.UDPConn.WriteTo(packet, to) })
	return len(b), nil
}

// vnet assigns test MAC addresses from a process-global counter.
var fixtureSetup sync.Mutex

func fixtureNetwork(t *testing.T) (*vnet.Router, *interfaceFixture, *interfaceFixture) {
	t.Helper()
	fixtureSetup.Lock()
	defer fixtureSetup.Unlock()
	r, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "10.70.0.0/24", LoggerFactory: logging.NewDefaultLoggerFactory()})
	if err != nil {
		t.Fatal(err)
	}
	build := func(ips ...string) *interfaceFixture {
		n, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: ips})
		if err != nil {
			t.Fatal(err)
		}
		if err = r.AddNet(n); err != nil {
			t.Fatal(err)
		}
		out := &interfaceFixture{Net: n}
		for j, ip := range ips {
			i := transport.NewInterface(net.Interface{Index: j + 1, MTU: 1500, Name: []string{"fast0", "slow0"}[j], Flags: net.FlagUp | net.FlagRunning})
			i.AddAddress(&net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(24, 32)})
			out.ifaces = append(out.ifaces, i)
		}
		return out
	}
	a, b := build("10.70.0.11", "10.70.0.12"), build("10.70.0.21")
	if err = r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Stop() })
	return r, a, b
}

func TestSTUNTriesBothInterfacesWhileOneExitDropsUDP(t *testing.T) {
	t.Parallel()
	_, a, b := fixtureNetwork(t)
	srv, err := b.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("10.70.0.21"), Port: 3478})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	both := make(chan time.Duration, 1)
	go func() {
		buf := make([]byte, 2048)
		seen := make(map[string]bool)
		var first time.Time
		for {
			n, from, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			req := stun.Message{Raw: buf[:n]}
			if req.Decode() != nil || req.Type != stun.BindingRequest {
				continue
			}
			ip := from.(*net.UDPAddr).IP.String()
			if !seen[ip] {
				seen[ip] = true
				if len(seen) == 1 {
					first = time.Now()
				} else if len(seen) == 2 {
					both <- time.Since(first)
				}
			}
			// Only slow0's simulated exit permits STUN.
			if len(seen) != 2 || ip != "10.70.0.12" {
				continue
			}
			resp, err := stun.Build(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess,
				&stun.XORMappedAddress{IP: net.ParseIP("203.0.113.9"), Port: 40012})
			if err == nil {
				_, _ = srv.WriteTo(resp.Raw, from)
			}
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 14*time.Second)
	defer cancel()
	p, err := newPeerOn(ctx, "stun:10.70.0.21:3478", networkDiagnostic, a)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sdp, err := p.Offer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case offset := <-both:
		if offset >= gatherTimeout/2 {
			t.Fatalf("second interface waited %s for the first", offset)
		}
	default:
		t.Fatal("STUN did not try both source addresses")
	}
	if CountCandidates(sdp).Mapped != 1 || !strings.Contains(sdp, "203.0.113.9 40012 typ srflx raddr 10.70.0.12") {
		t.Fatal("only the responding interface should contribute a mapped candidate", sdp)
	}
}

// When only the host has a usable public address the controller must
// initiate the path after approval. Its early requests may all be lost
// while it is still gathering STUN candidates and exchanging the answer.
func TestSingleSessionStillChecksAfterDelayedApproval(t *testing.T) {
	if testing.Short() {
		t.Skip("waits beyond the old ICE request limit")
	}
	t.Parallel()
	r, a, b := fixtureNetwork(t)
	var approved, opened atomic.Bool
	r.AddChunkFilter(func(c vnet.Chunk) bool {
		if approved.Load() && c.SourceAddr().(*net.UDPAddr).IP.String() == "10.70.0.21" {
			opened.Store(true)
		}
		return opened.Load()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	host, err := newPeerOn(ctx, "none", singleSession, a)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	controller, err := newPeerOn(ctx, "none", singleSession, b)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	offer, err := host.Offer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := controller.Answer(ctx, offer)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-time.After(8 * time.Second):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err = host.Accept(answer); err != nil {
		t.Fatal(err)
	}
	approved.Store(true)
	for _, p := range []*Peer{host, controller} {
		ch, route, err := p.Channel(ctx)
		if err != nil || ch == nil || !strings.HasPrefix(route, "udp ") {
			t.Fatalf("no controller-initiated path after approval: %q %v", route, err)
		}
	}
}

func TestGrantUsesFasterInterfaceAndSurvivesItsRemoval(t *testing.T) {
	if testing.Short() {
		t.Skip("exercises real ICE checks and SCTP across a simulated link failure")
	}
	for _, role := range []string{"offerer", "answerer"} {
		t.Run(role, func(t *testing.T) {
			t.Parallel()
			exerciseInterfaceFailover(t, role == "offerer")
		})
	}
}

func exerciseInterfaceFailover(t *testing.T, offerFromLeft bool) {
	r, a, b := fixtureNetwork(t)
	// Bring up the slower interface first; quality selection must be able
	// to replace an already working path. Later cut the faster route.
	var blockFast atomic.Bool
	blockFast.Store(true)
	r.AddChunkFilter(func(c vnet.Chunk) bool {
		return !blockFast.Load() || (c.SourceAddr().(*net.UDPAddr).IP.String() != "10.70.0.11" && c.DestinationAddr().(*net.UDPAddr).IP.String() != "10.70.0.11")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 58*time.Second)
	defer cancel()
	makePeer := func(n transport.Net) *Peer {
		p, err := newPeerOn(ctx, "none", reusableSession, n)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		return p
	}
	left, right := makePeer(a), makePeer(b)
	offerer, answerer := left, right
	if !offerFromLeft {
		offerer, answerer = right, left
	}
	offer, err := offerer.Offer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := answerer.Answer(ctx, offer)
	if err != nil {
		t.Fatal(err)
	}
	if err = offerer.Accept(answer); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*Peer{left, right} {
		if err = p.BindGrant(make([]byte, ed25519.SignatureSize)); err != nil {
			t.Fatal(err)
		}
	}
	tx, _, err := left.Channel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rx, _, err := right.Channel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wait := func(name string) {
		t.Helper()
		end := time.Now().Add(16 * time.Second)
		for !strings.Contains(left.Route(), name) {
			if time.Now().After(end) || ctx.Err() != nil {
				t.Fatalf("expected %q, got %q", name, left.Route())
			}
			time.Sleep(40 * time.Millisecond)
		}
	}
	wait(" · slow0")
	blockFast.Store(false)
	wait(" · fast0 · 备用 slow0")
	// A fresh two-way proof must be on the alternate's original UDP
	// socket, and measuring it alone must not redirect the stream.
	for until := time.Now().Add(8 * time.Second); ; {
		r := left.roam
		r.mu.Lock()
		s := r.standby
		verified := s.socket != nil && s.socket.bound.Addr().String() == "10.70.0.12" && !r.confirmed[s].IsZero() && r.physical.socket == nil
		r.mu.Unlock()
		if verified {
			break
		}
		if time.Now().After(until) {
			t.Fatal("standby never had an independent authenticated round trip", left.Route())
		}
		time.Sleep(40 * time.Millisecond)
	}
	blockFast.Store(true)
	deadline := time.Now().Add(18 * time.Second)
	if err := tx.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := rx.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	message := []byte("original data channel on the standby interface")
	if _, err := tx.Write(message); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	if n, err := rx.Read(buf); err != nil || !bytes.Equal(buf[:n], message) {
		t.Fatalf("standby did not carry the original stream: %q, %v; route %s", buf[:n], err, left.Route())
	}
	wait(" · slow0")
	if err := tx.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := rx.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := rx.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	if n, err := tx.Read(buf); err != nil || string(buf[:n]) != "reply" {
		t.Fatalf("reverse standby transfer: %q, %v", buf[:n], err)
	}
}
