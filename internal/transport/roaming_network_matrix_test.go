package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/datachannel"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/vnet"

	"peertty/internal/grant"
)

// Only reachable inside each test's private vnet. Use public-looking IPv4
// addresses to pass the same address checks as a real signed exchange.
const (
	wifiExit      = "93.184.216.36"
	vpnExit       = "93.184.216.37"
	oldExit       = "93.184.216.38"
	replacement   = "93.184.216.34"
	service       = "93.184.216.35"
	secondService = "93.184.216.40"
)

type handoverNetwork struct {
	// Bit 1 and bit 2 identify which discovery service saw the socket.
	wifiSource, stationSource uint8
	twoServers, singleVPN     bool
	openWiFi, noVPN           bool
	toIPv6, controllerMoves   bool
	newMapping                vnet.EndpointDependencyType
	delay, idle, jitter       time.Duration
	extraVPN, beforeVPN       int
	dropService               string
	skipReplies, loseEvery    int64
	burst, skipReturn         int64
	replies                   *handoverReplyLoss
	obstruction               string
	closedNAT                 bool
	splitPorts                bool
	preserveSource            bool // one-way VPN ingress reports the actual sender
	recyclePorts              bool // reuse released local ports during the outage
	ssh                       *handoverSSH

	// Set after the independent cold start, so temporary faults affect
	// recovery only. A permanent restriction also applies to a cold start.
	testing, blocked        atomic.Bool
	queries, packets, drops atomic.Int64
	outbound, returns       atomic.Int64
	viaVPN                  [4]atomic.Int64 // no service, first, second, or both
	aliasDelay              time.Duration
	firstAlias              time.Time // accessed only by the virtual WAN's filter
}

// The VPN receives messages from the second discovery port late. The
// ordinary Wi-Fi port must remain usable even after several unanswered checks.
func (p *handoverNetwork) allowAlias(origin uint8) bool {
	if p.splitPorts && origin != 3-p.stationSource {
		// Only the port that cannot carry Wi-Fi data can reach this
		// exit. Enforce that restriction during fresh pairing too.
		if p.testing.Load() {
			p.drops.Add(1)
		}
		return false
	}
	if !p.testing.Load() {
		return true
	}
	p.viaVPN[origin].Add(1)
	if p.aliasDelay == 0 {
		return true
	}
	if origin == 1 && p.firstAlias.IsZero() {
		p.firstAlias = time.Now()
	}
	if origin == 2 && (p.firstAlias.IsZero() || time.Since(p.firstAlias) < p.aliasDelay) {
		p.drops.Add(1)
		return false
	}
	return true
}

func (p *handoverNetwork) origins() (uint8, uint8) {
	if p.wifiSource == 0 {
		return 1, 2
	}
	return p.wifiSource, p.stationSource
}

func (p *handoverNetwork) allow(src, dst string, data []byte) bool {
	if p.singleVPN && src == vpnExit && dst == secondService {
		return false
	}
	if src != replacement && dst != replacement {
		return true
	}
	if p.toIPv6 {
		return false
	}
	if p.noVPN && (src == vpnExit || dst == vpnExit) {
		return false
	}
	if p.dropService != "" && (dst == p.dropService || src == p.dropService) {
		return false
	}
	if !p.testing.Load() {
		return true
	}
	if src == service || src == secondService {
		if p.blocked.Load() && p.obstruction == "stun" || p.queries.Add(1) <= p.skipReplies {
			p.drops.Add(1)
			return false
		}
		return true
	}
	if dst == service || dst == secondService {
		return true
	}
	if src == replacement && dst == wifiExit && bytes.HasPrefix(data, []byte(roamMagic)) {
		p.outbound.Add(1)
	}
	if p.blocked.Load() {
		switch p.obstruction {
		case "ingress":
			if dst == replacement {
				p.drops.Add(1)
				return false
			}
		case "egress":
			if src == replacement {
				p.drops.Add(1)
				return false
			}
		case "udp":
			p.drops.Add(1)
			return false
		}
	}
	if p.loseEvery > 0 && bytes.HasPrefix(data, []byte(roamMagic)) && p.packets.Add(1)%p.loseEvery < max(1, p.burst) {
		p.drops.Add(1)
		return false
	}
	if p.replies != nil && p.replies.drop(src, dst, data) {
		p.drops.Add(1)
		return false
	}
	return true
}

func (p *handoverNetwork) dropEarlyReturn(data []byte) bool {
	if p.skipReturn == 0 || !p.testing.Load() || !bytes.HasPrefix(data, []byte(roamMagic)) ||
		p.returns.Add(1) > p.skipReturn {
		return false
	}
	p.drops.Add(1)
	return true
}

// Simulate an interface advertising several prior, unreachable mappings.
// Add them before signing. Neither the product's address filter nor the
// recovery scheduler is replaced by this test.
func (p *handoverNetwork) advertise(raw string) string {
	if p.extraVPN == 0 {
		return raw
	}
	var before, after strings.Builder
	for i := 0; i < p.extraVPN; i++ {
		dst := &after
		if i < p.beforeVPN {
			dst = &before
		}
		fmt.Fprintf(dst, "a=candidate:171%d 1 udp 100 %s %d typ srflx raddr %s rport %d\r\n", i, vpnExit, 49001+i, testVPNLAN, 49001+i)
	}
	at := strings.Index(raw, " "+vpnExit+" ")
	if at < 0 {
		return raw // the signed-target count will fail
	}
	at = strings.LastIndexByte(raw[:at], '\n') + 1
	return raw[:at] + before.String() + raw[at:] + after.String()
}

type handoverStream struct {
	a, b datachannel.ReadWriteCloserDeadliner
}

func (l handoverStream) exchange(t *testing.T, mark string, timeout time.Duration) {
	t.Helper()
	end := time.Now().Add(timeout)
	for _, s := range []datachannel.ReadWriteCloserDeadliner{l.a, l.b} {
		if err := s.SetReadDeadline(end); err != nil {
			t.Fatal(err)
		}
		if err := s.SetWriteDeadline(end); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		// A new tag in each direction prevents a pre-cut buffered message
		// from satisfying the post-cut assertion.
		want := []byte(fmt.Sprintf("%s/%d", mark, i))
		if n, err := l.a.Write(want); err != nil || n != len(want) {
			t.Fatalf("%s write %d: n=%d err=%v", mark, i, n, err)
		}
		var buf [128]byte
		if n, err := l.b.Read(buf[:]); err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("%s read %d: n=%d err=%v", mark, i, n, err)
		}
		l.a, l.b = l.b, l.a
	}
}

func (l handoverStream) close() {
	_ = l.a.Close()
	_ = l.b.Close()
}

type handoverPeers struct {
	host, controller *Peer
	control          handoverStream
	incoming         chan datachannel.ReadWriteCloserDeadliner
}

func (p *handoverNetwork) connect(t *testing.T, ctx context.Context, station, fixed *Peer, initial bool) *handoverPeers {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	host, controller := station, fixed
	if p.controllerMoves {
		host, controller = controller, host
	}
	_, a, err := ed25519.GenerateKey(nil)
	check(err)
	_, b, err := ed25519.GenerateKey(nil)
	check(err)
	raw, err := host.Offer(ctx)
	check(err)
	if initial && fixed == host {
		raw = p.advertise(raw)
	}
	deadline, _ := ctx.Deadline()
	var offer grant.Ticket
	var login ed25519.PublicKey
	if initial && p.ssh != nil {
		offer, login = p.ssh.newOffer(t, a, raw, deadline)
	} else {
		offer, err = grant.NewLoginOffer(a, raw, "", nil, deadline)
	}
	check(err)
	check(offer.VerifyOpenOffer(time.Now()))
	raw, err = controller.Answer(ctx, offer.Claims.SDP)
	check(err)
	if initial && fixed == controller {
		raw = p.advertise(raw)
	}
	receipt, err := grant.NewLoginAnswer(b, offer, raw, login)
	check(err)
	check(receipt.VerifyAnswer(offer, time.Now()))
	check(controller.BindGrant(receipt.Signature))
	check(host.Accept(receipt.Claims.SDP))
	check(host.BindGrant(receipt.Signature))
	limit, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	left, _, err := host.Channel(limit)
	check(err)
	right, _, err := controller.Channel(limit)
	check(err)
	rx := make(chan datachannel.ReadWriteCloserDeadliner, 2)
	host.OnLink(func(s datachannel.ReadWriteCloserDeadliner) {
		select {
		case rx <- s:
		case <-ctx.Done():
			_ = s.Close()
		}
	})
	return &handoverPeers{host, controller, handoverStream{left, right}, rx}
}

func (p *handoverPeers) open(t *testing.T, ctx context.Context) handoverStream {
	t.Helper()
	limit, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	local, err := p.controller.OpenLink(limit)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case remote := <-p.incoming:
		return handoverStream{local, remote}
	case <-limit.Done():
		t.Fatal("new stream didn't reach the original grant", limit.Err())
		return handoverStream{}
	}
}

func (p *handoverPeers) close() {
	p.control.close()
	_ = p.host.Close()
	_ = p.controller.Close()
}

// Record the first successful path check on each side separately from
// the SCTP round trip. A lost payload can arrive several retries later.
func observeHandover(t *testing.T, a, b *Peer, start time.Time) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	var first [2]time.Duration
	go func() {
		defer close(done)
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			for i, peer := range []*Peer{a, b} {
				if first[i] == 0 && peer.Migrated() {
					first[i] = time.Since(start)
				}
			}
			if first[0] != 0 && first[1] != 0 {
				return
			}
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	}()
	return func() {
		close(stop)
		<-done
		t.Logf("first verified path samples (0 if missing) moving_ms=%d fixed_ms=%d",
			first[0].Milliseconds(), first[1].Milliseconds())
	}
}

type handoverFixture struct {
	station         *movingStation
	control         *splitExitNet
	open            func(transport.Net) *Peer
	original, fixed transport.Net
	stray, checks   *atomic.Int64
	usable          *atomic.Pointer[netip.AddrPort]
}

func handoverFamily(v6 bool) string {
	if v6 {
		return "IPv6"
	}
	return "IPv4"
}

func (p *handoverNetwork) verifyFresh(t *testing.T, ctx context.Context, station, fixed *Peer) {
	t.Helper()
	cold := p.connect(t, ctx, station, fixed, false)
	defer cold.close()
	cold.control.exchange(t, "independent-start", 4*time.Second)
	if !strings.Contains(cold.controller.Route(), handoverFamily(p.toIPv6)) {
		t.Fatalf("unexpected fresh route %s", cold.controller.Route())
	}
	t.Logf("cold B data OK: %s", cold.controller.Route())
}

func (p *handoverNetwork) exercise(t *testing.T, ctx context.Context, c handoverCase, f handoverFixture) {
	t.Helper()
	station, control := f.station, f.control
	a, b := f.open(f.original), f.open(f.fixed)
	pair := p.connect(t, ctx, a, b, true)
	defer pair.close()
	if !strings.Contains(a.Route(), handoverFamily(c.initialIPv6)) {
		t.Fatalf("unexpected original route: %s", a.Route())
	}
	a.roam.mu.Lock()
	targets := len(a.roam.returns.targets)
	services := len(a.roam.returns.servers)
	paired := a.roam.returns.paired
	for _, ap := range a.roam.returns.remote {
		if ap.Addr().String() == wifiExit {
			f.usable.Store(&ap)
			break
		}
	}
	a.roam.mu.Unlock()
	if c.reserveOnly && f.usable.Load() == nil {
		t.Fatal("no signed standby port on Wi-Fi")
	}
	if p.extraVPN > 0 && targets != p.extraVPN+5 {
		t.Fatalf("unexpected signed target count: %d", targets)
	}
	old := pair.open(t, ctx)
	defer old.close()
	old.exchange(t, "old-on-A", 3*time.Second)
	t.Logf("initial=%s signed_targets=%d gap=%v services=%d paired=%t", a.Route(), targets, c.gap, services, paired)
	var shell *handoverCommand
	if p.ssh != nil {
		shell = p.ssh.start(t, ctx, pair)
		defer shell.close()
		defer watchSSHOutage(t, pair)()
	}
	time.Sleep(p.idle)
	if c.gap > 0 {
		station.offline.Store(true)
		if shell != nil {
			shell.send(t, "queued")
		}
		time.Sleep(c.gap)
	}
	p.blocked.Store(p.obstruction != "")
	if p.replies != nil {
		p.replies.receiver = a.roam.keys.Load()
		if p.replies.fromMoving {
			p.replies.receiver = b.roam.keys.Load()
		}
	}
	p.testing.Store(true)
	station.moved.Store(true)
	station.offline.Store(false)
	if p.closedNAT {
		p.verifyNoReturnPath(t, ctx, pair, f)
		return
	}
	if p.obstruction != "" {
		until := time.Now().Add(13 * time.Second)
		for time.Now().Before(until) {
			if a.Migrated() || b.Migrated() {
				t.Fatal("accepted a one-way or blocked route")
			}
			time.Sleep(100 * time.Millisecond)
		}
		if a.Connected() || b.Connected() || p.drops.Load() == 0 {
			t.Fatalf("fault not observed, up=%t/%t drops=%d", a.Connected(), b.Connected(), p.drops.Load())
		}
		t.Logf("blocked %s detected, restoring B only", p.obstruction)
		p.blocked.Store(false)
	}
	start := time.Now()
	defer observeHandover(t, a, b, start)()
	defer func() {
		t.Logf("B observations: wifi=%d rewritten=%d dropped=%d misdirected=%d elapsed=%v", f.checks.Load(), control.aliasCount.Load(), p.drops.Load(), f.stray.Load(), time.Since(start).Round(time.Millisecond))
		t.Logf("B discovery replies=%d, VPN origins none/first/second/both=%d/%d/%d/%d", p.queries.Load(),
			p.viaVPN[0].Load(), p.viaVPN[1].Load(), p.viaVPN[2].Load(), p.viaVPN[3].Load())
		if t.Failed() {
			t.Logf("after failure: %s / %s", a.RecoveryDetail(), b.RecoveryDetail())
		}
	}()
	old.exchange(t, "old-on-B", 36*time.Second)
	elapsed := time.Since(start)
	t.Logf("old stream B data_ms=%d", elapsed.Milliseconds())
	if elapsed > 18*time.Second {
		t.Errorf("old stream exceeded 18s budget on B: %v", elapsed)
	}
	both := func() bool { return a.Connected() && b.Connected() && a.Migrated() && b.Migrated() }
	until := time.Now().Add(5 * time.Second)
	for !both() && time.Now().Before(until) {
		time.Sleep(100 * time.Millisecond)
	}
	if !both() {
		t.Fatalf("missing bidirectional health: %s / %s", a.RecoveryDetail(), b.RecoveryDetail())
	}
	for _, peer := range []*Peer{a, b} {
		peer.roam.mu.Lock()
		path, when := peer.roam.physical, peer.roam.lastProof
		peer.roam.mu.Unlock()
		if path.socket == nil || when.IsZero() || path.addr.Addr().Is6() != p.toIPv6 {
			t.Fatal("wrong family or no verified migration")
		}
	}
	pair.control.exchange(t, "control-B", 4*time.Second)
	newLink := pair.open(t, ctx)
	defer newLink.close()
	newLink.exchange(t, "second-B", 4*time.Second)
	old.exchange(t, "parallel-B", 4*time.Second)
	if shell != nil {
		shell.expect(t, "queued")
		shell.send(t, "connected")
		shell.expect(t, "connected")
		shell.finish(t)
		another := p.ssh.start(t, ctx, pair)
		defer another.close()
		another.send(t, "second")
		another.expect(t, "second")
		another.finish(t)
		t.Log("SSH verified queued input, same command PID and a new authenticated login on B")
	}
	if f.stray.Load() != 0 || !p.toIPv6 && f.checks.Load() == 0 {
		t.Fatal("missing Wi-Fi traffic or peer checks sent to STUN")
	}
	if p.preserveSource {
		if control.aliasCount.Load() != 0 || p.viaVPN[1].Load()+p.viaVPN[2].Load() == 0 {
			t.Fatal("expected original sources on the one-way VPN path")
		}
	} else if !p.toIPv6 && !p.noVPN && !p.openWiFi && control.aliasCount.Load() == 0 {
		t.Fatal("VPN did not rewrite a peer check")
	}
	var replyDrops int64
	if p.replies != nil {
		replyDrops = int64(p.replies.dropped.Load())
		if replyDrops != int64(p.replies.count) {
			t.Fatalf("dropped %d verification replies, want %d", replyDrops, p.replies.count)
		}
	}
	if p.splitPorts && (p.viaVPN[3-p.stationSource].Load() == 0 || p.viaVPN[p.stationSource].Load() != 0 || p.drops.Load() <= replyDrops) {
		t.Fatal("discovery and data ports were not isolated")
	}
	if (p.skipReplies > 0 || p.loseEvery > 0 || p.aliasDelay > 0) && p.drops.Load() == 0 {
		t.Fatal("fault was not injected")
	}
	if (p.skipReturn > 0 && p.drops.Load() != p.skipReturn) || (p.burst > 0 && p.drops.Load() < p.burst) {
		t.Fatal("missing the requested burst of packet loss")
	}
	t.Logf("old, control and new streams verified on B: %s", b.Route())
}

// The VPN can receive from B but has no return route. Even if the VPN
// reports the true source, only a different interface can reach B.
func TestRoamingOneWayIngress(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_MATRIX") != "1" {
		t.Skip("set PEERTTY_NETWORK_MATRIX=1 to test one-way ingress")
	}
	for _, ipv6 := range []bool{false, true} {
		for _, split := range []bool{false, true} {
			t.Run(fmt.Sprintf("ipv6=%t/split=%t", ipv6, split), func(t *testing.T) {
				exerciseHandover(t, handoverCase{rewritten: true, initialIPv6: ipv6, mappedPair: true, gap: 6 * time.Second,
					network: &handoverNetwork{preserveSource: true, splitPorts: split,
						wifiSource: 1, stationSource: 2, idle: time.Second}})
			})
		}
	}
}

// No relay, no shared LAN, no reachable VPN exit and two port-restricted
// NATs. Fresh pairing shares both endpoints. In the existing grant the
// fixed side has never learned the new endpoint. Do not confuse a
// successful discovery transaction with a return path to that endpoint.
func (p *handoverNetwork) verifyNoReturnPath(t *testing.T, ctx context.Context, pair *handoverPeers, f handoverFixture) {
	t.Helper()
	until := time.Now().Add(24 * time.Second)
	for time.Now().Before(until) {
		if pair.host.Migrated() || pair.controller.Migrated() {
			t.Fatal("unreachable new address falsely reported as verified")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if pair.host.Connected() || pair.controller.Connected() ||
		p.queries.Load() == 0 || p.outbound.Load() == 0 || f.checks.Load() != 0 ||
		f.control.aliasCount.Load() != 0 || f.stray.Load() != 0 {
		t.Fatalf("missing isolation: connected=%t/%t replies=%d sent=%d return=%d aliases=%d stray=%d",
			pair.host.Connected(), pair.controller.Connected(), p.queries.Load(), p.outbound.Load(),
			f.checks.Load(), f.control.aliasCount.Load(), f.stray.Load())
	}
	t.Logf("B unreachable for 24s: discovery replies=%d outbound checks=%d return checks=0", p.queries.Load(), p.outbound.Load())
	f.station.moved.Store(false)
	pair.control.exchange(t, "back-on-A", 18*time.Second)
	fresh := pair.open(t, ctx)
	defer fresh.close()
	fresh.exchange(t, "new-on-A", 4*time.Second)
	t.Log("original grant usable again on A")
}

func TestRoamingNoReturnPath(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_MATRIX") != "1" {
		t.Skip("set PEERTTY_NETWORK_MATRIX=1 to run the closed NAT comparison")
	}
	for _, v6 := range []bool{false, true} {
		name := "v4"
		if v6 {
			name = "v6"
		}
		t.Run(name, func(t *testing.T) {
			exerciseHandover(t, handoverCase{rewritten: true, initialIPv6: v6,
				network: &handoverNetwork{twoServers: true, noVPN: true, closedNAT: true, idle: time.Second}})
		})
	}
}

// Vary the position of the one usable VPN mapping, independently of the
// discovery socket that must reach it. Both networks are IPv4-only.
func TestRoamingCandidateOrder(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_MATRIX") != "1" {
		t.Skip("set PEERTTY_NETWORK_MATRIX=1 to vary signed candidate order")
	}
	for origin := uint8(1); origin <= 2; origin++ {
		for prior := range 6 {
			t.Run(fmt.Sprintf("port%d/position%d", origin, prior+1), func(t *testing.T) {
				p := &handoverNetwork{wifiSource: 2, stationSource: origin, singleVPN: true,
					extraVPN: 5, beforeVPN: prior, idle: 2400 * time.Millisecond}
				exerciseHandover(t, handoverCase{rewritten: true, mappedPair: true, network: p})
			})
		}
	}
}

// Mix faults that occur together on a hotspot. Changing only one
// parameter at a time misses interactions between the recovery timers,
// the return port rotation and an interruption during address acquisition.
func TestRoamingCombined(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_MATRIX") != "1" {
		t.Skip("set PEERTTY_NETWORK_MATRIX=1 to run compound outages")
	}
	for _, v6 := range []bool{false, true} {
		name := "v4"
		if v6 {
			name = "v6"
		}
		run := func(kind string, gap time.Duration, p *handoverNetwork) {
			p.idle = 2400 * time.Millisecond
			t.Run(name+"/"+kind, func(t *testing.T) {
				exerciseHandover(t, handoverCase{rewritten: true, initialIPv6: v6, mappedPair: true, gap: gap, network: p})
			})
		}
		run("hotspot", 8*time.Second, &handoverNetwork{wifiSource: 2, stationSource: 2, extraVPN: 5, singleVPN: true})
		run("intermittent_discovery", 5*time.Second, &handoverNetwork{wifiSource: 2, stationSource: 2, skipReplies: 3, delay: 75 * time.Millisecond})
		run("slow_second_port", 0, &handoverNetwork{wifiSource: 2, stationSource: 2, singleVPN: true,
			extraVPN: 5, delay: 75 * time.Millisecond, aliasDelay: 3100 * time.Millisecond})
		run("loss_after_join", 8*time.Second, &handoverNetwork{delay: 65 * time.Millisecond, loseEvery: 11})
		run("roaming_controller", 6*time.Second, &handoverNetwork{controllerMoves: true, dropService: service})
		run("blocked_after_join", 5*time.Second, &handoverNetwork{obstruction: "egress", delay: 65 * time.Millisecond})
	}
}

// The full WAN matrix uses real ICE, DTLS and SCTP timers. Opt in so a
// normal development build does not spend minutes on injected outages.
func TestRoamingNetworks(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_MATRIX") != "1" {
		t.Skip("set PEERTTY_NETWORK_MATRIX=1 to run the extended WAN matrix")
	}
	run := func(name string, c handoverCase, p *handoverNetwork) {
		c.rewritten = true
		c.network = p
		t.Run(name, func(t *testing.T) { exerciseHandover(t, c) })
	}
	for _, v6 := range []bool{false, true} {
		initial := "v4"
		if v6 {
			initial = "v6"
		}
		mapped := handoverCase{initialIPv6: v6, mappedPair: true}
		for a := uint8(1); a <= 2; a++ {
			for b := uint8(1); b <= 2; b++ {
				run(fmt.Sprintf("%s/ten_targets_%d%d", initial, a, b), mapped, &handoverNetwork{
					wifiSource: a, stationSource: b, extraVPN: 5, singleVPN: true, idle: 2400 * time.Millisecond})
			}
		}
		for _, ms := range []int{0, 350, 1150, 1850} {
			run(fmt.Sprintf("%s/phase_%dms", initial, ms), mapped, &handoverNetwork{
				wifiSource: 2, stationSource: 2, idle: time.Duration(ms) * time.Millisecond})
		}
		for _, ms := range []int{3100, 4900} {
			for a := uint8(1); a <= 2; a++ {
				run(fmt.Sprintf("%s/late_hint_%d_%dms", initial, a, ms), mapped, &handoverNetwork{
					wifiSource: a, stationSource: 2, aliasDelay: time.Duration(ms) * time.Millisecond,
					idle: 2050 * time.Millisecond})
			}
		}
		for _, gap := range []int{2, 5, 8, 11, 19, 27} {
			c := mapped
			c.gap = time.Duration(gap) * time.Second
			run(fmt.Sprintf("%s/gap_%ds", initial, gap), c, &handoverNetwork{idle: time.Second})
		}
		for _, mode := range []struct {
			name    string
			mapping vnet.EndpointDependencyType
		}{
			{"stable", vnet.EndpointIndependent}, {"per_ip", vnet.EndpointAddrDependent}, {"per_endpoint", vnet.EndpointAddrPortDependent},
		} {
			run(initial+"/direct_"+mode.name, handoverCase{initialIPv6: v6}, &handoverNetwork{
				idle: 2 * time.Second, openWiFi: true, noVPN: true, newMapping: mode.mapping})
		}
		run(initial+"/to_v6", handoverCase{initialIPv6: v6}, &handoverNetwork{toIPv6: true, idle: time.Second})
		run(initial+"/vpn_and_wifi", handoverCase{initialIPv6: v6}, &handoverNetwork{twoServers: true, idle: time.Second})
		run(initial+"/controller_moves", mapped, &handoverNetwork{controllerMoves: true, idle: 2 * time.Second})
		run(initial+"/host_socket", handoverCase{initialIPv6: v6, hostOnly: true}, &handoverNetwork{idle: time.Second})
		run(initial+"/standby", handoverCase{initialIPv6: v6, reserveOnly: true, gap: 5 * time.Second}, &handoverNetwork{idle: time.Second})
		run(initial+"/one_stun", mapped, &handoverNetwork{idle: time.Second, dropService: service})
		run(initial+"/drop_first_queries", mapped, &handoverNetwork{idle: 2 * time.Second, skipReplies: 3})
		run(initial+"/latency", mapped, &handoverNetwork{idle: time.Second, delay: 95 * time.Millisecond})
		run(initial+"/loss", mapped, &handoverNetwork{idle: 2 * time.Second, loseEvery: 9})
		for _, fault := range []string{"ingress", "egress", "udp", "stun"} {
			run(initial+"/blocked_"+fault, mapped, &handoverNetwork{idle: time.Second, obstruction: fault})
		}
	}
}
