package transport

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/pion/stun/v4"
)

// Some UDP proxies attribute every inbound packet to the original STUN
// destination. An authenticated probe still reaches us, but its apparent
// sender is unusable. The optional mapping on that probe is only a hint:
// a separate challenge on an advertised port must prove the return path.
// All fields except the search loop's returnCycle are guarded by roaming.mu.
type returnHints struct {
	supported bool
	paired    bool
	bundle    bool
	local     []wirePath    // additional local sockets and their advertised mappings
	hosts     []*roamSocket // signed IPv4 host candidates, separate from STUN sockets
	remote    []netip.AddrPort
	servers   []netip.AddrPort
	targets   []netip.AddrPort
	excluded  map[netip.Addr]bool
	sent      time.Time
	missed    time.Time // a discovery transaction timed out without a mapping
	mappedAt  time.Time // a valid discovery response on either socket
	returnCandidate
	other       returnCandidate
	tryOther    bool
	retry       wirePath
	aliased     netip.Addr // local IPv4 address on which the sender was rewritten
	lastCheck   time.Time
	checked     time.Time // successful UDP write to the observed hint, not a proof
	usedReserve time.Time
}

type returnCandidate struct {
	address       netip.AddrPort
	seen, changed time.Time
	next          int
}

func (c *returnCandidate) fresh(now time.Time) bool {
	return c.address.IsValid() && now.Sub(c.seen) < pathLifetime
}

func (h *returnHints) matches(addr netip.AddrPort, now time.Time) bool {
	return h.address == addr && h.fresh(now) || h.other.address == addr && h.other.fresh(now)
}

func (r *roaming) enableReturnHints(bases map[candidateEndpoint]netip.AddrPort) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := &r.returns
	if !h.supported {
		return
	}
	h.excluded = make(map[netip.Addr]bool)
	for ep := range bases {
		h.excluded[endpoint(ep.ip, ep.port).Addr()] = true
	}
	for local, s := range r.sockets {
		h.excluded[local.Addr()] = true
		if services := s.services.Load(); services != nil {
			for _, srv := range *services {
				h.excluded[srv.Addr()] = true
				if s.mapped && publicIPv4(srv.Addr()) && !slices.Contains(h.servers, srv) {
					h.servers = append(h.servers, srv)
				}
			}
		}
	}
	slices.SortFunc(h.servers, netip.AddrPort.Compare)
	for _, dst := range slices.Concat(h.remote, r.mapped) {
		if publicIPv4(dst.Addr()) && !h.excluded[dst.Addr()] && !slices.Contains(h.targets, dst) {
			h.targets = append(h.targets, dst)
		}
	}
}

func appendReturnAddress(payload []byte, addr netip.AddrPort) []byte {
	ip := addr.Addr().As4()
	return binary.BigEndian.AppendUint16(append(payload, ip[:]...), addr.Port())
}

func decodeReturnAddress(b []byte) netip.AddrPort {
	if len(b) != 6 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b)), binary.BigEndian.Uint16(b[4:]))
}

func validReturnAddress(addr netip.AddrPort) bool {
	return publicIPv4(addr.Addr()) && addr.Port() >= 1024
}

// A port that reaches the VPN may not reach the peer's Wi-Fi and vice
// versa. Let either authenticated check carry both current mappings.
// Never mix public IPs or extend the lifetime of a mapping itself.
func (h *returnHints) appendCheck(token []byte, addr netip.AddrPort, other *roamSocket, now time.Time) ([]byte, *roamSocket) {
	payload := appendReturnAddress(token, addr)
	if !h.bundle || other == nil || other.retired {
		return payload, nil
	}
	d := other.discovery
	if !validReturnAddress(d.mapped) || d.mapped.Addr() != addr.Addr() || d.mapped == addr || now.Sub(d.sent) >= pathLifetime {
		return payload, nil
	}
	return binary.BigEndian.AppendUint16(payload, d.mapped.Port()), other
}

func (h *returnHints) decodeCheck(body []byte) (hints [2]netip.AddrPort, ok bool) {
	const single = 16 + 6 // challenge and one IPv4 address:port
	if !h.supported || len(body) != single && !(h.bundle && len(body) == single+2) {
		return hints, false
	}
	hints[0] = decodeReturnAddress(body[16:single])
	if len(body) > single {
		hints[1] = netip.AddrPortFrom(hints[0].Addr(), binary.BigEndian.Uint16(body[single:]))
		if !validReturnAddress(hints[0]) || !validReturnAddress(hints[1]) || hints[0] == hints[1] {
			return hints, false
		}
	}
	return hints, true
}

func (h *returnHints) observe(addr netip.AddrPort, now time.Time) bool {
	if h.excluded == nil || !validReturnAddress(addr) || h.excluded[addr.Addr()] {
		return false
	}
	// The optional second port must be on the same public IPv4 address.
	// Repeated observations refresh a slot without restarting its rotation.
	for _, c := range []*returnCandidate{&h.returnCandidate, &h.other} {
		if c.address == addr {
			c.seen = now
			return false
		}
	}
	c := &h.returnCandidate
	if h.paired && addr.Addr() == h.address.Addr() {
		if h.other.changed.Before(h.changed) {
			c = &h.other
		}
	} else if now.Sub(h.other.changed) < pathLifetime {
		return false
	}
	if now.Sub(c.changed) < pathLifetime {
		return false
	}
	if addr.Addr() != h.address.Addr() {
		h.other = returnCandidate{}
	}
	c.address, c.changed, c.seen = addr, now, now
	return true
}

// Wake the existing search loop rather than starting a sender from a
// socket reader. A STUN reply and a peer hint may share a single wakeup.
func (r *roaming) signalReturn() {
	select {
	case r.returnReady <- struct{}{}:
	default:
	}
}

func (h *returnHints) clearObservation() {
	h.returnCandidate, h.other = returnCandidate{}, returnCandidate{}
	h.sent, h.lastCheck = time.Time{}, time.Time{}
	h.missed, h.mappedAt = time.Time{}, time.Time{}
	h.checked, h.usedReserve = time.Time{}, time.Time{}
	h.tryOther = false
	h.retry = wirePath{}
	h.aliased = netip.Addr{}
}

func (h *returnHints) recordCheck(p wirePath, now time.Time) {
	if !p.addr.IsValid() || p.addr != h.address && p.addr != h.other.address {
		return
	}
	h.checked = now
	for _, port := range h.local {
		if p.socket == port.socket {
			h.usedReserve = now
			return
		}
	}
}

// Keep one rate limit across all sources and both remote ports. A fresh
// ICE exchange tries every mapped pair. Give each port its own cursor so
// alternating between them cannot permanently skip half of the pairs.
func (h *returnHints) nextCheck(now time.Time, original *roamSocket, sources []*roamSocket) wirePath {
	if now.Sub(h.lastCheck) < pathSearchInterval {
		return wirePath{}
	}
	c, alternate := &h.returnCandidate, &h.other
	if alternate.fresh(now) && (h.tryOther || !c.fresh(now)) {
		c, alternate = alternate, c
	}
	if !c.fresh(now) {
		return wirePath{}
	}
	ports := make([]*roamSocket, 0, len(h.local)+len(sources)+len(h.hosts))
	// A second hint can arrive after the first check. Use the negotiated
	// capability, not its arrival time, to keep both cursors on a stable
	// order. Cover the ordinary ICE pairs before trying the extra ports.
	first := max(0, slices.Index(sources, original))
	ordered := slices.Concat(sources[first:], sources[:first])
	h.deferAliased(ordered)
	head := 0
	if h.paired {
		head = min(2, len(ordered))
	}
	// If one hint arrived several ticks late, finish its first ordinary
	// checks before spending another tick on the other hint's reserves.
	// Keep the total cursor so wrapping the list cannot regain priority.
	if c.next >= head && alternate.next < head && alternate.fresh(now) {
		c = alternate
	}
	ports = append(ports, ordered[:head]...)
	for _, p := range h.local {
		ports = append(ports, p.socket)
	}
	for i := range max(len(ordered)-head, len(h.hosts)) {
		if i+head < len(ordered) {
			ports = append(ports, ordered[i+head])
		}
		if i < len(h.hosts) {
			ports = append(ports, h.hosts[i])
		}
	}
	h.deferAliased(ports)
	for range ports {
		s := ports[c.next%len(ports)]
		c.next++
		select {
		case <-s.done:
			continue
		default:
		}
		h.lastCheck = now
		h.tryOther = c != &h.other
		return wirePath{s, c.address}
	}
	return wirePath{}
}

// A reply on the interface whose source was rewritten is less promising.
// Keep it eligible, after the other signed interfaces.
func (h *returnHints) deferAliased(ports []*roamSocket) {
	if h.aliased.IsValid() {
		slices.SortStableFunc(ports, func(a, b *roamSocket) int {
			left, right := a.bound.Addr() == h.aliased, b.bound.Addr() == h.aliased
			if left == right {
				return 0
			}
			if left {
				return 1
			}
			return -1
		})
	}
}

func (r *roaming) checkReturn(now time.Time, sources []*roamSocket) bool {
	r.mu.Lock()
	h := &r.returns
	var check wirePath
	if p := h.retry; p.socket != nil && now.Sub(h.lastCheck) >= pathSearchInterval {
		h.retry = wirePath{}
		// A reply removes its pending challenge. Recheck only the same
		// outstanding token, with its original deadline and rate limit.
		if ch, ok := r.challenges[p]; ok && ch.triggered && ch.sent.Equal(h.lastCheck) &&
			!p.socket.retired && now.Sub(ch.issued) < pathLifetime && h.matches(p.addr, now) {
			check, h.lastCheck = p, now
		}
	}
	if check.socket == nil {
		check = h.nextCheck(now, r.logical.socket, sources)
	}
	r.mu.Unlock()
	if check.socket == nil {
		return false
	}
	r.challenge(check, now)
	return true
}

// A dedicated wildcard socket avoids binding the regular recovery socket
// to a discovery service on gateways that rewrite UDP sources.
type returnDiscovery struct {
	server, mapped netip.AddrPort
	id             [stun.TransactionIDSize]byte
	sent           time.Time
	listenUntil    time.Time // last successful hint write plus one response window
	recheck        bool
}

const returnRetryDelay = 1500 * time.Millisecond

func (s *roamSocket) readReturnMapping(raw []byte, from netip.AddrPort) {
	msg := bindingMessage(raw, stun.BindingSuccess)
	if msg == nil {
		return
	}
	r := s.owner
	select {
	case <-r.done:
		return
	case <-s.done:
		return
	default:
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	d := &s.discovery
	if s.retired || r.ctx.Err() != nil || !d.server.IsValid() || d.server != from ||
		d.id != msg.TransactionID || d.mapped.IsValid() || time.Since(d.sent) >= pathLifetime {
		return
	}
	addr, ok := mappedAddress(msg)
	if !ok || !validReturnAddress(addr) || addr.Addr() == from.Addr() {
		return
	}
	d.mapped = addr
	r.returns.mappedAt = time.Now()
	s.services.Store(&[]netip.AddrPort{from})
	r.signalReturn()
}

// Owned by the regular two-second search loop. There is no network lookup
// while connected or while waiting for approval. The service list contains
// only previous transaction-confirmed public STUN endpoints.
type returnCycle struct {
	recoverySockets
	partner                *recoverySockets // only accessed on the owning search loop
	nextServer, nextTarget int
	paired                 bool
	bothOnOldExit          bool
	targets                []netip.AddrPort
	lastBatch              time.Time
}

// Each service gets its own socket, just as it does in a fresh ICE offer.
// Keep a single discovery cycle for older peers and single-service setups.
type returnSearch struct {
	ports       [2]returnCycle
	recentPorts discoveryPorts
}

// A signed list may start with all ports of one interface. Interleave
// public addresses and keep a turn for reserves. Try adjacent pairs of
// ports, then swap sides. A slow or missing socket cannot starve a port:
// each socket visits every signed destination exactly once per cycle.
// The original list stays intact for authentication checks.
func (h *returnHints) pairedTargets() [2][]netip.AddrPort {
	type group struct {
		addr    netip.Addr
		reserve bool
	}
	var order []group
	groups := make(map[group][]netip.AddrPort)
	for _, dst := range h.targets {
		k := group{dst.Addr(), slices.Contains(h.remote, dst)}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], dst)
	}
	var result [2][]netip.AddrPort
	for round := 0; len(result[0]) < len(h.targets); round++ {
		for _, k := range order {
			g := groups[k]
			if round >= len(g) {
				continue
			}
			// Even indices first, then odd. Advancing just one index per
			// round makes one socket repeat the other's previous target
			// while both leave the end of a long group unchecked.
			i := 2 * round
			if i >= len(g) {
				i = 2*(round-(len(g)+1)/2) + 1
			}
			result[0] = append(result[0], g[i])
			result[1] = append(result[1], g[(i+1)%len(g)])
		}
	}
	return result
}

func (s *returnSearch) step(r *roaming, now time.Time, open func(string) (*roamSocket, error)) {
	r.mu.Lock()
	paired := r.returns.paired && len(r.returns.servers) > 1
	if paired && !s.ports[0].paired {
		targets := r.returns.pairedTargets()
		s.ports[0].targets, s.ports[1].targets = targets[0], targets[1]
		s.ports[0].paired, s.ports[1].paired = true, true
		if r.returns.bundle {
			s.ports[0].partner, s.ports[1].partner = &s.ports[1].recoverySockets, &s.ports[0].recoverySockets
		}
		s.ports[1].nextServer = 1
	}
	// Decide before replacing either socket. Otherwise the two services
	// would see different evidence for the very same network transition.
	a, b := s.ports[0].probe, s.ports[1].probe
	both := paired && a != nil && b != nil && r.returns.excluded[a.discovery.mapped.Addr()] &&
		r.returns.excluded[b.discovery.mapped.Addr()]
	s.ports[0].bothOnOldExit, s.ports[1].bothOnOldExit = both, both
	servers := r.returns.servers
	r.mu.Unlock()
	if len(servers) == 0 {
		return
	}
	for i := range s.ports {
		if i != 0 && !paired {
			break
		}
		c := &s.ports[i]
		server := servers[c.nextServer%len(servers)]
		c.step(r, now, s.discoveryOpener(r, server, now, open))
	}
}

func (s *returnSearch) probeReady(r *roaming, now time.Time) {
	s.ports[0].probeReady(r, now)
	if s.ports[1].paired {
		s.ports[1].probeReady(r, now)
	}
}

func (s *returnSearch) retireUnused(r *roaming, now time.Time) {
	for i := range s.ports {
		if s.ports[i].previous != nil {
			s.ports[i].retireUnused(r, now, nil)
		}
	}
}

func (s *returnSearch) reset() {
	s.recentPorts.release(time.Now())
	for i := range s.ports {
		c := &s.ports[i]
		c.refreshAt, c.lastBatch = time.Time{}, time.Time{}
		c.nextTarget = 0
	}
}

func (s *returnSearch) close() {
	for i := range s.ports {
		s.ports[i].close()
	}
}

// Replacing a port at the same cadence as the peer's hint rate limit can
// leave it checking an expired mapping on every tick. Recheck a working
// port once, using the same server and a new transaction. A discovery
// socket opened during a Wi-Fi outage may still route to the old network.
// If it never had a mapping, retry on a fresh socket at the next eligible
// tick instead of holding that interface for the full response window.
// Called by the search loop with r.mu held.
func (c *returnCycle) recheckServer(r *roaming, now time.Time) netip.AddrPort {
	s := c.probe
	if s == nil || c.refreshAt.IsZero() || s == r.physical.socket {
		return netip.AddrPort{}
	}
	d := &s.discovery
	if !d.mapped.IsValid() {
		if d.server.IsValid() && now.Sub(d.sent) >= returnRetryDelay {
			r.returns.missed = now
			if !d.recheck {
				c.refreshAt = now
			}
		}
		return netip.AddrPort{}
	}
	// An old network can still answer STUN while peer traffic is lost.
	// With two discovery ports, let an unselected port on that exit try
	// the new default route after three search intervals. Never evict an
	// earlier receiver that may still be waiting for the peer's check.
	originalExit := r.returns.excluded[d.mapped.Addr()]
	// If both new sockets were opened just before B came up, they can
	// get stuck on A together. Allow one more rotation while the first
	// receiver is still listening. Keep both original response deadlines.
	retry := c.previous == nil && now.Sub(d.sent) >= 3*pathSearchInterval
	if c.previous != nil && c.older == nil && c.bothOnOldExit {
		retry = now.Sub(d.sent) >= 2*pathSearchInterval
	}
	if c.paired && retry && originalExit && !d.recheck && now.Before(d.listenUntil) {
		c.refreshAt = now
	}
	if now.Before(c.refreshAt) {
		return netip.AddrPort{}
	}
	if d.recheck {
		c.refreshAt = d.sent.Add(pathLifetime)
	} else if now.Before(d.listenUntil) && !originalExit {
		// Keep a new mapping stable while the peer tries its interfaces.
		d.mapped = netip.AddrPort{}
		c.refreshAt = now.Add(pathSearchInterval)
		return d.server
	}
	return netip.AddrPort{}
}

func (c *returnCycle) step(r *roaming, now time.Time, open func(string) (*roamSocket, error)) {
	r.mu.Lock()
	servers, targets := r.returns.servers, r.returns.targets
	server := c.recheckServer(r, now)
	r.mu.Unlock()
	c.probeReady(r, now)
	if len(servers) == 0 || len(targets) == 0 || r.ctx.Err() != nil {
		return
	}
	c.refresh(r, "udp4", now, open)
	s := c.probe
	if s == nil || !now.Before(c.refreshAt) {
		return
	}
	r.mu.Lock()
	// An early wake-up can be just before the regular search tick. Do
	// not replace an in-flight transaction before its server can reply.
	if s.discovery.mapped.IsValid() || (s.discovery.server.IsValid() && now.Sub(s.discovery.sent) < returnRetryDelay) {
		r.mu.Unlock()
		return
	}
	recheck := server.IsValid()
	if !recheck {
		server = servers[c.nextServer%len(servers)]
		c.nextServer++
		if c.paired {
			c.nextServer++
		}
	}
	msg, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	if err == nil {
		s.discovery = returnDiscovery{
			server: server, id: msg.TransactionID, sent: now,
			listenUntil: s.discovery.listenUntil, recheck: recheck,
		}
	}
	r.mu.Unlock()
	if err == nil && r.ctx.Err() == nil {
		_, _ = s.UDPConn.WriteTo(msg.Raw, net.UDPAddrFromAddrPort(server))
	}
}

func (c *returnCycle) probeReady(r *roaming, now time.Time) {
	r.mu.Lock()
	targets := r.returns.targets
	s := c.probe
	ready := s != nil && s.discovery.mapped.IsValid() && now.Before(c.refreshAt)
	r.mu.Unlock()
	if !ready {
		return
	}
	// This same socket must also send to the peer's non-aliased ports so a
	// port-restricted NAT permits the independent return challenge.
	batch := 8
	if c.paired {
		// Split the original eight destinations between the two sockets.
		// A second STUN callback must not trigger another batch.
		if now.Sub(c.lastBatch) < returnRetryDelay {
			return
		}
		c.lastBatch = now
		batch /= 2
		targets = c.targets
	}
	var other *roamSocket
	if c.partner != nil {
		other = c.partner.probe
	}
	for range min(batch, len(targets)) {
		dst := targets[c.nextTarget%len(targets)]
		c.nextTarget++
		r.sendProbe(wirePath{s, dst}, now, regularProbe, other)
	}
}
