package transport

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
)

const pathLifetime = 10 * time.Second
const pathSearchInterval = 2 * time.Second
const pathRetryFloor = 1500 * time.Millisecond

// Limit extra startup traffic to at most 48 KB per side before framing.
// After a verified handover, at most 6 KB protect application records
// and 2 KiB protect ICE checks on the selected path.
const (
	startupCopyLimit   = 32
	startupDatagramMax = 1500
	startupCopyWindow  = 20 * time.Second
	handoverCopyLimit  = 4
	iceCopyLimit       = 2 // per direction of the binding exchange
	iceCopyMax         = 512
)

type handoverCopies struct {
	application, requests, responses uint8
}

type routeChallenge struct {
	token        [16]byte
	issued, sent time.Time
	standbyOnly  bool
	triggered    bool
}

// One instance belongs to one PeerConnection for the whole signed grant. ICE
// still verifies consent, DTLS still pins the peer certificate, and SCTP still
// owns every terminal stream. Only the UDP path beneath them can change.
type roaming struct {
	ctx           context.Context
	done          chan struct{}
	closeOnce     sync.Once
	listen        func(string, *net.UDPAddr) (transport.UDPConn, error)
	key           *ecdh.PrivateKey
	keys          atomic.Pointer[roamCipher]
	inbound       atomic.Bool                // a verified ICE request or a fresh grant-bound challenge
	rewritten     atomic.Pointer[netip.Addr] // local interface that saw a verified peer challenge attributed to STUN
	mu            sync.Mutex
	remoteKey     string
	returns       returnHints
	returnReady   chan struct{}
	offerer       bool
	targets       []netip.AddrPort
	mapped        []netip.AddrPort               // advertised remote UDP mappings
	recent        []netip.AddrPort               // bounded, previously authenticated peer endpoints
	logical       wirePath                       // ICE's selected candidate socket and remote address
	sockets       map[netip.AddrPort]*roamSocket // actual bound candidate sockets
	standby       wirePath                       // different interface, selected from successful ICE checks
	observed      wirePath                       // latest peer-reflexive ICE request, not a confirmed route
	observedAt    time.Time
	physical      wirePath // independently validated path on the current network
	physicalName  string
	physicalIf    int // kernel interface index on this path's authenticated response
	lastProof     time.Time
	lastProbeSent time.Time
	lastProbeSeen time.Time
	lastAliased   time.Time
	confirmed     map[wirePath]time.Time
	challenges    map[wirePath]routeChallenge
	started       time.Time
	initialChecks map[wirePath]time.Time
	nominated     bool
	startupAt     time.Time
	startupCopies int
	startupDone   atomic.Bool
	copyUntil     time.Time // one shared handover window across sockets
	copiesLeft    handoverCopies
}

func newRoaming(ctx context.Context) (*roaming, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &roaming{ctx: ctx, done: make(chan struct{}), returnReady: make(chan struct{}, 1), key: key, sockets: make(map[netip.AddrPort]*roamSocket), confirmed: make(map[wirePath]time.Time),
		challenges: make(map[wirePath]routeChallenge)}, nil
}

// The worker cancels admission and all SSH streams before sending REVOKE on
// the grant's reliable control stream. Keep its already validated path alive
// for that final exchange, until Peer.Close releases the actual transport.
func (r *roaming) close() {
	r.closeOnce.Do(func() {
		close(r.done)
		r.mu.Lock()
		ports := r.returns.local
		r.mu.Unlock()
		for _, port := range ports {
			port.socket.Close()
		}
	})
}

func (r *roaming) advertise(sdp string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, port := range r.returns.local {
		sdp += "a=" + returnPortAttribute + ":" + port.addr.String() + "\r\n"
	}
	return sdp + "a=" + roamAttribute + ":" + base64.RawStdEncoding.EncodeToString(r.key.PublicKey().Bytes()) + "\r\n" +
		"a=" + returnAttribute + ":1\r\n" +
		"a=" + returnPairAttribute + ":1\r\n" +
		"a=" + returnBundleAttribute + ":1\r\n"
}

func (r *roaming) setRemote(remote remoteICE, offerer bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.remoteKey, r.offerer = remote.roamKey, offerer
	r.returns.supported = remote.returnHints
	r.returns.paired = remote.returnHints && remote.returnPair
	r.returns.bundle = r.returns.paired && remote.returnBundle
	r.returns.remote = remote.returnPorts
	r.targets, r.mapped = remote.contacts, remote.mapped
}

func (r *roaming) enable(receiptSignature []byte, connected func() bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := r.remoteKey
	if key == "" { // A previous release uses ordinary ICE throughout.
		return nil
	}
	if len(receiptSignature) != ed25519.SignatureSize || r.keys.Load() != nil {
		return errors.New("expected a single signed receipt for direct path recovery")
	}
	keys, err := newRoamCipher(r.key, key, receiptSignature, r.offerer)
	if err != nil {
		return err
	}
	r.started = time.Now()
	r.initialChecks = make(map[wirePath]time.Time)
	r.keys.Store(keys)
	go r.search(connected)
	return nil
}

// reserveStartupCopy is shared by the original and migrated egress paths.
// Only DTLS on a nominated ICE pair and bound authorization may use it.
func (r *roaming) reserveStartupCopy(data []byte, now time.Time) bool {
	if r.startupDone.Load() || r.keys.Load() == nil || r.ctx.Err() != nil || len(data) < 13 || len(data) > startupDatagramMax ||
		data[1] != 0xfe || (data[0] != 20 && data[0] != 22 && data[0] != 23) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.startupAt.IsZero() {
		r.startupAt = now
	}
	if now.Sub(r.startupAt) >= startupCopyWindow || r.startupCopies >= startupCopyLimit {
		r.startupDone.Store(true)
		return false
	}
	r.startupCopies++
	return true
}

// The caller holds r.mu and has selected the verified egress. ICE still
// needs its own response before the worker can report a healthy route.
// Give the first few checks a separate budget so they cannot consume
// the copies reserved for SSH. No additional transaction is generated.
func (r *roaming) reserveHandoverCopy(data []byte) bool {
	if r.copiesLeft == (handoverCopies{}) || len(data) < 13 || len(data) > startupDatagramMax {
		return false
	}
	if !time.Now().Before(r.copyUntil) || r.ctx.Err() != nil {
		r.copiesLeft = handoverCopies{}
		return false
	}
	select {
	case <-r.done:
		return false
	default:
	}
	left := &r.copiesLeft.application
	if data[0] != 23 || data[1] != 0xfe {
		if len(data) > iceCopyMax || !stun.IsMessage(data) {
			return false
		}
		msg := stun.Message{Raw: data}
		if msg.Decode() != nil || !msg.Contains(stun.AttrMessageIntegrity) {
			return false
		}
		switch {
		case isICERequest(&msg):
			left = &r.copiesLeft.requests
		case msg.Type == stun.BindingSuccess:
			left = &r.copiesLeft.responses
		default:
			return false
		}
	}
	if *left == 0 {
		return false
	}
	*left--
	return true
}

func (r *roaming) write(pair wirePath, data []byte) (bool, error) {
	keys := r.keys.Load()
	if keys == nil || len(data) == 0 {
		return false, nil
	}
	r.mu.Lock()
	// Pion only emits DTLS on its nominated pair. Before the first handshake
	// a connectivity check also gives us a pair to carry across a moved link.
	if data[0] >= 20 && data[0] <= 63 {
		if r.nominated && r.logical != pair {
			// ICE has just nominated a different pair with a successful
			// round trip. Let its first DTLS packet use that verified path.
			r.physical, r.physicalIf, r.physicalName, r.lastProof = wirePath{}, 0, "", time.Time{}
		}
		r.logical = pair
		r.nominated = true
		r.initialChecks = nil
	} else if !r.nominated && iceCheck(data) {
		if r.logical.socket == nil {
			r.logical = pair
		}
		// A person can deliver the receipt long after the first ICE checklist.
		// Keep it eligible until expiry without sending at ICE's initial rate.
		now := time.Now()
		if r.physical.socket == nil && now.Sub(r.started) > 8*time.Second {
			if now.Sub(r.initialChecks[pair]) < 3*time.Second {
				r.mu.Unlock()
				return true, nil
			}
			r.initialChecks[pair] = now
		}
	} else if r.nominated && pair != r.logical && !pair.socket.standbyAfter.IsZero() &&
		time.Now().Before(pair.socket.standbyAfter) && peerICECheck(data) {
		// ICE runs all candidates on one task loop. A saturated VPN socket
		// can otherwise consume one timeout per standby request and reply.
		// Keep the selected pair, other sockets and handover probes live.
		r.mu.Unlock()
		return true, nil
	}
	path := r.physical
	use := path.socket != nil && r.logical == pair
	repeat := use && r.reserveHandoverCopy(data)
	r.mu.Unlock()
	if !use {
		return false, nil
	}
	// UDP transmission errors during an interface change are transient. Keep
	// ICE/SCTP alive to retransmit over the next validated path.
	var err error
	if r.reserveStartupCopy(data, time.Now()) || repeat {
		wire := keys.seal(pathData, data)
		_, err = writeStartupDatagram(path.socket.UDPConn, wire, net.UDPAddrFromAddrPort(path.addr), true)
	} else {
		err = path.send(keys, pathData, data)
	}
	if routeUnavailable(err) || errors.Is(err, net.ErrClosed) {
		return true, nil
	}
	return true, err
}

func iceCheck(data []byte) bool {
	m := stun.Message{Raw: data}
	return stun.IsMessage(data) && m.Decode() == nil && isICERequest(&m)
}

func isICERequest(m *stun.Message) bool {
	return m.Type == stun.BindingRequest && m.Contains(stun.AttrUsername) && m.Contains(stun.AttrMessageIntegrity)
}

func (r *roaming) receiveOn(src wirePath, data []byte, ifIndex int) {
	select {
	case <-r.done:
		return
	default:
	}
	keys := r.keys.Load()
	if keys == nil {
		return
	}
	frame, ok := keys.decrypt(data)
	if !ok || (frame.kind != pathData && r.ctx.Err() != nil) {
		return
	}
	body := frame.body
	now := time.Now()
	r.mu.Lock()
	if src.socket.retired {
		r.mu.Unlock()
		return
	}
	switch frame.kind {
	case pathChallenge, pathStandbyCheck, pathReturnCheck:
		var hints [2]netip.AddrPort
		if frame.kind == pathReturnCheck {
			hints, ok = r.returns.decodeCheck(body)
			if !ok {
				r.mu.Unlock()
				return
			}
			body, frame.kind = body[:16], pathChallenge
		}
		valid := len(body) == 16 && keys.accept(frame.seq)
		aliased := valid && src.socket.discoverySource(src.addr)
		if aliased {
			r.lastAliased = now
			if local := src.socket.bound.Addr(); local.Is4() {
				r.returns.aliased = local
			}
		} else if valid && frame.kind == pathChallenge {
			r.lastProbeSeen = now
		}
		// A one-way interface can preserve the source perfectly. Keep the
		// ordinary reply, but let the other signed interfaces check the
		// return mapping too. Require an exact match on ordinary ingress;
		// only a known discovery alias can obscure the sender.
		if valid && src.socket.mapped && hints[0].IsValid() && (aliased || hints[0] == src.addr) {
			for _, hint := range hints {
				if hint.IsValid() && r.returns.observe(hint, now) {
					r.signalReturn()
				}
			}
		}
		r.mu.Unlock()
		if valid {
			r.inbound.Store(true)
			if aliased {
				// Authentication proves who sent this challenge, not
				// that the discovery server is the peer's return path.
				local := src.socket.bound.Addr()
				r.rewritten.CompareAndSwap(nil, &local)
				return
			}
			_ = src.send(keys, pathResponse, body)
			if frame.kind == pathChallenge {
				r.probePath(src, now, reciprocalProbe)
			}
		}
	case pathResponse:
		pending, found := r.challenges[src]
		if found && len(body) == 16 && [16]byte(body) == pending.token && now.Sub(pending.issued) < pathLifetime && keys.accept(frame.seq) {
			delete(r.challenges, src)
			if len(r.confirmed) < 64 || !r.confirmed[src].IsZero() {
				r.confirmed[src] = now
				if !slices.Contains(r.recent, src.addr) {
					if len(r.recent) == 16 {
						r.recent = r.recent[1:]
					}
					r.recent = append(r.recent, src.addr)
				}
				if !pending.standbyOnly && r.logical.socket != nil && (r.physical.socket == nil || r.physical == src || now.Sub(r.lastProof) > 4*time.Second) {
					if r.physical != src || ifIndex != r.physicalIf || ifIndex > 0 && r.physicalName == "" {
						r.physicalName = kernelInterfaceName(ifIndex)
					}
					// Repeated proofs and rapid changes cannot replenish
					// the budget within this window.
					if r.nominated && r.physical != src && !now.Before(r.copyUntil) {
						r.copyUntil = now.Add(pathLifetime)
						r.copiesLeft = handoverCopies{application: handoverCopyLimit, requests: iceCopyLimit, responses: iceCopyLimit}
					}
					r.physical, r.physicalIf, r.lastProof = src, ifIndex, now
				}
			}
		}
		r.mu.Unlock()
	case pathData:
		_, verified := r.confirmed[src]
		pair := r.logical
		deliver := verified && pair.socket != nil && len(body) != 0 && keys.accept(frame.seq)
		r.mu.Unlock()
		if deliver {
			pair.socket.deliver(body, net.UDPAddrFromAddrPort(pair.addr))
		}
	default:
		r.mu.Unlock()
	}
}

// After a NAT rebinding the moving peer can still get ICE replies and see
// a healthy connection. The stationary peer must check the new source on
// the socket that received it. Never use an ICE request as return proof.
func (r *roaming) observeRebinding(base, source netip.AddrPort, now time.Time) {
	if r.keys.Load() == nil || r.ctx.Err() != nil || !source.IsValid() ||
		!(source.Addr().IsGlobalUnicast() || source.Addr().IsLoopback()) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.sockets[base]
	if !r.nominated || s == nil || s != r.logical.socket || source == r.logical.addr ||
		(source.Addr().IsLoopback() && !r.logical.addr.Addr().IsLoopback()) || s.discoverySource(source) {
		return
	}
	r.observed, r.observedAt = wirePath{s, source}, now
}

func (r *roaming) challenge(path wirePath, now time.Time) {
	r.probePath(path, now, regularProbe)
}

type probeReason int

const (
	regularProbe probeReason = iota
	standbyProbe
	recoveryProbe
	reciprocalProbe
)

func (r *roaming) probePath(path wirePath, now time.Time, reason probeReason) {
	r.sendProbe(path, now, reason, nil)
}

// Only the recovery loop can attach its other live discovery socket.
func (r *roaming) sendProbe(path wirePath, now time.Time, reason probeReason, other *roamSocket) {
	standbyOnly := reason == standbyProbe
	if r.ctx.Err() != nil || path.socket.discoverySource(path.addr) {
		return
	}
	r.mu.Lock()
	if path.socket.retired {
		r.mu.Unlock()
		return
	}
	ch, pending := r.challenges[path]
	if pending && ch.standbyOnly && !standbyOnly {
		pending = false // require a fresh recovery response on this exact socket
	}
	// Our last check may have arrived before the peer opened its filter.
	// On the first authenticated challenge from this signed destination
	// retry the outstanding token once. Never renew its lifetime.
	trigger := reason == reciprocalProbe && pending && !ch.triggered && now.Sub(ch.issued) < pathLifetime &&
		path.socket.discovery.mapped.IsValid() && slices.Contains(r.returns.targets, path.addr)
	if pending && !trigger && now.Sub(ch.sent) < pathRetryFloor {
		// A peer check on the exact tuple we just tried is useful even
		// if its response was lost. Spend the next return slot on it,
		// without sending early or treating the request as proof.
		h := &r.returns
		if reason == reciprocalProbe && !ch.triggered && ch.sent.Equal(h.lastCheck) && h.matches(path.addr, now) {
			h.retry = path
			ch.triggered = true
			r.challenges[path] = ch
		}
		r.mu.Unlock()
		return
	}
	// A locally verified path may still lack the reverse proof after a
	// lost reply. Counting a full tick from receipt skips the next search
	// tick even on a low-latency path. Only the selected, recovering path
	// gets this allowance. The ticker and the hint rate limit do not change.
	quiet := pathSearchInterval
	if reason == recoveryProbe && r.physical == path {
		quiet = pathRetryFloor
	}
	if t := r.confirmed[path]; !t.IsZero() && now.Sub(t) < quiet {
		r.mu.Unlock()
		return
	}
	if !pending && len(r.challenges) >= 128 {
		r.mu.Unlock()
		return
	}
	if !pending || now.Sub(ch.issued) >= pathLifetime {
		ch = routeChallenge{issued: now, standbyOnly: standbyOnly}
		rand.Read(ch.token[:])
	}
	if reason == reciprocalProbe {
		ch.triggered = true
	}
	ch.sent = now
	r.challenges[path] = ch
	kind := pathChallenge
	payload := ch.token[:]
	var advertised *roamSocket
	if ch.standbyOnly {
		kind = pathStandbyCheck
	} else if d := path.socket.discovery; d.mapped.IsValid() && now.Sub(d.sent) < pathLifetime && slices.Contains(r.returns.targets, path.addr) {
		kind = pathReturnCheck
		payload, advertised = r.returns.appendCheck(payload, d.mapped, other, now)
	}
	r.mu.Unlock()
	if err := path.send(r.keys.Load(), kind, payload); err == nil && !standbyOnly {
		r.mu.Lock()
		r.lastProbeSent = time.Now()
		r.returns.recordCheck(path, r.lastProbeSent)
		if kind == pathReturnCheck {
			r.returns.sent = r.lastProbeSent
			path.socket.discovery.listenUntil = r.lastProbeSent.Add(pathLifetime)
			if advertised != nil {
				advertised.discovery.listenUntil = path.socket.discovery.listenUntil
			}
		}
		r.mu.Unlock()
	}
}

func (r *roaming) search(connected func() bool) {
	r.searchWith(connected, func(network string) (*roamSocket, error) {
		open := r.listen
		if open == nil {
			open = func(n string, a *net.UDPAddr) (transport.UDPConn, error) { return net.ListenUDP(n, a) }
		}
		c, err := open(network, &net.UDPAddr{})
		if err != nil {
			return nil, err
		}
		return r.socket(c, false), nil
	})
}

func (r *roaming) searchWith(connected func() bool, openSpare func(string) (*roamSocket, error)) {
	var spare [2]recoverySockets
	var handover returnSearch
	defer handover.close()
	defer func() {
		for i := range spare {
			spare[i].close()
		}
	}()
	start := time.Now()
	mappings := r.mappingCycle()
	wasUp := false
	nextTarget := 0
	// A hint usually arrives between two search ticks. Waiting for the
	// first tick that is at least two seconds later can cost four seconds
	// per pair. Schedule from the actual check, preserving the rate limit.
	var retry <-chan time.Time
	checkReturn := func() {
		if retry == nil && r.checkReturn(time.Now(), mappings[0].sources) {
			retry = time.After(pathSearchInterval)
		}
	}
	timer := time.NewTicker(pathSearchInterval)
	defer timer.Stop()
	for {
		select {
		case <-r.ctx.Done():
			<-r.done
			return
		case <-r.done:
			return
		case <-retry:
			retry = nil
			if r.ctx.Err() == nil && !connected() {
				checkReturn()
			}
		case <-r.returnReady:
			if r.ctx.Err() == nil && !connected() {
				checkReturn()
				// The health sample and search ticks are asynchronous. Start
				// discovery on the first quiet sample, then use normal ticks.
				if wasUp && handover.ports[0].refreshAt.IsZero() {
					handover.step(r, time.Now(), openSpare)
				} else {
					handover.probeReady(r, time.Now())
				}
			}
		case now := <-timer.C:
			up := connected()
			wasUp = wasUp || up
			// The last advertised port must also expire if a fresh port
			// cannot be opened or the main ICE path has recovered.
			handover.retireUnused(r, now)
			r.mu.Lock()
			for p, ch := range r.challenges {
				if now.Sub(ch.issued) >= pathLifetime {
					delete(r.challenges, p)
				}
			}
			for p, proof := range r.confirmed {
				if p != r.physical && now.Sub(proof) > time.Minute {
					delete(r.confirmed, p)
				}
			}
			logical, path, lastProof := r.logical, r.physical, r.lastProof
			if path.socket != nil {
				// ICE can keep receiving one-way traffic after a second handover.
				// Verify our actual egress tuple even when Pion still reports up.
				r.mu.Unlock()
				if up {
					r.challenge(path, now)
				} else {
					r.probePath(path, now, recoveryProbe)
				}
				r.mu.Lock()
			}
			healthy := up && (path.socket == nil || now.Sub(lastProof) < 6*time.Second)
			if standby := r.standby; standby.socket != nil && standby != path {
				r.mu.Unlock()
				if healthy {
					r.probePath(standby, now, standbyProbe)
				} else {
					r.challenge(standby, now)
				}
				r.mu.Lock()
			}
			if logical.socket == nil || healthy {
				retry = nil
				// The peer may detect loss one sample before we do. Retain
				// unused authenticated hints until expiry, without sending
				// to them while the selected connection remains healthy.
				h := &r.returns
				if logical.socket == nil || !h.lastCheck.IsZero() || (!h.fresh(now) && !h.other.fresh(now)) {
					h.clearObservation()
				}
				// A subsequent outage may have a different default route.
				for i := range spare {
					spare[i].refreshAt = time.Time{}
				}
				r.mu.Unlock()
				handover.reset()
				continue
			}
			if !wasUp && now.Sub(start) < 8*time.Second {
				// Try the advertised ports first. Do not disturb a path
				// already nominated for the DTLS handshake.
				early := !r.nominated && path.socket == nil
				r.mu.Unlock()
				if early {
					mappings.probe(r, now)
				}
				continue
			}
			observed := r.observed
			if now.Sub(r.observedAt) >= pathLifetime || observed.socket != logical.socket {
				observed = wirePath{}
			}
			targets := slices.Clone(r.recent)
			for _, ep := range []netip.AddrPort{path.addr, logical.addr} {
				if ep.IsValid() && !slices.Contains(targets, ep) {
					targets = append(targets, ep)
				}
			}
			// Cycle through the whole signed list on multihomed machines without
			// sending a burst to every interface on each tick.
			for range min(16, len(r.targets)) {
				ep := r.targets[nextTarget]
				nextTarget = (nextTarget + 1) % len(r.targets)
				if !slices.Contains(targets, ep) {
					targets = append(targets, ep)
				}
			}
			r.mu.Unlock()
			if observed.socket != nil {
				r.challenge(observed, now)
			}
			checkReturn()
			handover.step(r, now, openSpare)
			mappings.probe(r, now)
			var opened [2]bool
			for _, dst := range targets {
				if dst.Addr().IsLoopback() && !logical.addr.Addr().IsLoopback() {
					continue
				}
				if dst.Addr().Is4() == logical.addr.Addr().Is4() {
					r.challenge(wirePath{logical.socket, dst}, now)
				}
				family, network := 0, "udp4"
				if !dst.Addr().Is4() {
					family, network = 1, "udp6"
				}
				if !opened[family] {
					opened[family] = true
					spare[family].refresh(r, network, now, openSpare)
				}
				if s := spare[family].probe; s != nil {
					r.challenge(wirePath{s, dst}, now)
				}
			}
		}
	}
}
