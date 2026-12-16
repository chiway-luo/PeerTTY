package transport

import (
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/pion/stun/v4"
)

// ICE keeps its selected pair active. A different, idle NAT mapping in the
// signed ticket may be the only reachable address after a network change.
// Once signaling stops, refresh only advertised ports, using their own
// transaction-verified discovery servers. Never refresh peer destinations.
func (r *roaming) maintainMappings(interval time.Duration) {
	var paths []wirePath
	r.mu.Lock()
	for _, s := range r.sockets {
		if services := s.services.Load(); s.mapped && services != nil {
			for _, server := range *services {
				paths = append(paths, wirePath{s, server})
			}
		}
	}
	r.mu.Unlock()
	r.refreshBindings(interval, paths)
}

func (r *roaming) refreshBindings(interval time.Duration, paths []wirePath) {
	if len(paths) == 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	// Refresh immediately to avoid a gap of two intervals at handoff.
	for {
		for _, path := range paths {
			select {
			case <-r.ctx.Done():
				return
			case <-r.done:
				return
			case <-path.socket.done:
				continue
			default:
			}
			msg, err := stun.Build(stun.NewType(stun.MethodBinding, stun.ClassIndication), stun.TransactionID)
			if err == nil {
				_, _ = path.socket.UDPConn.WriteTo(msg.Raw, net.UDPAddrFromAddrPort(path.addr))
			}
		}
		select {
		case <-r.ctx.Done():
			return
		case <-r.done:
			return
		case <-ticker.C:
		}
	}
}

// A port-restricted gateway may only admit replies on the exact socket
// advertised in the ticket. Neither the first ICE pair nor a new wildcard
// socket necessarily uses that port. Ignore ambiguous bases and TCP.
func (r *roaming) markLocalSockets(local localICE) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for ep, base := range local.bases {
		if ep.protocol == "udp" && base.IsValid() && base.Addr().IsGlobalUnicast() {
			if s := r.sockets[base]; s != nil {
				s.mapped = true
			}
		}
	}
	// Fresh ICE can succeed with host/srflx where a socket previously
	// associated with a discovery service cannot. Only reuse host ports
	// from the actual local description, never an unadvertised socket.
	for _, base := range local.hosts4 {
		s := r.sockets[base]
		if s != nil && !s.mapped && s.services.Load() == nil && !slices.Contains(r.returns.hosts, s) {
			r.returns.hosts = append(r.returns.hosts, s)
		}
	}
	slices.SortFunc(r.returns.hosts, func(a, b *roamSocket) int { return a.bound.Compare(b.bound) })
}

type mappingPairs struct {
	sources []*roamSocket
	targets []netip.AddrPort
	next    int
}

type mappingCycle [2]mappingPairs // IPv4, IPv6

func (r *roaming) mappingCycle() mappingCycle {
	r.mu.Lock()
	defer r.mu.Unlock()
	var c mappingCycle
	family := func(ap netip.AddrPort) *mappingPairs {
		if ap.Addr().Is4() {
			return &c[0]
		}
		return &c[1]
	}
	for base, s := range r.sockets {
		if s.mapped {
			pairs := family(base)
			pairs.sources = append(pairs.sources, s)
		}
	}
	for _, dst := range r.mapped {
		pairs := family(dst)
		pairs.targets = append(pairs.targets, dst)
	}
	for _, pairs := range c {
		slices.SortFunc(pairs.sources, func(a, b *roamSocket) int { return a.bound.Compare(b.bound) })
	}
	return c
}

func (c *mappingCycle) probe(r *roaming, now time.Time) {
	// Bound work and traffic without materializing the cross product.
	// Each family gets half the batch when both have enough pairs.
	const batch = 8
	sizes := [2]int{len(c[0].sources) * len(c[0].targets), len(c[1].sources) * len(c[1].targets)}
	for i, size := range sizes {
		p := &c[i]
		reservedForOtherFamily := min(batch/2, sizes[1-i])
		for range min(size, batch-reservedForOtherFamily) {
			s := p.sources[p.next%len(p.sources)]
			dst := p.targets[p.next/len(p.sources)]
			p.next = (p.next + 1) % size
			select {
			case <-s.done:
				continue
			default:
				r.challenge(wirePath{s, dst}, now)
			}
		}
	}
}
