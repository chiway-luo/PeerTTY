package transport

import (
	"net"
	"net/netip"
	"time"
)

// A gateway may associate a recently closed source port with its last
// STUN server. Keep the two discovery paths independent during a search
// and for one minute after it finishes. Only track local IPv4 lookups.
type discoveryPorts [24]struct {
	port   uint16
	server netip.AddrPort
	used   time.Time
	active bool
}

func (p *discoveryPorts) reserve(port uint16, server netip.AddrPort, now time.Time) bool {
	slot := &p[0]
	for i := range p {
		if p[i].port == port {
			slot = &p[i]
			if slot.server != server && (slot.active || now.Sub(slot.used) < time.Minute) {
				return false
			}
			break
		}
		if p[i].used.Before(slot.used) {
			slot = &p[i]
		}
	}
	slot.port, slot.server, slot.used, slot.active = port, server, now, true
	return true
}

func (p *discoveryPorts) release(now time.Time) {
	for i := range p {
		if p[i].active {
			p[i].active, p[i].used = false, now
		}
	}
}

func (s *returnSearch) discoveryOpener(r *roaming, server netip.AddrPort, now time.Time,
	fallback func(string) (*roamSocket, error)) func(string) (*roamSocket, error) {
	if r.listen == nil {
		return fallback
	}
	return func(network string) (*roamSocket, error) {
		// Keep rejected sockets until the next bind so an allocator
		// that always hands out the lowest free port can make progress.
		// No packet or reader is started on a rejected socket.
		for range 5 {
			c, err := r.listen(network, &net.UDPAddr{})
			if err != nil {
				return nil, err
			}
			addr, ok := c.LocalAddr().(*net.UDPAddr)
			if !ok || addr == nil || addr.Port == 0 {
				_ = c.Close()
				return nil, &net.AddrError{Err: "unexpected discovery binding", Addr: network}
			}
			if !s.recentPorts.reserve(uint16(addr.Port), server, now) {
				defer c.Close()
				continue
			}
			return r.socket(c, false), nil
		}
		return nil, &net.AddrError{Err: "no fresh discovery port", Addr: network}
	}
}
