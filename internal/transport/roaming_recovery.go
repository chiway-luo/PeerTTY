package transport

import "time"

// Owned by the search loop, one per address family. A wildcard socket may
// keep using a previous interface after a network switch. Try a fresh one
// on each outage and again when the outstanding probes have had a full
// response window. Preserve the selected socket for data and revocation.
type recoverySockets struct {
	probe, selected *roamSocket
	previous, older *roamSocket
	refreshAt       time.Time
}

func (s *recoverySockets) refresh(r *roaming, network string, now time.Time, open func(string) (*roamSocket, error)) {
	if now.Before(s.refreshAt) {
		return
	}
	next, err := open(network)
	if err != nil {
		return
	}
	s.refreshAt = now.Add(pathLifetime)
	old := s.probe
	s.probe = next
	s.retireUnused(r, now, old)
}

// A remote check can be delayed by the peer's per-grant rate limit. Keep
// at most two previously advertised ports per service. A second one is
// needed when both old-exit lookups still answered after the first retry.
// This does not extend a challenge token, a proof, or the grant itself.
func (s *recoverySockets) retireUnused(r *roaming, now time.Time, replaced *roamSocket) {
	old := [4]*roamSocket{replaced, s.selected, s.previous, s.older}
	s.selected, s.previous, s.older = nil, nil, nil
	r.mu.Lock()
	for i, socket := range old {
		if socket == nil {
			continue
		}
		if socket == r.physical.socket {
			s.selected = socket
			old[i] = nil
			continue
		}
		if until := socket.discovery.listenUntil; s.older == nil && now.Before(until) {
			// Allow a fresh challenge, but never advertise this old mapping
			// again. The original discovery source remains excluded.
			socket.discovery = returnDiscovery{listenUntil: until}
			if s.previous == nil {
				s.previous = socket
			} else {
				s.older = socket
			}
			old[i] = nil
			continue
		}
		// A late response must not select a socket we are about to close.
		socket.retired = true
		for path := range r.challenges {
			if path.socket == socket {
				delete(r.challenges, path)
			}
		}
		for path := range r.confirmed {
			if path.socket == socket {
				delete(r.confirmed, path)
			}
		}
	}
	r.mu.Unlock()
	for _, socket := range old {
		if socket != nil {
			socket.Close()
		}
	}
}

func (s *recoverySockets) close() {
	if s.probe != nil {
		s.probe.Close()
	}
	if s.selected != nil {
		s.selected.Close()
	}
	if s.previous != nil {
		s.previous.Close()
	}
	if s.older != nil {
		s.older.Close()
	}
}
