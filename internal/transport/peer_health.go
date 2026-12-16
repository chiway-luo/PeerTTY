package transport

import (
	"time"

	"github.com/pion/webrtc/v4"
)

const iceKeepaliveInterval = 2 * time.Second
const roundTripTimeout = 5 * iceKeepaliveInterval

func (p *Peer) startHealthMonitor(iceTransport *webrtc.ICETransport) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.healthDone != nil {
		return
	}
	done := make(chan struct{})
	p.healthDone = done
	go func() {
		defer close(done)
		p.monitorRoundTrips(iceTransport)
	}()
}

// ICE may stay connected on inbound traffic while every outbound packet is
// lost. Sample its existing binding responses once for the whole grant.
func (p *Peer) monitorRoundTrips(iceTransport *webrtc.ICETransport) {
	var replies iceRoundTrips
	// The response may arrive just after a sample. Reading the lightweight
	// counter halfway through each keepalive interval bounds that delay
	// without sending more keepalives or collecting full stats more often.
	tick := time.NewTicker(iceKeepaliveInterval / 2)
	defer tick.Stop()
	describe := true
	for p.lifetime.Err() == nil {
		stats, ok := iceTransport.GetSelectedCandidatePairStats()
		now := time.Now()
		p.noRoundTrip.Store(!replies.healthy(now, stats, ok))
		// Start looking before a stalled stream reaches its retry limit.
		// Two quiet keepalive periods are not a disconnect or a path proof.
		early := ok && p.CanRoam() && replies.quiet(now)
		if !p.probeEarly.Swap(early) && early {
			p.roam.signalReturn()
		}
		if describe {
			if pair, err := iceTransport.GetSelectedCandidatePair(); err == nil && pair != nil {
				p.selectedTCP.Store(pair.Local.Protocol == webrtc.ICEProtocolTCP)
				route := p.describeRoute(pair, p.pc.GetStats(), now)
				p.route.Store(&route)
			}
		}
		describe = !describe
		select {
		case <-p.lifetime.Done():
			return
		case <-tick.C:
		}
	}
}

type iceRoundTrips struct {
	local, remote string
	responses     uint64
	lastProgress  time.Time
}

func (r *iceRoundTrips) quiet(now time.Time) bool {
	return !r.lastProgress.IsZero() && now.Sub(r.lastProgress) >= 2*iceKeepaliveInterval
}

func (r *iceRoundTrips) healthy(now time.Time, stats webrtc.ICECandidatePairStats, available bool) bool {
	if r.lastProgress.IsZero() {
		r.lastProgress = now
	}
	if available {
		// Counters are per pair. A previously used pair can already have a
		// nonzero count when selected, so wait for it to advance.
		if stats.LocalCandidateID == r.local && stats.RemoteCandidateID == r.remote && stats.ResponsesReceived > r.responses {
			r.lastProgress = now
		}
		r.local, r.remote, r.responses = stats.LocalCandidateID, stats.RemoteCandidateID, stats.ResponsesReceived
	}
	return now.Sub(r.lastProgress) < roundTripTimeout
}
