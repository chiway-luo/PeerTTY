package transport

import (
	"time"

	"github.com/pion/webrtc/v4"
)

const iceKeepaliveInterval = 2 * time.Second
const roundTripTimeout = 5 * iceKeepaliveInterval

// ICE may stay connected on inbound traffic while every outbound packet is
// lost. Sample its existing binding responses once for the whole grant.
func (p *Peer) monitorRoundTrips(iceTransport *webrtc.ICETransport) {
	var replies iceRoundTrips
	tick := time.NewTicker(iceKeepaliveInterval)
	defer tick.Stop()
	for {
		stats, ok := iceTransport.GetSelectedCandidatePairStats()
		p.noRoundTrip.Store(!replies.healthy(time.Now(), stats, ok))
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
