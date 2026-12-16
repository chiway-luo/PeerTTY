package transport

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
)

func TestStandbyRequiresFreshProofOnADifferentInterface(t *testing.T) {
	now := time.Now()
	primary := &webrtc.ICECandidate{Address: "10.1.0.1", Port: 4040, Protocol: webrtc.ICEProtocolUDP, Typ: webrtc.ICECandidateTypeHost}
	p := &Peer{interfaces: map[string]string{"10.1.0.1": "wifi", "2001:db8::1": "wifi", "10.2.0.1": "ethernet", "10.3.0.1": "vpn"},
		localBases: inspectLocalICE("a=candidate:1 1 udp 100 203.0.113.5 45000 typ srflx raddr 10.2.0.1 rport 40001\r\n").bases}
	report := webrtc.StatsReport{}
	add := func(id, ip string, port int, age time.Duration, rtt float64) {
		report[id] = webrtc.ICECandidateStats{IP: ip, Port: int32(port), Protocol: "udp", CandidateType: webrtc.ICECandidateTypeHost}
		report[id+"-pair"] = webrtc.ICECandidatePairStats{LocalCandidateID: id, State: webrtc.StatsICECandidatePairStateSucceeded,
			ResponsesReceived: 2, LastResponseTimestamp: webrtc.StatsTimestamp(now.Add(-age).UnixMilli()), CurrentRoundTripTime: rtt}
	}
	add("same-nic", "2001:db8::1", 4041, 0, 0.001)
	add("mapped", "203.0.113.5", 45000, 0, 0.020)
	add("other", "10.3.0.1", 4050, 0, 0.075)
	pair := webrtc.NewICECandidatePair(primary, primary)
	if got := p.describeRoute(pair, report, now); got != "udp host/host · IPv4 · wifi · 备用 ethernet" {
		t.Fatal(got)
	}
	add("mapped", "203.0.113.5", 45000, roundTripTimeout+time.Second, 0.020)
	if got := p.describeRoute(pair, report, now); got != "udp host/host · IPv4 · wifi · 备用 vpn" {
		t.Fatal(got)
	}
	if got := p.describeRoute(pair, report, now.Add(roundTripTimeout+time.Second)); got != "udp host/host · IPv4 · wifi" {
		t.Fatal(got)
	}
}

func TestSelectedRouteReportsOnlyDirectPairs(t *testing.T) {
	host := webrtc.ICECandidateTypeHost
	mapped := webrtc.ICECandidateTypeSrflx
	relay := webrtc.ICECandidateTypeRelay
	for _, tc := range []struct {
		name            string
		local, remote   webrtc.ICECandidateType
		selectionError  error
		want, wantError string
	}{
		{name: "established direct route", local: host, remote: mapped, want: "udp host/srflx"},
		{name: "local relay refused", local: relay, remote: host, wantError: "relayed path rejected"},
		{name: "remote relay refused", local: host, remote: relay, wantError: "relayed path rejected"},
		{name: "no selected route", wantError: "no selected ICE candidate pair"},
		{name: "selection failed", local: host, remote: host, selectionError: errors.New("fixture ICE selection failure"), wantError: "no selected ICE candidate pair"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pair *webrtc.ICECandidatePair
			if tc.local != webrtc.ICECandidateTypeUnknown {
				pair = webrtc.NewICECandidatePair(
					&webrtc.ICECandidate{Typ: tc.local, Protocol: webrtc.ICEProtocolUDP},
					&webrtc.ICECandidate{Typ: tc.remote, Protocol: webrtc.ICEProtocolUDP})
			}
			route, err := directRoute(pair, tc.selectionError)
			if route != tc.want || tc.wantError == "" && err != nil || tc.wantError != "" && (err == nil || err.Error() != tc.wantError) {
				t.Fatalf("route=%q error=%v, want %q / %q", route, err, tc.want, tc.wantError)
			}
		})
	}
}

func TestPeerStateKeepsOnlyRecoverableGrantsAlive(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    peerMode
		state   webrtc.PeerConnectionState
		stopped bool
	}{
		{"single session lost path", singleSession, webrtc.PeerConnectionStateDisconnected, true},
		{"reusable grant waits for route recovery", reusableSession, webrtc.PeerConnectionStateDisconnected, false},
		{"reusable grant cannot recover failed connection", reusableSession, webrtc.PeerConnectionStateFailed, true},
		{"closed connection ends grant", reusableSession, webrtc.PeerConnectionStateClosed, true},
		{"connecting does not close the grant", reusableSession, webrtc.PeerConnectionStateConnecting, false},
		{"connected does not close the grant", singleSession, webrtc.PeerConnectionStateConnected, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lifetime, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			refresh, stop := context.WithCancel(t.Context())
			defer stop()
			reportConnectionState(tc.mode, tc.state, stop, cancel)
			cause := context.Cause(lifetime)
			if (cause != nil) != tc.stopped || (refresh.Err() != nil) != tc.stopped {
				t.Fatalf("grant=%v, refresh=%v, want stopped=%t", cause, refresh.Err(), tc.stopped)
			}
			if tc.stopped && !strings.Contains(cause.Error(), tc.state.String()) {
				t.Fatalf("connection state obscured: %v", cause)
			}
		})
	}
}
