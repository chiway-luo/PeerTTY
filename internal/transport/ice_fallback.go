package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/webrtc/v4"
)

// Reserve the port before signing the ticket, but don't process passive TCP
// checks until this peer has had a chance to establish UDP. In particular,
// the controller may already be dialing while the host is reading the reply.
type fallbackListener struct {
	net.Listener
	ready, lifetime context.Context
}

func (l fallbackListener) Accept() (net.Conn, error) {
	<-l.ready.Done()
	// Canceling the grant also wakes the UDP preference gate. Do not hand
	// queued checks to the ICE mux while it is tearing down its connections.
	if l.lifetime.Err() != nil {
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err == nil && l.lifetime.Err() != nil {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	return conn, err
}

func newFallbackListener(lifetime context.Context, base transport.Net) (ice.TCPMux, context.CancelFunc) {
	ready, start := context.WithCancel(lifetime)
	if lifetime.Err() != nil {
		return nil, start
	}
	listener, err := base.ListenTCP("tcp", &net.TCPAddr{})
	if err != nil {
		return nil, start // Outbound ICE-TCP and UDP remain available.
	}
	return ice.NewTCPMuxDefault(ice.TCPMuxParams{
		Listener: fallbackListener{Listener: listener, ready: ready, lifetime: lifetime}, ReadBufferSize: 8192, WriteBufferSize: 4 << 20,
		FirstStunBindTimeout: 5 * time.Second,
	}), start
}

type remoteICE struct {
	contacts, mapped []netip.AddrPort
	roamKey          string
	returnHints      bool
	returnPair       bool
	returnBundle     bool
	returnPorts      []netip.AddrPort
	tcp              []webrtc.ICECandidateInit
}

// Inspect every candidate before applying any. Only the local copy passed to
// Pion is staged. The signature and pairing proof cover the original wire SDP.
func prepareRemoteICE(desc *webrtc.SessionDescription) (remoteICE, error) {
	parsed, err := desc.Unmarshal()
	if err != nil {
		return remoteICE{}, err
	}
	if len(parsed.MediaDescriptions) != 1 || parsed.MediaDescriptions[0].MediaName.Media != "application" {
		return remoteICE{}, errors.New("expected a single data-channel description")
	}
	var result remoteICE
	media := parsed.MediaDescriptions[0]
	initial := media.Attributes[:0]
	hasCandidate, hasTCP, ended := false, false, false
	for _, attr := range media.Attributes {
		switch attr.Key {
		case "candidate":
			c, err := ice.UnmarshalCandidate(attr.Value)
			if err != nil || c.Type() == ice.CandidateTypeRelay {
				return remoteICE{}, errors.New("invalid or relayed ICE candidate")
			}
			if c.Component() == 1 {
				hasCandidate = true
			}
			if c.NetworkType().IsTCP() {
				hasTCP = true
				if c.Component() == 1 {
					result.tcp = append(result.tcp, webrtc.ICECandidateInit{Candidate: "candidate:" + attr.Value})
				}
				continue
			}
			result.addUDPContact(c)
		case roamAttribute:
			result.roamKey = attr.Value
		case returnAttribute:
			result.returnHints = attr.Value == "1"
		case returnPairAttribute:
			result.returnPair = attr.Value == "1"
		case returnBundleAttribute:
			result.returnBundle = attr.Value == "1"
		case returnPortAttribute:
			if len(result.returnPorts) < maxReturnPorts {
				if ep, e := netip.ParseAddrPort(attr.Value); e == nil && validReturnAddress(ep) && !slices.Contains(result.returnPorts, ep) {
					result.returnPorts = append(result.returnPorts, ep)
				}
			}
		case "end-of-candidates":
			ended = true
			continue
		}
		initial = append(initial, attr)
	}
	if !hasCandidate {
		return remoteICE{}, errors.New("peer has no direct ICE candidate")
	}
	// An extra port can only refine an existing signed public candidate,
	// never introduce a different host or a substitute for ICE.
	result.returnPorts = slices.DeleteFunc(result.returnPorts, func(ep netip.AddrPort) bool {
		return !result.returnHints || !slices.ContainsFunc(result.mapped, func(dst netip.AddrPort) bool {
			return dst.Addr() == ep.Addr()
		})
	})
	if hasTCP {
		media.Attributes = initial
		raw, err := parsed.Marshal()
		if err != nil {
			return remoteICE{}, err
		}
		desc.SDP = string(raw)
		if ended {
			result.tcp = append(result.tcp, webrtc.ICECandidateInit{})
		}
	}
	return result, nil
}

func (r *remoteICE) addUDPContact(c ice.Candidate) {
	ip, err := netip.ParseAddr(c.Address())
	if err != nil || c.Component() != 1 || !(ip.IsGlobalUnicast() || ip.IsLoopback()) || c.Port() < 1 || c.Port() > 65535 {
		return
	}
	addr := netip.AddrPortFrom(ip.Unmap(), uint16(c.Port()))
	if !slices.Contains(r.contacts, addr) {
		r.contacts = append(r.contacts, addr)
	}
	if c.Type() == ice.CandidateTypeServerReflexive && ip.IsGlobalUnicast() && !slices.Contains(r.mapped, addr) {
		r.mapped = append(r.mapped, addr)
	}
}

func (p *Peer) enableTCPFallback(c remoteICE) {
	if len(c.contacts) > 0 {
		// Give UDP a head start. Then admit the signed TCP candidates even if
		// UDP connected, so another interface can still supply a standby.
		select {
		case <-p.lifetime.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
	if p.lifetime.Err() != nil {
		return
	}
	p.startTCP()
	for _, candidate := range c.tcp {
		if err := p.pc.AddICECandidate(candidate); err != nil {
			p.cancel(fmt.Errorf("apply signed ICE-TCP candidate: %w", err))
			return
		}
	}
}
