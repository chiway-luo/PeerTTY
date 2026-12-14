package transport

import (
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/pion/ice/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/webrtc/v4"
)

type candidateEndpoint struct {
	protocol, ip string
	port         int
}

func interfaceNames(n transport.Net) map[string]string {
	names := make(map[string]string)
	ifaces, _ := n.Interfaces()
	for _, i := range ifaces {
		if i.Name == "" || strings.IndexFunc(i.Name, unicode.IsControl) >= 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, addr := range addrs {
			ip := interfaceIP(addr)
			if !ip.IsValid() {
				continue
			}
			key := ip.String()
			if prior, ok := names[key]; ok && prior != i.Name {
				names[key] = "" // the source alone can't identify this interface
			} else {
				names[key] = i.Name
			}
		}
	}
	return names
}

func endpoint(ip string, port int) netip.AddrPort {
	addr, err := netip.ParseAddr(ip)
	if err != nil || port <= 0 || port > 65535 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port))
}

// Stats report the public IP of a mapped candidate. Its related address
// from the gathered description identifies which local socket owns it.
func candidateBases(sdp string) map[candidateEndpoint]netip.AddrPort {
	bases := make(map[candidateEndpoint]netip.AddrPort)
	for line := range strings.SplitSeq(sdp, "\n") {
		value, ok := strings.CutPrefix(strings.TrimSpace(line), "a=candidate:")
		if !ok {
			continue
		}
		c, err := ice.UnmarshalCandidate(value)
		if err == nil && c.RelatedAddress() != nil {
			a := c.RelatedAddress()
			key := candidateEndpoint{c.NetworkType().NetworkShort(), c.Address(), c.Port()}
			base := endpoint(a.Address, a.Port)
			if prev, ok := bases[key]; ok && prev != base {
				base = netip.AddrPort{} // duplicate public endpoint; do not guess its base
			}
			bases[key] = base
		}
	}
	return bases
}

func (p *Peer) baseEndpoint(ip, protocol string, port int) netip.AddrPort {
	if base, ok := p.localBases[candidateEndpoint{protocol, ip, port}]; ok {
		return base
	}
	return endpoint(ip, port)
}

// Route returns the latest snapshot published by the ICE health monitor.
func (p *Peer) Route() string {
	if p.CanRoam() {
		r := p.roam
		r.mu.Lock()
		defer r.mu.Unlock()
		if s := r.physical.socket; s != nil {
			route := "udp · 换网直连"
			main := r.physicalName
			if main == "" {
				main = p.interfaces[s.bound.Addr().String()]
			}
			if main == "" {
				return route
			}
			route += " · " + main
			var backup string
			cutoff := time.Now().Add(-roundTripTimeout)
			for path, at := range r.confirmed {
				name := p.interfaces[path.socket.bound.Addr().String()]
				if name != "" && name != main && (at.After(cutoff) || at.Equal(cutoff) && name < backup) {
					backup, cutoff = name, at
				}
			}
			if backup != "" {
				route += " · 备用 " + backup
			}
			return route
		}
	}
	if value := p.route.Load(); value != nil {
		return *value
	}
	return ""
}

func kernelInterfaceName(index int) string {
	if index > 0 {
		if nic, err := net.InterfaceByIndex(index); err == nil && strings.IndexFunc(nic.Name, unicode.IsControl) < 0 {
			return nic.Name
		}
	}
	return ""
}

func (p *Peer) describeRoute(pair *webrtc.ICECandidatePair, report webrtc.StatsReport, now time.Time) string {
	route, err := directRoute(pair, nil)
	if err != nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	base := p.baseEndpoint(pair.Local.Address, pair.Local.Protocol.String(), int(pair.Local.Port))
	main := p.interfaces[base.Addr().String()]
	if main == "" {
		if report != nil && p.roam != nil {
			p.roam.mu.Lock()
			p.roam.standby = wirePath{}
			p.roam.mu.Unlock()
		}
		return route
	}
	route += " · " + main
	if report == nil {
		return route
	}
	r := p.roam
	if r != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
	}
	var probe wirePath
	var probeRTT float64
	var probeFresh bool
	var backup string
	var best float64
	for _, entry := range report {
		s, ok := entry.(webrtc.ICECandidatePairStats)
		if !ok || s.State != webrtc.StatsICECandidatePairStateSucceeded || s.ResponsesReceived == 0 || s.CurrentRoundTripTime <= 0 {
			continue
		}
		local, ok := report[s.LocalCandidateID].(webrtc.ICECandidateStats)
		if !ok || local.Deleted || local.CandidateType == webrtc.ICECandidateTypeRelay {
			continue
		}
		base := p.baseEndpoint(local.IP, local.Protocol, int(local.Port))
		name := p.interfaces[base.Addr().String()]
		if name == "" || name == main {
			continue
		}
		fresh := s.LastResponseTimestamp > 0 && now.Sub(s.LastResponseTimestamp.Time()) < roundTripTimeout
		if r != nil && local.Protocol == "udp" {
			remote, ok := report[s.RemoteCandidateID].(webrtc.ICECandidateStats)
			path := wirePath{r.sockets[base], endpoint(remote.IP, int(remote.Port))}
			if ok && remote.CandidateType != webrtc.ICECandidateTypeRelay && path.socket != nil && path.addr.IsValid() {
				fresh = fresh || now.Sub(r.confirmed[path]) < roundTripTimeout
				// The controlled ICE role doesn't send regular checks to every
				// succeeded pair. Keep one alternate source port verified even
				// on that side, without moving the working stream.
				if probe.socket == nil || (fresh && !probeFresh) || (fresh == probeFresh && (s.CurrentRoundTripTime < probeRTT || (s.CurrentRoundTripTime == probeRTT && path == r.standby))) {
					probe, probeRTT, probeFresh = path, s.CurrentRoundTripTime, fresh
				}
			}
		}
		if fresh && (backup == "" || s.CurrentRoundTripTime < best || (s.CurrentRoundTripTime == best && name < backup)) {
			backup, best = name, s.CurrentRoundTripTime
		}
	}
	if r != nil {
		r.standby = probe
	}
	if backup != "" {
		route += " · 备用 " + backup
	}
	return route
}
