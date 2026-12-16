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

// Keep the local host ports distinct from the related addresses of mapped
// candidates. Both can dial a peer mapping, only the latter need STUN refresh.
type localICE struct {
	bases  map[candidateEndpoint]netip.AddrPort
	hosts4 []netip.AddrPort
}

func inspectLocalICE(sdp string) localICE {
	local := localICE{bases: make(map[candidateEndpoint]netip.AddrPort)}
	for line := range strings.SplitSeq(sdp, "\n") {
		value, ok := strings.CutPrefix(strings.TrimSpace(line), "a=candidate:")
		if !ok {
			continue
		}
		c, err := ice.UnmarshalCandidate(value)
		if err != nil || c.Component() != 1 {
			continue
		}
		if c.Type() == ice.CandidateTypeHost && c.NetworkType() == ice.NetworkTypeUDP4 {
			if ep := endpoint(c.Address(), c.Port()); ep.Addr().Is4() && ep.Addr().IsGlobalUnicast() {
				local.hosts4 = append(local.hosts4, ep)
			}
		}
		if c.RelatedAddress() != nil {
			a := c.RelatedAddress()
			key := candidateEndpoint{c.NetworkType().NetworkShort(), c.Address(), c.Port()}
			base := endpoint(a.Address, a.Port)
			if prev, ok := local.bases[key]; ok && prev != base {
				base = netip.AddrPort{} // duplicate public endpoint; do not guess its base
			}
			local.bases[key] = base
		}
	}
	return local
}

func (p *Peer) baseEndpoint(ip, protocol string, port int) netip.AddrPort {
	if base, ok := p.localBases[candidateEndpoint{protocol, ip, port}]; ok {
		return base
	}
	return endpoint(ip, port)
}

// RecoveryDetail is a local observation, not a diagnosis of the far NAT.
// Initial ICE consent and old standby traffic cannot establish reachability
// on the new network. Only report recent grant-bound recovery events.
func (p *Peer) RecoveryDetail() string {
	if !p.CanRoam() {
		return ""
	}
	r := p.roam
	r.mu.Lock()
	defer r.mu.Unlock()
	since := time.Now().Add(-pathLifetime)
	// A mapped IPv4 address alone does not tell us whether the peer has
	// lost IPv6. Offer a way back only when IPv6 carried this grant.
	last := r.physical
	if last.socket == nil && r.nominated {
		last = r.logical
	}
	var advice string
	if last.addr.Addr().Is6() {
		advice = "\n此前直连使用 IPv6。可切回原网络，或尝试其他支持 IPv6 的网络。"
	}
	seen := r.returns.seen.After(since) || r.returns.other.seen.After(since)
	switch {
	case r.lastProof.After(since):
		return "近 10 秒已验证 UDP 往返，正在等待直连恢复。"
	case seen && r.returns.usedReserve.After(since):
		return "近 10 秒已从备用端口向对端的新 IPv4 映射发出探测，尚未收到有效回包。" + advice
	case r.lastProbeSeen.After(since):
		return "近 10 秒收到对端换网探测，尚未验证 UDP 回程。" + advice
	case seen && r.returns.checked.After(since):
		return "近 10 秒已向对端的新 IPv4 映射发出探测，尚未收到有效回包。" + advice
	case seen && r.lastAliased.After(since):
		return "探测来源显示为 STUN 服务器，已收到对端提供的 IPv4 映射，正在验证回程。" + advice
	case seen:
		return "已收到对端提供的 IPv4 映射，正在验证回程。" + advice
	case r.lastAliased.After(since):
		return "对端探测的来源显示为 STUN 服务器，无法按该地址回包。"
	case r.returns.sent.After(since):
		return "近 10 秒已发送带本机 IPv4 映射的换网探测，未收到对端探测。" + advice
	case r.returns.missed.After(since) && !r.returns.mappedAt.After(since):
		return "本机查询公网 IPv4 映射超时。请先确认当前网络能上网，再检查 UDP 是否可用。"
	case r.lastProbeSent.After(since):
		return "近 10 秒已发出 UDP 换网探测，未收到对端探测。"
	default:
		return "近 10 秒未成功发出 UDP 换网探测。"
	}
}

// Only expose the address family. An interface can carry both, and neither
// the interface name nor the ICE candidate type distinguishes them.
func routeFamily(addr netip.Addr) string {
	switch a := addr.Unmap(); {
	case a.Is4():
		return " · IPv4"
	case a.Is6():
		return " · IPv6"
	default:
		return ""
	}
}

// Route returns the latest snapshot published by the ICE health monitor.
func (p *Peer) Route() string {
	if p.CanRoam() {
		r := p.roam
		r.mu.Lock()
		defer r.mu.Unlock()
		if s := r.physical.socket; s != nil {
			route := "udp · 换网直连" + routeFamily(r.physical.addr.Addr())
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
	peerIP, _ := netip.ParseAddr(pair.Remote.Address)
	route += routeFamily(peerIP)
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
