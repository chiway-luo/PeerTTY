package transport

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/pion/transport/v5"
)

// These signed ports belong to the extra grant-bound probes, not to Pion.
// A matching public mapping at two STUN destinations is a useful preference,
// never evidence that the peer is reachable.
const returnPortAttribute = "x-peertty-return-port"
const maxReturnPorts = 2

type returnNetwork struct {
	local, public netip.Addr
	servers       []netip.AddrPort
}

// Only re-use public services already verified by the same local address
// and associated with the same public IPv4 in the final ICE description.
func (r *roaming) returnNetworks(bases map[candidateEndpoint]netip.AddrPort) []returnNetwork {
	r.mu.Lock()
	defer r.mu.Unlock()
	type route struct{ local, public netip.Addr }
	groups := make(map[route][]netip.AddrPort)
	for ep, local := range bases {
		mapped := endpoint(ep.ip, ep.port)
		s := r.sockets[local]
		if ep.protocol != "udp" || !local.Addr().Is4() || !publicIPv4(mapped.Addr()) || s == nil || !s.mapped {
			continue
		}
		list := s.services.Load()
		if list == nil {
			continue
		}
		k := route{local.Addr(), mapped.Addr()}
		for _, srv := range *list {
			if publicIPv4(srv.Addr()) && srv.Addr() != k.public && !slices.Contains(groups[k], srv) {
				groups[k] = append(groups[k], srv)
			}
		}
	}
	var paths []returnNetwork
	for _, k := range slices.SortedFunc(maps.Keys(groups), func(a, b route) int {
		if cmp := a.local.Compare(b.local); cmp != 0 {
			return cmp
		}
		return a.public.Compare(b.public)
	}) {
		servers := groups[k]
		if len(servers) < 2 {
			continue
		}
		slices.SortFunc(servers, netip.AddrPort.Compare)
		if servers[0].Addr() == servers[len(servers)-1].Addr() {
			continue
		}
		paths = append(paths, returnNetwork{k.local, k.public, []netip.AddrPort{servers[0], servers[len(servers)-1]}})
		if len(paths) == maxReturnPorts {
			break
		}
	}
	return paths
}

// Keep at most two extra sockets. Both checks share a small time budget
// with their retries. A slow or unavailable service never blocks pairing
// beyond that budget and does not remove any of the original ICE ports.
func (r *roaming) gatherReturnPorts(parent context.Context, bases map[candidateEndpoint]netip.AddrPort, interval time.Duration) {
	paths := r.returnNetworks(bases)
	if len(paths) == 0 || r.listen == nil || parent.Err() != nil || r.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 1500*time.Millisecond)
	defer cancel()
	stop := context.AfterFunc(r.ctx, cancel)
	defer stop()
	var wg sync.WaitGroup
	for i := range maxReturnPorts {
		path := paths[i%len(paths)]
		wg.Go(func() {
			for attempt := 0; attempt < 3 && ctx.Err() == nil; attempt++ {
				c, err := r.listen("udp4", &net.UDPAddr{IP: path.local.AsSlice()})
				if err != nil {
					return
				}
				if r.keepReturnPort(ctx, c, path, interval) {
					return
				}
				c.Close()
			}
		})
	}
	wg.Wait()
}

func (r *roaming) keepReturnPort(ctx context.Context, c transport.UDPConn, path returnNetwork, interval time.Duration) bool {
	local, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || local.AddrPort().Addr().Unmap() != path.local {
		return false
	}
	servers := []probeTarget{{addr: path.servers[0]}, {addr: path.servers[1]}}
	result := probeMappings(ctx, c, servers, 350*time.Millisecond)
	addr := result.firstMapped()
	if ctx.Err() != nil || result.Behavior() != NATEndpointIndependent || addr.Addr() != path.public || !validReturnAddress(addr) || c.SetDeadline(time.Time{}) != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	select {
	case <-r.done:
		return false
	default:
	}
	if r.ctx.Err() != nil || len(r.returns.local) >= maxReturnPorts || slices.ContainsFunc(r.returns.local, func(p wirePath) bool { return p.addr == addr }) {
		return false
	}
	s := r.newSocket(c, false, normalizeAddrPort(local.AddrPort()))
	s.services.Store(&path.servers)
	s.mapped = true
	r.returns.local = append(r.returns.local, wirePath{s, addr})
	// This port has no ICE owner during the invitation/approval interval.
	go r.refreshBindings(interval, []wirePath{{s, path.servers[0]}, {s, path.servers[1]}})
	return true
}
