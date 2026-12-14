package transport

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
)

// Pion resolves a service before opening each local candidate socket. Keep
// its ordinary DNS path, and add a distinct interface-scoped answer only to
// the sockets belonging to the interface whose resolver supplied it.
type stunSources map[netip.AddrPort][]netip.Addr

var errOtherSTUNInterface = errors.New("STUN endpoint belongs to a different interface")

type scopedLookup func(ctx context.Context, index int, host string, ipv6 bool) netip.Addr

type stunQuery struct {
	host  string
	port  uint16
	index int
	v6    bool
}

func localSTUNInterfaces(n transport.Net) map[int][]netip.Addr {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil
	}
	local := make(map[int][]netip.Addr)
	for _, nic := range ifaces {
		if nic.Index <= 0 || nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := nic.Addrs()
		for _, a := range addrs {
			if ip := interfaceIP(a); ip.IsGlobalUnicast() {
				local[nic.Index] = append(local[nic.Index], ip)
			}
		}
	}
	return local
}

// Compare scoped answers with the same native Go resolver used by
// stdnet.ResolveUDPAddr. Its choice can differ from the OS's unscoped API.
func withDefaultLookup(scoped scopedLookup) scopedLookup {
	if scoped == nil {
		return nil
	}
	return func(ctx context.Context, index int, host string, ipv6 bool) netip.Addr {
		if index != 0 {
			return scoped(ctx, index, host, ipv6)
		}
		family := "ip4"
		if ipv6 {
			family = "ip6"
		}
		if addrs, err := net.DefaultResolver.LookupNetIP(ctx, family, host); err == nil && len(addrs) > 0 {
			return addrs[0].Unmap()
		}
		return netip.Addr{}
	}
}

func scopedSTUN(parent context.Context, urls []string, local map[int][]netip.Addr, lookup scopedLookup) ([]string, stunSources) {
	if lookup == nil || len(local) < 2 {
		return urls, nil
	}
	answers := make(map[stunQuery]netip.Addr)
	for _, raw := range urls {
		u, err := stun.ParseURI(raw)
		if err != nil {
			continue
		}
		for index, ips := range local {
			for _, ip := range ips {
				q := stunQuery{u.Host, uint16(u.Port), index, ip.Is6()}
				answers[q] = netip.Addr{}
				q.index = 0
				answers[q] = netip.Addr{}
			}
		}
	}
	ctx, stop := context.WithTimeout(parent, 2*time.Second)
	defer stop()
	var wg sync.WaitGroup
	var mu sync.Mutex
	workers := make(chan struct{}, 12)
	for _, q := range slices.Collect(maps.Keys(answers)) {
		wg.Go(func() {
			select {
			case workers <- struct{}{}:
				defer func() { <-workers }()
			case <-ctx.Done():
				return
			}
			ip := lookup(ctx, q.index, q.host, q.v6).Unmap()
			mu.Lock()
			answers[q] = ip
			mu.Unlock()
		})
	}
	wg.Wait()
	public := supplementSTUN(parent, answers, providerIPv4)
	sources := make(stunSources)
	var extra []string
	add := func(q stunQuery, ip netip.Addr) {
		dst := netip.AddrPortFrom(ip, q.port)
		if _, seen := sources[dst]; !seen {
			extra = append(extra, "stun:"+dst.String())
		}
		for _, source := range local[q.index] {
			if source.Is6() == q.v6 {
				sources[dst] = append(sources[dst], source)
			}
		}
	}
	for q, ip := range answers {
		if q.index == 0 {
			continue
		}
		def := q
		def.index = 0
		if ip.IsGlobalUnicast() && ip.Is6() == q.v6 && ip != answers[def] {
			add(q, ip)
		}
		if alternate := public[q.host]; !q.v6 && alternate.IsValid() {
			add(q, alternate)
		}
	}
	slices.Sort(extra)
	return append(urls, extra...), sources
}

func interfaceIP(a net.Addr) netip.Addr {
	var raw net.IP
	switch v := a.(type) {
	case *net.IPNet:
		raw = v.IP
	case *net.IPAddr:
		raw = v.IP
	}
	ip, _ := netip.AddrFromSlice(raw)
	return ip.Unmap()
}
