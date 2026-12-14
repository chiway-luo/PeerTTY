package transport

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pion/transport/v5"
)

// Summarize source addresses from actual ICE writes. A successful local
// write says nothing about the hypervisor's uplink or a remote response.
type stunAttempts struct {
	mu      sync.Mutex
	targets map[netip.Addr]map[string]bool
	replied map[netip.Addr][]netip.AddrPort
}

func (a *stunAttempts) confirm(local netip.Addr, server netip.AddrPort) {
	if !local.Is4() || !publicIPv4(server.Addr()) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.replied == nil {
		a.replied = make(map[netip.Addr][]netip.AddrPort)
	}
	if !slices.Contains(a.replied[local], server) {
		a.replied[local] = append(a.replied[local], server)
	}
}

// ICE allocates separate sockets per destination. Recheck only the links
// with two responding servers, using one port per source for a fair test.
func (a *stunAttempts) compare(ctx context.Context, network transport.Net, interfaces map[string]string) (string, bool) {
	a.mu.Lock()
	replied := maps.Clone(a.replied)
	a.mu.Unlock()
	var mu sync.Mutex
	var wg sync.WaitGroup
	results := make(map[string]NATBehavior)
	for local, servers := range replied {
		name := interfaces[local.String()]
		if name == "" || len(servers) < 2 || ctx.Err() != nil {
			continue
		}
		wg.Go(func() {
			c, err := network.ListenUDP("udp4", &net.UDPAddr{IP: local.AsSlice()})
			if err != nil {
				return
			}
			defer c.Close()
			udp, ok := c.(*net.UDPConn)
			if !ok {
				return
			}
			targets := []probeTarget{{addr: servers[0]}, {addr: servers[1]}}
			b := probeMappings(ctx, udp, targets, 500*time.Millisecond).Behavior()
			mu.Lock()
			results[name] = max(results[name], b)
			mu.Unlock()
		})
	}
	wg.Wait()
	var lines []string
	var dependent bool
	for _, name := range slices.Sorted(maps.Keys(results)) {
		switch results[name] {
		case NATEndpointIndependent:
			lines = append(lines, name+" 两台服务器看到相同映射")
		case NATAddressDependent:
			lines = append(lines, name+" 出口 IP 随目的地变化")
		case NATPortDependent:
			lines = append(lines, name+" 映射端口随目的地变化")
			dependent = true
		}
	}
	return strings.Join(lines, "，"), dependent
}

func (a *stunAttempts) record(local, server netip.Addr) {
	kind := "其他地址"
	switch {
	case benchmarkIPv4.Contains(server):
		kind = "198.18.0.0/15"
	case publicIPv4(server):
		kind = "公网 IPv4"
	case server.Is6():
		kind = "IPv6"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.targets == nil {
		a.targets = make(map[netip.Addr]map[string]bool)
	}
	if a.targets[local] == nil {
		a.targets[local] = make(map[string]bool)
	}
	a.targets[local][kind] = true
}

func (a *stunAttempts) summary(interfaces map[string]string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	byName := make(map[string]map[string]bool)
	for ip, targets := range a.targets {
		name := interfaces[ip.String()]
		if name == "" {
			continue
		}
		if byName[name] == nil {
			byName[name] = make(map[string]bool)
		}
		maps.Copy(byName[name], targets)
	}
	var result []string
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		result = append(result, name+"（"+strings.Join(slices.Sorted(maps.Keys(byName[name])), "、")+"）")
	}
	return strings.Join(result, "，")
}
