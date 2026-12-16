package transport

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/vnet"

	"peertty/internal/grant"
)

// A wireless station loses its original address. Only a newly opened
// wildcard socket can use its new network. There is no shared LAN.
type movingStation struct {
	*splitExitNet
	next    *vnet.Net
	moved   atomic.Bool
	offline atomic.Bool
	fault   *stationFault
}

func (n *movingStation) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	onB := n.moved.Load() && (addr == nil || addr.IP == nil || addr.IP.IsUnspecified())
	listen := n.splitExitNet.ListenUDP
	if onB {
		listen = n.next.ListenUDP
	}
	if n.fault == nil || network == "udp6" {
		return listen(network, addr)
	}
	return n.fault.listen(n, onB, network, addr, listen)
}

func TestGrantHandoverAfterIdleMapping(t *testing.T) {
	exerciseHandover(t, handoverCase{})
}

func TestGrantHandoverWithRewrittenSource(t *testing.T) {
	exerciseHandover(t, handoverCase{rewritten: true})
}

func TestGrantHandoverNeedsConsistentReturnPort(t *testing.T) {
	exerciseHandover(t, handoverCase{rewritten: true, reserveOnly: true})
}

func TestGrantHandoverFromIPv6ToIPv4Only(t *testing.T) {
	exerciseHandover(t, handoverCase{rewritten: true, reserveOnly: true, initialIPv6: true})
}

func TestGrantHandoverAfterHotspotGap(t *testing.T) {
	exerciseHandover(t, handoverCase{rewritten: true, reserveOnly: true, initialIPv6: true, gap: 8 * time.Second})
}

func TestGrantHandoverOneWayIPv4WaitsForOriginalNetwork(t *testing.T) {
	exerciseHandover(t, handoverCase{rewritten: true, reserveOnly: true, initialIPv6: true, blockReturn: true})
}

func TestGrantHandoverReusesIPv4HostPathAvailableToFreshICE(t *testing.T) {
	exerciseHandover(t, handoverCase{rewritten: true, initialIPv6: true, hostOnly: true})
}

func TestGrantHandoverReusesHostAcrossTwoIPv4Networks(t *testing.T) {
	exerciseHandover(t, handoverCase{rewritten: true, hostOnly: true})
}

func TestGrantHandoverReusesMappedPairAvailableToFreshICE(t *testing.T) {
	exerciseHandover(t, handoverCase{rewritten: true, initialIPv6: true, mappedPair: true})
}

func TestGrantHandoverReusesMappedPairAcrossTwoIPv4Networks(t *testing.T) {
	exerciseHandover(t, handoverCase{rewritten: true, mappedPair: true})
}

type handoverCase struct {
	rewritten, reserveOnly, initialIPv6, blockReturn, hostOnly, mappedPair bool
	oldDiscovery, sameExit                                                 bool
	gap                                                                    time.Duration
	network                                                                *handoverNetwork
	fault                                                                  *stationFault
}

// The first Wi-Fi has native IPv6. Its IPv4 mappings still exist for STUN,
// but cannot carry peer traffic until the station moves to the second Wi-Fi.
type dualStackStation struct {
	transport.Net
	v6    *vnet.Net
	ip    string
	next  *dualStackStation
	moved *atomic.Bool
}

func (n *dualStackStation) Interfaces() ([]*transport.Interface, error) {
	all, err := n.Net.Interfaces()
	if err != nil {
		return nil, err
	}
	i := transport.NewInterface(net.Interface{Index: 9, Name: "native6", MTU: 1500, Flags: net.FlagUp | net.FlagRunning})
	i.AddAddress(&net.IPNet{IP: net.ParseIP(n.ip), Mask: net.CIDRMask(64, 128)})
	return append(all, i), nil
}

func (n *dualStackStation) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	// vnet accepts IPv4 literals even when the caller explicitly asks for UDP6.
	a, err := n.Net.ResolveUDPAddr(network, address)
	if err == nil && network == "udp6" && a.IP.To4() != nil {
		return nil, &net.AddrError{Err: "no IPv6 address", Addr: address}
	}
	return a, err
}

func (n *dualStackStation) ListenUDP(network string, a *net.UDPAddr) (transport.UDPConn, error) {
	if network == "udp6" || a != nil && a.IP.String() == n.ip {
		if n.next != nil && n.moved.Load() && (a == nil || a.IP == nil || a.IP.IsUnspecified() || a.IP.String() == n.next.ip) {
			return n.next.v6.ListenUDP(network, a)
		}
		return n.v6.ListenUDP(network, a)
	}
	return n.Net.ListenUDP(network, a)
}

func addInitialIPv6(t *testing.T, station *movingStation, control *splitExitNet, scenario handoverCase) (*dualStackStation, *dualStackStation) {
	t.Helper()
	fixtureSetup.Lock()
	defer fixtureSetup.Unlock()
	config := vnet.RouterConfig{CIDR: "2001:db8::/32", MinDelay: 5 * time.Millisecond}
	profile := scenario.network
	if profile != nil && profile.toIPv6 {
		config.MinDelay = max(config.MinDelay, profile.delay)
		config.MaxJitter = profile.jitter
	}
	wan := splitRouter(t, config)
	wrap := func(n transport.Net, ip string) *dualStackStation {
		return &dualStackStation{Net: n, v6: splitNode(t, wan, ip), ip: ip}
	}
	a, b := wrap(station, "2001:db8:1::2"), wrap(control, "2001:db8:2::3")
	if profile != nil && profile.toIPv6 {
		a.moved = &station.moved
		a.next = wrap(&splitExitNet{Net: station.next}, "2001:db8:3::4")
	}
	wan.AddChunkFilter(func(c vnet.Chunk) bool {
		if station.offline.Load() {
			return false
		}
		src, dst := c.SourceAddr().(*net.UDPAddr).IP.String(), c.DestinationAddr().(*net.UDPAddr).IP.String()
		if station.moved.Load() {
			if a.next == nil || src != a.next.ip && dst != a.next.ip {
				return false
			}
			return profile.allowIPv6(src == a.next.ip, c.UserData())
		}
		return scenario.initialIPv6 && (src == a.ip || dst == a.ip)
	})
	if err := wan.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wan.Stop() })
	return a, b
}

func exerciseHandover(t *testing.T, scenario handoverCase) {
	if testing.Short() {
		t.Skip("uses a virtual WAN with expiring NAT state")
	}
	t.Parallel()
	// A fresh pairing on B must not prime the NAT (or leave port
	// classifications behind) for the existing grant. The subtest owns
	// its routers and stops them before the handover network is created.
	if scenario.hostOnly || scenario.mappedPair || (scenario.network != nil && !scenario.reserveOnly) {
		if !t.Run("fresh", func(t *testing.T) { runHandover(t, scenario, true) }) {
			return
		}
	}
	runHandover(t, scenario, false)
}

func runHandover(t *testing.T, scenario handoverCase, cold bool) {
	t.Helper()
	rewritten := scenario.rewritten
	const original = "203.0.113.81"
	profile := scenario.network
	if profile == nil {
		profile = &handoverNetwork{}
	}
	wifiSource, stationSource := profile.origins()
	const lease = 2 * time.Second
	var checks, refreshes, stray, oldReplies, onNewIP, fromNewIP atomic.Int64
	var usable atomic.Pointer[netip.AddrPort]
	spec := "stun:" + service + ":3478"
	if scenario.reserveOnly || scenario.mappedPair || profile.twoServers {
		spec += ",stun:" + secondService + ":3478"
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	setup := func() (*movingStation, *splitExitNet) {
		fixtureSetup.Lock()
		defer fixtureSetup.Unlock()
		wan := splitRouter(t, vnet.RouterConfig{
			CIDR: "0.0.0.0/0", MinDelay: max(profile.delay, 5*time.Millisecond), MaxJitter: profile.jitter,
		})
		var newGateway *vnet.Router
		nat := func(inside, public string, filter vnet.EndpointDependencyType, lifetime time.Duration) *vnet.Net {
			mapping := vnet.EndpointIndependent
			if public == replacement {
				mapping = profile.newMapping
			}
			if public == wifiExit && profile.openWiFi {
				filter = vnet.EndpointIndependent
			}
			prefix := netip.PrefixFrom(netip.MustParseAddr(inside), 24).Masked()
			r := splitRouter(t, vnet.RouterConfig{CIDR: prefix.String(), StaticIPs: []string{public}, NATType: &vnet.NATType{
				MappingBehavior: mapping, FilteringBehavior: filter, MappingLifeTime: lifetime,
			}})
			n := splitNode(t, r, inside)
			if public == replacement {
				newGateway = r
			}
			check(wan.AddRouter(r))
			return n
		}
		filter := vnet.EndpointAddrPortDependent
		if scenario.hostOnly {
			// This gateway allows replies from a contacted address even if
			// the reply uses another source port.
			filter = vnet.EndpointAddrDependent
		}
		station := &movingStation{
			splitExitNet: &splitExitNet{},
			next:         nat("10.6.0.2", replacement, filter, time.Minute),
			fault:        scenario.fault,
		}
		control := &splitExitNet{}
		initialExit := oldExit
		if rewritten {
			// Wi-Fi admits traffic from a new NAT only after sending to its
			// exact address and port. The VPN replaces the source with STUN.
			if scenario.sameExit {
				// Different private addresses behind one NAT. Disable
				// the old address before translation, so a working old
				// socket cannot make this migration pass accidentally.
				const previous = "10.6.0.3"
				initialExit = replacement
				station.Net = splitNode(t, newGateway, previous)
				newGateway.AddChunkFilter(func(c vnet.Chunk) bool {
					src := c.SourceAddr().(*net.UDPAddr).IP.String()
					dst := c.DestinationAddr().(*net.UDPAddr).IP.String()
					if !station.moved.Load() {
						return src == previous || dst == previous
					}
					if src == previous || dst == previous {
						return false
					}
					if strings.HasPrefix(string(c.UserData()), roamMagic) {
						if src == "10.6.0.2" {
							fromNewIP.Add(1)
						}
						if dst == "10.6.0.2" {
							onNewIP.Add(1)
						}
					}
					return true
				})
			} else {
				private := "10.9.0.2"
				if scenario.fault != nil {
					// Independent routers may issue the same DHCP lease.
					private = "10.6.0.2"
				}
				station.Net = nat(private, oldExit, vnet.EndpointIndependent, time.Minute)
			}
			control.Net = nat(testWiFiLAN, wifiExit, vnet.EndpointAddrPortDependent, time.Minute)
			control.tunnel = nat(testVPNLAN, vpnExit, vnet.EndpointIndependent, time.Minute)
			if !profile.preserveSource {
				control.aliasPeer = replacement
			}
		} else {
			station.Net = splitNode(t, wan, original)
			control.Net = nat(testWiFiLAN, testWiFiWAN, vnet.EndpointIndependent, lease)
			control.tunnel = splitNode(t, wan, testVPNLAN)
		}
		servers := map[string]*vnet.Net{service: splitNode(t, wan, service)}
		if scenario.reserveOnly || scenario.mappedPair || profile.twoServers {
			servers[secondService] = splitNode(t, wan, secondService)
		}
		// Model discovery flows pinned to the service on this exit. The
		// native host socket has no such association. Apply identical
		// conditions to a fresh ICE connection and a migrating connection.
		discovery := make(map[uint16]bool)
		// One usable mapped pair. The new network can reach the controller
		// through the mapping reported by the second service. Other ports
		// are reachable at the discovery services but not at the peer.
		origins := make(map[netip.AddrPort]uint8)
		wan.AddChunkFilter(func(c vnet.Chunk) bool {
			src, dst := c.SourceAddr().(*net.UDPAddr).IP.String(), c.DestinationAddr().(*net.UDPAddr).IP.String()
			if !profile.allow(src, dst, c.UserData()) {
				return false
			}
			if station.offline.Load() && (src == oldExit || dst == oldExit || src == replacement || dst == replacement) {
				// A may lose its path to the peer while an old socket can
				// still talk to discovery. Only B can reach the peer later.
				if !scenario.oldDiscovery {
					return false
				}
				if dst == oldExit && servers[src] != nil && bindingMessage(c.UserData(), stun.BindingSuccess) != nil {
					oldReplies.Add(1)
				}
				return (src == oldExit && servers[dst] != nil) || (dst == oldExit && servers[src] != nil)
			}
			srcPort := c.SourceAddr().(*net.UDPAddr).AddrPort().Port()
			if scenario.mappedPair && servers[dst] != nil {
				addr := normalizeAddrPort(c.SourceAddr().(*net.UDPAddr).AddrPort())
				if dst == service {
					origins[addr] |= 1
				} else {
					origins[addr] |= 2
				}
			}
			if scenario.hostOnly && src == wifiExit && servers[dst] != nil {
				discovery[srcPort] = true
			}
			if servers[src] != nil || servers[dst] != nil {
				if servers[dst] != nil && (!stun.IsMessage(c.UserData()) || iceCheck(c.UserData())) {
					stray.Add(1)
				}
				if (src == testWiFiWAN || src == wifiExit) && bindingMessage(c.UserData(), stun.NewType(stun.MethodBinding, stun.ClassIndication)) != nil {
					refreshes.Add(1)
				}
				return true
			}
			if rewritten {
				if !station.moved.Load() {
					if scenario.initialIPv6 {
						return false
					}
					return src == initialExit && dst == wifiExit || src == wifiExit && dst == initialExit
				}
				if src == replacement && dst == vpnExit {
					addr := normalizeAddrPort(c.SourceAddr().(*net.UDPAddr).AddrPort())
					return profile.allowAlias(origins[addr])
				}
				if scenario.mappedPair {
					a, b := normalizeAddrPort(c.SourceAddr().(*net.UDPAddr).AddrPort()), normalizeAddrPort(c.DestinationAddr().(*net.UDPAddr).AddrPort())
					if src == replacement {
						a, b = b, a
					}
					if a.Addr().Unmap().String() != wifiExit || b.Addr().Unmap().String() != replacement || origins[a] != wifiSource || origins[b] != stationSource {
						return false
					}
				}
				// All ordinary Wi-Fi ports either change mapping or have no
				// usable return path to the new network. Only a port compared
				// at both servers before signing is reachable in both directions.
				if scenario.reserveOnly {
					port := usable.Load()
					if port == nil || src == wifiExit && normalizeAddrPort(c.SourceAddr().(*net.UDPAddr).AddrPort()) != *port ||
						dst == wifiExit && normalizeAddrPort(c.DestinationAddr().(*net.UDPAddr).AddrPort()) != *port {
						return false
					}
				}
				if src == wifiExit && dst == replacement {
					// Count only the viable return pair. Other signed ports
					// must not consume the injected loss before this check.
					if profile.dropEarlyReturn(c.UserData()) {
						return false
					}
					if scenario.hostOnly && discovery[srcPort] {
						return false
					}
					checks.Add(1)
					return !scenario.blockReturn
				}
				return src == replacement && dst == wifiExit
			}
			// First use a directly routable host pair. After the move the
			// advertised NAT port is the only way to reach the stationary peer.
			if !station.moved.Load() {
				return src == original && dst == testVPNLAN || dst == original && src == testVPNLAN
			}
			if src == replacement && dst == testWiFiWAN {
				checks.Add(1)
				return true
			}
			return src == testWiFiWAN && dst == replacement
		})
		check(wan.Start())
		t.Cleanup(func() { _ = wan.Stop() })
		serveSplitSTUN(t, servers)
		return station, control
	}
	station, control := setup()
	budget := 32*time.Second + scenario.gap
	if scenario.network != nil {
		budget += 80 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	var reused atomic.Bool
	open := func(n transport.Net) *Peer {
		if profile.recyclePorts && !cold {
			n = &recyclingNet{Net: n, reused: &reused}
		}
		p, err := newPeerOn(ctx, spec, reusableSession, n)
		check(err)
		p.tryUPnP = false
		if scenario.network == nil {
			p.signaling.interval = lease / 5
		}
		t.Cleanup(func() { _ = p.Close() })
		return p
	}
	var hostNet, controllerNet transport.Net = station, control
	if cold {
		station.moved.Store(true)
		var fresh, fixed transport.Net = &splitExitNet{Net: station.next}, control
		if profile.toIPv6 {
			a, b := addInitialIPv6(t, station, control, scenario)
			fresh, fixed = a.next, b
		}
		if scenario.network == nil {
			verifyFreshIPv4(t, ctx, open(fresh), open(fixed), scenario.mappedPair)
		} else {
			profile.verifyFresh(t, ctx, open(fresh), open(fixed))
		}
		if stray.Load() != 0 {
			t.Fatal("sent peer checks to a discovery service during fresh pairing")
		}
		return
	}
	if scenario.initialIPv6 || profile.toIPv6 {
		a, b := addInitialIPv6(t, station, control, scenario)
		hostNet, controllerNet = a, b
	}
	if scenario.network != nil {
		fixture := handoverFixture{
			station: station, control: control, open: open,
			original: hostNet, fixed: controllerNet,
			stray: &stray, checks: &checks, usable: &usable,
		}
		profile.exercise(t, ctx, scenario, fixture)
		if profile.recyclePorts && !reused.Load() {
			t.Fatal("did not exercise source port reuse")
		}
		if scenario.sameExit && (onNewIP.Load() == 0 || fromNewIP.Load() == 0) {
			t.Fatal("missing bidirectional traffic on the new private address")
		}
		if scenario.oldDiscovery {
			t.Logf("old exit still received %d discovery replies during the outage", oldReplies.Load())
			if oldReplies.Load() == 0 {
				t.Fatal("old exit never confirmed its stale mapping")
			}
		}
		return
	}
	host, controller := open(hostNet), open(controllerNet)
	_, hk, err := ed25519.GenerateKey(nil)
	check(err)
	_, ck, err := ed25519.GenerateKey(nil)
	check(err)
	raw, err := host.Offer(ctx)
	check(err)
	offer, err := grant.NewLoginOffer(hk, raw, "", nil, time.Now().Add(time.Minute))
	check(err)
	check(offer.VerifyOpenOffer(time.Now()))
	raw, err = controller.Answer(ctx, offer.Claims.SDP)
	check(err)
	answer, err := grant.NewLoginAnswer(ck, offer, raw, nil)
	check(err)
	check(answer.VerifyAnswer(offer, time.Now()))
	expectedWAN := testWiFiWAN
	if rewritten {
		expectedWAN = wifiExit
	}
	if !strings.Contains(answer.Claims.SDP, expectedWAN) {
		t.Fatal("no advertised fallback address")
	}
	check(controller.BindGrant(answer.Signature))
	check(host.Accept(answer.Claims.SDP))
	if scenario.reserveOnly {
		for _, port := range host.roam.returns.remote {
			if port.Addr().String() == wifiExit {
				usable.Store(&port)
				break
			}
		}
		t.Logf("signed matching Wi-Fi port=%t", usable.Load() != nil)
	}
	check(host.BindGrant(answer.Signature))
	tx, route, err := host.Channel(ctx)
	check(err)
	defer tx.Close()
	rx, _, err := controller.Channel(ctx)
	check(err)
	defer rx.Close()
	if !rewritten && !strings.Contains(route, "host/host") {
		t.Fatalf("unexpected initial route %s", route)
	}
	family := "IPv4"
	if scenario.initialIPv6 {
		family = "IPv6"
	}
	if !strings.Contains(route, family) {
		t.Fatalf("missing initial family %s in %q", family, route)
	}
	if scenario.initialIPv6 {
		for _, p := range []*Peer{host, controller} {
			p.roam.mu.Lock()
			v6 := p.roam.logical.addr.Addr().Is6()
			p.roam.mu.Unlock()
			if !v6 {
				t.Fatal("expected a native IPv6 pair before changing networks")
			}
		}
	}
	baseline := refreshes.Load()
	if !rewritten {
		time.Sleep(2 * lease)
	} else {
		time.Sleep(2400 * time.Millisecond)
	}
	idle := refreshes.Load() - baseline
	t.Logf("initial=%s idle refreshes=%d", route, idle)
	if scenario.gap > 0 {
		// The host is offline while the first recovery sockets open. They
		// remain on the old NAT after the second network becomes available.
		station.offline.Store(true)
		time.Sleep(scenario.gap)
	}
	start := time.Now()
	station.moved.Store(true)
	station.offline.Store(false)
	defer func() {
		t.Logf("cross-network probes=%d rewritten=%d misdirected=%d elapsed=%v", checks.Load(), control.aliasCount.Load(), stray.Load(), time.Since(start).Round(time.Millisecond))
	}()
	if scenario.blockReturn {
		// The one-way case observed in the field must never be reported
		// as success. Keep the same channel and bring back IPv6 instead.
		for {
			if host.Migrated() || controller.Migrated() {
				t.Fatal("one-way traffic was accepted as a verified path")
			}
			if checks.Load() > 0 && !host.Connected() && !controller.Connected() &&
				strings.Contains(host.RecoveryDetail(), "未收到对端探测") &&
				strings.Contains(controller.RecoveryDetail(), "备用端口") &&
				strings.Contains(host.RecoveryDetail(), "IPv6") && strings.Contains(controller.RecoveryDetail(), "IPv6") {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("missing one-way diagnosis: host %s, controller %s", host.RecoveryDetail(), controller.RecoveryDetail())
			case <-time.After(100 * time.Millisecond):
			}
		}
		t.Log("one-way IPv4 detected on both peers, restoring original IPv6")
		station.moved.Store(false)
	}
	deadline := time.Now().Add(18 * time.Second)
	check(tx.SetReadDeadline(deadline))
	check(tx.SetWriteDeadline(deadline))
	check(rx.SetReadDeadline(deadline))
	check(rx.SetWriteDeadline(deadline))
	var buf [8]byte
	_, err = tx.Write([]byte("ping"))
	check(err)
	n, err := rx.Read(buf[:])
	check(err)
	if string(buf[:n]) != "ping" {
		t.Fatal("bad request")
	}
	_, err = rx.Write([]byte("pong"))
	check(err)
	n, err = tx.Read(buf[:])
	check(err)
	if string(buf[:n]) != "pong" || checks.Load() == 0 || !rewritten && idle == 0 {
		t.Fatal("missing return path through retained mapping")
	}

	if scenario.blockReturn {
		if stray.Load() != 0 || control.aliasCount.Load() == 0 {
			t.Fatal("invalid discovery traffic on one-way route")
		}
		return
	}
	if !controller.Migrated() || !strings.Contains(controller.Route(), "IPv4") {
		t.Fatalf("no confirmed IPv4 recovery: %s", controller.Route())
	}
	if scenario.mappedPair {
		controller.roam.mu.Lock()
		s := controller.roam.physical.socket
		valid := s != nil && s.mapped && s.bound.Addr().Unmap().String() == testWiFiLAN
		controller.roam.mu.Unlock()
		if !valid {
			t.Fatal("missing validated IPv4 Wi-Fi mapping")
		}
	}
	if scenario.hostOnly {
		controller.roam.mu.Lock()
		s := controller.roam.physical.socket
		valid := s != nil && !s.mapped && s.bound.Addr().String() == testWiFiLAN
		controller.roam.mu.Unlock()
		if !valid {
			t.Fatal("missing validated IPv4 Wi-Fi host path")
		}
	}
	if stray.Load() != 0 || rewritten && (control.aliasCount.Load() == 0 || !strings.Contains(controller.Route(), "wifi0")) {
		t.Fatalf("unexpected recovery path %q or peer check sent to STUN", controller.Route())
	}
	if scenario.initialIPv6 {
		for _, p := range []*Peer{host, controller} {
			p.roam.mu.Lock()
			v4 := p.roam.physical.addr.Addr().Is4() && !p.roam.lastProof.IsZero()
			p.roam.mu.Unlock()
			if !v4 {
				t.Fatal("missing confirmed IPv4 path after losing IPv6")
			}
		}
	}
}

func verifyFreshIPv4(t *testing.T, ctx context.Context, host, controller *Peer, mapped bool) {
	t.Helper()
	defer host.Close()
	defer controller.Close()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, err := host.Offer(ctx)
	check(err)
	raw, err = controller.Answer(ctx, raw)
	check(err)
	check(host.Accept(raw))
	tx, _, err := host.Channel(ctx)
	check(err)
	rx, route, err := controller.Channel(ctx)
	check(err)
	check(tx.SetReadDeadline(time.Now().Add(3 * time.Second)))
	_, err = rx.Write([]byte("cold"))
	check(err)
	var b [8]byte
	n, err := tx.Read(b[:])
	check(err)
	prefix := "udp host/"
	if mapped {
		prefix = "udp srflx/srflx"
	}
	if string(b[:n]) != "cold" || !strings.HasPrefix(route, prefix) || !strings.Contains(route, "wifi0") {
		t.Fatalf("unexpected fresh IPv4 Wi-Fi route: %s", route)
	}
	t.Logf("fresh second-network ICE and data OK: %s", route)
}
