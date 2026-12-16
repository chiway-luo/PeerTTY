package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/vnet"

	"peertty/internal/grant"
)

const (
	testHostWAN = "203.0.113.11"
	testWiFiWAN = "198.51.100.21"
	testVPNWAN  = "198.51.100.22"
	testWiFiLAN = "10.2.0.2"
	testVPNLAN  = "10.3.0.2"
)

// Two discovery endpoints on the host, six on each controller interface.
// These are all local vnet nodes with documentation-only addresses.
var splitServices = []string{"192.0.2.30", "192.0.2.31", "192.0.2.32", "192.0.2.33", "192.0.2.34", "192.0.2.35"}

// The operating system, TCP and UPnP never participate in this fixture.
// Each interface belongs to a separate LAN and NAT in the same virtual WAN.
type splitExitNet struct {
	transport.Net
	tunnel     *vnet.Net
	aliasCount atomic.Int64
	aliasPeer  string
}

func (n *splitExitNet) Interfaces() ([]*transport.Interface, error) {
	if n.tunnel == nil {
		return n.Net.Interfaces()
	}
	nic := func(index int, name, ip string) *transport.Interface {
		i := transport.NewInterface(net.Interface{Index: index, Name: name, MTU: 1500, Flags: net.FlagUp | net.FlagRunning})
		i.AddAddress(&net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(24, 32)})
		return i
	}
	return []*transport.Interface{nic(1, "wifi0", testWiFiLAN), nic(2, "vpn0", testVPNLAN)}, nil
}

func (*splitExitNet) ListenTCP(string, *net.TCPAddr) (transport.TCPListener, error) {
	return nil, net.ErrClosed
}

// An unbound recovery socket takes the default VPN route.
func (n *splitExitNet) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	if n.tunnel == nil || addr != nil && addr.IP.String() == testWiFiLAN {
		return n.Net.ListenUDP(network, addr)
	}
	c, err := n.tunnel.ListenUDP(network, addr)
	if err != nil {
		return nil, err
	}
	return &aliasOnReceive{UDPConn: c, count: &n.aliasCount, peer: n.aliasPeer}, nil
}

// A VPN associates a datagram with the original STUN destination instead
// of the sender. Only sockets actually used for discovery have this alias.
type aliasOnReceive struct {
	transport.UDPConn
	service atomic.Pointer[net.UDPAddr]
	count   *atomic.Int64
	peer    string
}

func (c *aliasOnReceive) WriteTo(b []byte, dst net.Addr) (int, error) {
	if u, ok := dst.(*net.UDPAddr); ok && (slices.Contains(splitServices, u.IP.String()) || c.peer != "") && u.Port == 3478 {
		c.service.Store(net.UDPAddrFromAddrPort(u.AddrPort()))
	}
	return c.UDPConn.WriteTo(b, dst)
}

func (c *aliasOnReceive) ReadFrom(b []byte) (int, net.Addr, error) {
	n, src, err := c.UDPConn.ReadFrom(b)
	peer := c.peer
	if peer == "" {
		peer = testHostWAN
	}
	if s := c.service.Load(); s != nil && err == nil && src.(*net.UDPAddr).IP.String() == peer {
		if bytes.HasPrefix(b[:n], []byte(roamMagic)) {
			c.count.Add(1)
		}
		src = net.UDPAddrFromAddrPort(s.AddrPort())
	}
	return n, src, err
}

type splitPair struct{ host, remote netip.AddrPort }

type splitExitLab struct {
	pair                         atomic.Pointer[splitPair]
	wifiOpen                     atomic.Bool
	mappedOnly                   bool
	wifiAttempts, tunnelAttempts atomic.Int64
	missed, wrongService         atomic.Int64
}

func splitRouter(t *testing.T, cfg vnet.RouterConfig) *vnet.Router {
	t.Helper()
	cfg.LoggerFactory = logging.NewDefaultLoggerFactory()
	r, err := vnet.NewRouter(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func splitNode(t *testing.T, r *vnet.Router, ip string) *vnet.Net {
	t.Helper()
	n, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{ip}})
	if err != nil {
		t.Fatal(err)
	}
	if err = r.AddNet(n); err != nil {
		t.Fatal(err)
	}
	return n
}

func serveSplitSTUN(t *testing.T, services map[string]*vnet.Net) {
	t.Helper()
	for testSTUNIP, service := range services {
		srv, err := service.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(testSTUNIP), Port: 3478})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		go func() {
			var b [2048]byte
			for {
				n, src, err := srv.ReadFromUDP(b[:])
				if err != nil {
					return
				}
				req := bindingMessage(b[:n], stun.BindingRequest)
				if req == nil || len(req.Attributes) != 0 {
					continue
				}
				rep := stun.MustBuild(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess, &stun.XORMappedAddress{IP: src.IP, Port: src.Port})
				_, _ = srv.WriteToUDP(rep.Raw, src)
			}
		}()
	}
}

func (lab *splitExitLab) network(t *testing.T) (host, controller *splitExitNet) {
	t.Helper()
	fixtureSetup.Lock()
	defer fixtureSetup.Unlock()
	wan := splitRouter(t, vnet.RouterConfig{CIDR: "0.0.0.0/0", MinDelay: 15 * time.Millisecond})
	lan := func(inside, outside string, mapping, filter vnet.EndpointDependencyType) *vnet.Net {
		prefix := netip.PrefixFrom(netip.MustParseAddr(inside), 24).Masked()
		r := splitRouter(t, vnet.RouterConfig{CIDR: prefix.String(), StaticIPs: []string{outside}, NATType: &vnet.NATType{
			MappingBehavior: mapping, FilteringBehavior: filter, MappingLifeTime: time.Minute,
		}})
		n := splitNode(t, r, inside)
		if err := wan.AddRouter(r); err != nil {
			t.Fatal(err)
		}
		return n
	}
	host = &splitExitNet{Net: lan("10.1.0.2", testHostWAN, vnet.EndpointIndependent, vnet.EndpointAddrDependent)}
	wifiMapping := vnet.EndpointAddrPortDependent
	if lab.mappedOnly {
		wifiMapping = vnet.EndpointIndependent
	}
	controller = &splitExitNet{
		Net:    lan(testWiFiLAN, testWiFiWAN, wifiMapping, vnet.EndpointAddrPortDependent),
		tunnel: lan(testVPNLAN, testVPNWAN, vnet.EndpointAddrPortDependent, vnet.EndpointIndependent),
	}
	services := map[string]*vnet.Net{}
	for _, ip := range splitServices {
		services[ip] = splitNode(t, wan, ip)
	}
	// Require the source port as well as the IP on the host's return path.
	// The only change during recovery is relaxing this check for Wi-Fi.
	allowed := map[splitPair]bool{}
	wan.AddChunkFilter(func(c vnet.Chunk) bool {
		src := normalizeAddrPort(c.SourceAddr().(*net.UDPAddr).AddrPort())
		dst := normalizeAddrPort(c.DestinationAddr().(*net.UDPAddr).AddrPort())
		from, to := src.Addr().String(), dst.Addr().String()
		if services[to] != nil {
			b := c.UserData()
			if bytes.HasPrefix(b, []byte(roamMagic)) || iceCheck(b) || bindingMessage(b, stun.BindingSuccess) != nil {
				lab.wrongService.Add(1)
			}
			return true
		}
		switch {
		case services[from] != nil:
			return true
		case from == testHostWAN:
			allowed[splitPair{src, dst}] = true
		case to == testHostWAN:
			if from == testWiFiWAN {
				lab.wifiAttempts.Add(1)
				if lab.wifiOpen.Load() {
					return true
				}
			} else if from == testVPNWAN {
				lab.tunnelAttempts.Add(1)
			}
			if !allowed[splitPair{dst, src}] {
				lab.missed.Add(1)
				return false
			}
		}
		// Force recovery over the original port pair in the positive
		// case. Discovery is still allowed, plain peer ICE is dropped.
		if lab.mappedOnly && (from == testWiFiWAN || to == testWiFiWAN) {
			only := lab.pair.Load()
			if only == nil || !bytes.HasPrefix(c.UserData(), []byte(roamMagic)) {
				return false
			}
			return *only == (splitPair{src, dst}) || *only == (splitPair{dst, src})
		}
		return true
	})
	if err := wan.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wan.Stop() })
	serveSplitSTUN(t, services)
	return host, controller
}

func TestGrantWithRewrittenVPNAndBlockedReturn(t *testing.T) {
	(&splitExitLab{}).run(t)
}

func TestGrantWithOnlyAdvertisedPortsReachable(t *testing.T) {
	(&splitExitLab{mappedOnly: true}).run(t)
}

func (lab *splitExitLab) run(t *testing.T) {
	if testing.Short() {
		t.Skip("exercises discovery and delayed ICE recovery on a virtual WAN")
	}
	t.Parallel()
	ctx, stop := context.WithTimeout(t.Context(), 35*time.Second)
	defer stop()
	hnet, cnet := lab.network(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	open := func(n transport.Net, addresses []string) *Peer {
		var urls []string
		for _, ip := range addresses {
			urls = append(urls, "stun:"+ip+":3478")
		}
		p, err := newPeerOn(ctx, strings.Join(urls, ","), reusableSession, n)
		check(err)
		p.tryUPnP = false
		t.Cleanup(func() { _ = p.Close() })
		return p
	}
	h, c := open(hnet, splitServices[:2]), open(cnet, splitServices)
	_, hk, err := ed25519.GenerateKey(nil)
	check(err)
	_, ck, err := ed25519.GenerateKey(nil)
	check(err)
	raw, err := h.Offer(ctx)
	check(err)
	offer, err := grant.NewLoginOffer(hk, raw, "", nil, time.Now().Add(time.Minute))
	check(err)
	check(offer.VerifyOpenOffer(time.Now()))
	raw, err = c.Answer(ctx, offer.Claims.SDP)
	check(err)
	answer, err := grant.NewLoginAnswer(ck, offer, raw, nil)
	check(err)
	check(answer.VerifyAnswer(offer, time.Now()))
	hostPorts, controlPorts := CountCandidates(offer.Claims.SDP).Mapped, CountCandidates(answer.Claims.SDP).Mapped
	t.Logf("mapped candidates host=%d control=%d", hostPorts, controlPorts)
	if hostPorts != 2 || controlPorts != 12 {
		t.Fatal("lost a NAT mapping during gathering")
	}
	if lab.mappedOnly {
		// Allow one of the 24 possible mapped pairs throughout the
		// test, independent of the ICE candidate order.
		pick := func(sdp, wan string) netip.AddrPort {
			var chosen netip.AddrPort
			for ep := range inspectLocalICE(sdp).bases {
				if ep.protocol == "udp" && ep.ip == wan && ep.port > int(chosen.Port()) {
					chosen = endpoint(ep.ip, ep.port)
				}
			}
			if !chosen.IsValid() {
				t.Fatal("missing advertised endpoint")
			}
			return chosen
		}
		lab.pair.Store(&splitPair{pick(offer.Claims.SDP, testHostWAN), pick(answer.Claims.SDP, testWiFiWAN)})
	}
	check(c.BindGrant(answer.Signature))
	check(h.Accept(answer.Claims.SDP))
	check(h.BindGrant(answer.Signature))
	start := time.Now()
	if !lab.mappedOnly {
		// Cover both the mapped-port retry and the later wildcard search.
		wait, cancel := context.WithTimeout(ctx, 8500*time.Millisecond)
		_, _, err = c.Channel(wait)
		cancel()
		t.Logf("blocked phase %v, dropped returns=%d, rewritten probes=%d, misdirected checks=%d", time.Since(start).Round(time.Millisecond), lab.missed.Load(), cnet.aliasCount.Load(), lab.wrongService.Load())
		if err != context.DeadlineExceeded || h.Connected() || c.Connected() ||
			lab.missed.Load() == 0 || cnet.aliasCount.Load() == 0 {
			t.Fatal("a one-way path established a channel or skipped the return check")
		}
		if lab.wrongService.Load() != 0 {
			t.Error("peer checks reached the discovery service")
		}
		if !strings.Contains(c.WaitingDetail(), "vpn0") || !strings.Contains(h.WaitingDetail(), "尚未收到") {
			t.Errorf("unexpected diagnoses: %q / %q", c.WaitingDetail(), h.WaitingDetail())
		}
		lab.wifiOpen.Store(true)
		start = time.Now()
	}
	tx, _, err := h.Channel(ctx)
	check(err)
	defer tx.Close()
	rx, _, err := c.Channel(ctx)
	check(err)
	defer rx.Close()
	deadline, _ := ctx.Deadline()
	check(tx.SetReadDeadline(deadline))
	check(rx.SetReadDeadline(deadline))
	data := make([]byte, 256)
	_, err = tx.Write([]byte("ping"))
	check(err)
	n, err := rx.Read(data)
	check(err)
	if string(data[:n]) != "ping" {
		t.Fatal("bad request")
	}
	_, err = rx.Write([]byte("pong"))
	check(err)
	n, err = tx.Read(data)
	check(err)
	if string(data[:n]) != "pong" {
		t.Fatal("bad response")
	}
	t.Logf("same grant on original Wi-Fi network: %s in %v, bidirectional data verified", c.Route(), time.Since(start).Round(time.Millisecond))
	if lab.mappedOnly && (!h.Migrated() || !c.Migrated()) {
		t.Error("peer ICE bypassed the mapped socket recovery path")
	}
	if lab.wifiAttempts.Load() == 0 || lab.tunnelAttempts.Load() == 0 {
		t.Errorf("incomplete exercise of both local routes: %d / %d", lab.wifiAttempts.Load(), lab.tunnelAttempts.Load())
	}
	if !strings.Contains(c.Route(), "wifi0") || lab.wrongService.Load() != 0 {
		t.Errorf("expected Wi-Fi and no misdirected traffic, route=%q checks=%d", c.Route(), lab.wrongService.Load())
	}
}
