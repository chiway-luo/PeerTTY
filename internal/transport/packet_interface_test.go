package transport

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestWildcardUDPReportsActualReceivingInterface(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			c, err := net.ListenUDP(network, &net.UDPAddr{})
			if err != nil && network == "udp6" {
				t.Skipf("IPv6 unavailable: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			read := packetInterfaceReader(c)
			if read == nil {
				t.Fatal("interface metadata unavailable")
			}
			ip := net.IPv4(127, 0, 0, 1)
			if network == "udp6" {
				ip = net.IPv6loopback
			}
			s, err := net.DialUDP(network, nil, &net.UDPAddr{IP: ip, Port: c.LocalAddr().(*net.UDPAddr).Port})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if _, err = s.Write([]byte("proof")); err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 64)
			n, _, i, err := read(buf)
			if err != nil || string(buf[:n]) != "proof" {
				t.Fatalf("receive: %v", err)
			}
			nic, err := net.InterfaceByIndex(i)
			if err != nil || nic.Flags&net.FlagLoopback == 0 {
				t.Fatalf("loopback receipt attributed to %v: %v", i, err)
			}
			a, b := roamingPair(t, t.Context())
			b.logical = wirePath{&roamSocket{}, netip.MustParseAddrPort("192.0.2.1:4321")}
			path := wirePath{&roamSocket{}, normalizeAddrPort(s.LocalAddr().(*net.UDPAddr).AddrPort())}
			p := &Peer{roam: b}
			prove := func(standby bool) {
				ch := routeChallenge{issued: time.Now(), standbyOnly: standby}
				b.challenges[path] = ch
				b.receiveOn(path, a.keys.Load().seal(pathResponse, ch.token[:]), i)
			}
			prove(true)
			if p.Route() != "" {
				t.Fatal("standby receipt changed the displayed primary")
			}
			prove(false)
			family := map[string]string{"udp4": "IPv4", "udp6": "IPv6"}[network]
			if got := p.Route(); got != "udp · 换网直连 · "+family+" · "+nic.Name {
				t.Errorf("confirmed route %q", got)
			}
			b.receiveOn(path, []byte("unverified"), 0)
			if !strings.HasSuffix(p.Route(), " · "+nic.Name) {
				t.Fatal("unverified packet changed interface")
			}
		})
	}
}
