package transport

import (
	"net"
	"net/netip"
	"testing"

	"github.com/pion/transport/v5/stdnet"
	"golang.org/x/sys/unix"
)

func TestDarwinScopedSocketBindsOnlyAnUnambiguousInterface(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	base, err := stdnet.NewNet()
	if err != nil {
		t.Fatal(err)
	}
	m := candidateInterfaceNet(base, map[int][]netip.Addr{lo.Index: {ip}})
	for _, tc := range []struct {
		bind net.IP
		want int
	}{{net.IP(ip.AsSlice()), lo.Index}, {nil, 0}} {
		c, err := m.ListenUDP("udp4", &net.UDPAddr{IP: tc.bind})
		if err != nil {
			t.Fatal(err)
		}
		fd, err := c.(*net.UDPConn).SyscallConn()
		if err != nil {
			c.Close()
			t.Fatal(err)
		}
		var index int
		var sockErr error
		err = fd.Control(func(s uintptr) { index, sockErr = unix.GetsockoptInt(int(s), unix.IPPROTO_IP, unix.IP_BOUND_IF) })
		c.Close()
		if err != nil || sockErr != nil || index != tc.want {
			t.Fatalf("bound interface %d, wanted %d: %v / %v", index, tc.want, err, sockErr)
		}
	}
}

func TestDarwinIPv6SelectionPreservesEachNetwork(t *testing.T) {
	ip := netip.MustParseAddr
	current := ip("2001:db8:1::1")
	old := ip("2001:db8:1::2")
	last := ip("2001:db8:2::1")
	tentative := ip("2001:db8:2::2")
	duplicate := ip("2001:db8:3::1")
	omit := make(map[netip.Addr]bool)
	omitStaleIPv6(map[netip.Addr]uint32{
		current: 0x80, old: 0x90, last: 0x10, tentative: 0x02, duplicate: 0x04,
	}, omit)
	if len(omit) != 3 || !omit[old] || !omit[tentative] || !omit[duplicate] {
		t.Fatalf("wrong exclusions: %v", omit)
	}
}
