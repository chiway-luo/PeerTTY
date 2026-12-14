package transport

import (
	"encoding/binary"
	"net"
	"net/netip"
	"unsafe"

	"github.com/pion/transport/v5"
	"golang.org/x/sys/unix"
)

// Darwin keeps old IPv6 privacy addresses for existing connections. Do
// not multiply new ICE checks across them when the link has a preferred
// address on the same subnet. Never change the addresses on the system.
func candidateIPFilter(n transport.Net) func(net.IP) bool {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil
	}
	omit := make(map[netip.Addr]bool)
	for _, nic := range ifaces {
		if nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := nic.Addrs()
		flags := make(map[netip.Addr]uint32)
		for _, a := range addrs {
			ip := interfaceIP(a)
			if !ip.Is6() || !ip.IsGlobalUnicast() {
				continue
			}
			if state, ok := darwinIPv6Flags(fd, nic.Name, ip); ok {
				flags[ip] = state
			}
		}
		omitStaleIPv6(flags, omit)
	}
	if len(omit) == 0 {
		return nil
	}
	return func(raw net.IP) bool {
		ip, _ := netip.AddrFromSlice(raw)
		return !omit[ip]
	}
}

func omitStaleIPv6(flags map[netip.Addr]uint32, omit map[netip.Addr]bool) {
	const (
		notReady   = 0x0002 | 0x0004 | 0x0008 // tentative, duplicated, detached
		deprecated = 0x0010
	)
	preferred := make(map[netip.Prefix]bool)
	for ip, state := range flags {
		if state&notReady != 0 {
			omit[ip] = true
			continue
		}
		if state&deprecated == 0 {
			prefix, _ := ip.Prefix(64)
			preferred[prefix] = true
		}
	}
	for ip, state := range flags {
		prefix, _ := ip.Prefix(64)
		if state&deprecated != 0 && preferred[prefix] {
			omit[ip] = true
		}
	}
}

// netinet6/in6_var.h: SIOCGIFAFLAG_IN6 takes a 288-byte in6_ifreq
// on Darwin arm64 and amd64. Its union overlays sockaddr_in6 and flags.
func darwinIPv6Flags(fd int, name string, ip netip.Addr) (uint32, bool) {
	if len(name) >= unix.IFNAMSIZ || !ip.Is6() {
		return 0, false
	}
	const getFlags = 0xc1206949
	var req [288]byte
	copy(req[:], name)
	data := req[unix.IFNAMSIZ:]
	data[0], data[1] = unix.SizeofSockaddrInet6, unix.AF_INET6
	copy(data[8:24], ip.AsSlice())
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), getFlags, uintptr(unsafe.Pointer(&req[0])))
	if errno != 0 {
		return 0, false
	}
	return binary.NativeEndian.Uint32(data), true
}
