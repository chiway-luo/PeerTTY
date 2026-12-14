//go:build darwin || linux

package transport

import (
	"net"
	"net/netip"

	"github.com/pion/transport/v5"
)

type boundCandidateNet struct {
	transport.Net
	index map[netip.Addr]int
}

func candidateInterfaceNet(base transport.Net, local map[int][]netip.Addr) transport.Net {
	index := make(map[netip.Addr]int)
	for i, addrs := range local {
		for _, addr := range addrs {
			if prior, ok := index[addr]; ok && prior != i {
				index[addr] = 0 // ambiguous source address
			} else {
				index[addr] = i
			}
		}
	}
	return &boundCandidateNet{base, index}
}

func (n *boundCandidateNet) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	c, err := n.Net.ListenUDP(network, addr)
	if err != nil || addr == nil {
		return c, err
	}
	ip := addr.AddrPort().Addr().Unmap()
	udp, native := c.(*net.UDPConn)
	if index := n.index[ip]; native && index > 0 {
		fd, e := udp.SyscallConn()
		var bindErr error
		if e == nil {
			e = fd.Control(func(s uintptr) { bindErr = bindCandidate(int(s), index, ip.Is6()) })
		}
		if e != nil || bindErr != nil {
			_ = c.Close()
			if e != nil {
				return nil, e
			}
			return nil, bindErr
		}
	}
	return c, nil
}
