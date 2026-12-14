//go:build !windows

package transport

import (
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func packetInterfaceReader(c *net.UDPConn) interfaceReader {
	if c.LocalAddr().(*net.UDPAddr).IP.To4() != nil {
		p := ipv4.NewPacketConn(c)
		if p.SetControlMessage(ipv4.FlagInterface, true) != nil {
			return nil
		}
		return func(b []byte) (int, net.Addr, int, error) {
			n, cm, addr, err := p.ReadFrom(b)
			if cm != nil {
				return n, addr, cm.IfIndex, err
			}
			return n, addr, 0, err
		}
	}
	p := ipv6.NewPacketConn(c)
	if p.SetControlMessage(ipv6.FlagInterface, true) != nil {
		return nil
	}
	return func(b []byte) (int, net.Addr, int, error) {
		n, cm, addr, err := p.ReadFrom(b)
		if cm != nil {
			return n, addr, cm.IfIndex, err
		}
		return n, addr, 0, err
	}
}
