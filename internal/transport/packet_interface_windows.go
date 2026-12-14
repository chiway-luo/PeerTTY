package transport

import (
	"encoding/binary"
	"math/bits"
	"net"

	"golang.org/x/sys/windows"
)

func packetInterfaceReader(c *net.UDPConn) interfaceReader {
	fd, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	level, option, size := windows.IPPROTO_IP, windows.IP_PKTINFO, 4
	if c.LocalAddr().(*net.UDPAddr).IP.To4() == nil {
		level, option, size = windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, 16
	}
	var optErr error
	if err = fd.Control(func(h uintptr) {
		optErr = windows.SetsockoptInt(windows.Handle(h), level, option, 1)
	}); err != nil || optErr != nil {
		return nil
	}
	oob := make([]byte, 128)
	return func(b []byte) (int, net.Addr, int, error) {
		n, nc, _, from, err := c.ReadMsgUDP(b, oob)
		return n, from, windowsPacketIndex(oob[:nc], level, option, size), err
	}
}

// WSACMSGHDR is a native SIZE_T followed by two 32-bit integers.
// Both IN_PKTINFO and IN6_PKTINFO put the interface index after the address.
func windowsPacketIndex(oob []byte, level, option, addrSize int) int {
	const word = bits.UintSize / 8
	const header = word + 8
	for len(oob) >= header {
		var size uint64
		if word == 8 {
			size = binary.NativeEndian.Uint64(oob)
		} else {
			size = uint64(binary.NativeEndian.Uint32(oob))
		}
		if size < header || size > uint64(len(oob)) {
			break
		}
		if int(binary.NativeEndian.Uint32(oob[word:])) == level && int(binary.NativeEndian.Uint32(oob[word+4:])) == option && int(size) >= header+addrSize+4 {
			return int(binary.NativeEndian.Uint32(oob[header+addrSize:]))
		}
		next := (int(size) + word - 1) &^ (word - 1)
		if next > len(oob) {
			break
		}
		oob = oob[next:]
	}
	return 0
}
