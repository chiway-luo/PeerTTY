package transport

import "golang.org/x/sys/unix"

func bindCandidate(fd, index int, v6 bool) error {
	level, option := unix.IPPROTO_IP, unix.IP_BOUND_IF
	if v6 {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	}
	return unix.SetsockoptInt(fd, level, option, index)
}
