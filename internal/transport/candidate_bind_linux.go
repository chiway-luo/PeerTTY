package transport

import "golang.org/x/sys/unix"

// A source IP alone may still follow the VPN's policy route. On older
// kernels or restricted accounts retain the existing source-bound socket.
func bindCandidate(fd, index int, _ bool) error {
	err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, index)
	switch err {
	case unix.ENOPROTOOPT, unix.EPERM, unix.EACCES:
		return nil
	}
	return err
}
