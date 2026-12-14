package transport

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const resolvedSocket = "/run/systemd/resolve/io.systemd.Resolve"

// Interface indexes are local to a network namespace. /proc/PID/ns/net
// requires ptrace permission on many systems. The dev entry is created
// once per network namespace and can normally be stat'ed by other UIDs.
func sameNetworkNamespace(pid int) bool {
	if pid <= 0 {
		return false
	}
	self, err := os.Stat("/proc/self/net/dev")
	other, otherErr := os.Stat("/proc/" + strconv.Itoa(pid) + "/net/dev")
	return err == nil && otherErr == nil && os.SameFile(self, other)
}

func platformScopedLookup() scopedLookup {
	if info, err := os.Stat(resolvedSocket); err == nil && info.Mode()&os.ModeSocket != 0 {
		return resolvedLookup(resolvedSocket)
	}
	// Older resolved versions only provide the command-line client.
	const tool = "/usr/bin/resolvectl"
	if _, err := os.Stat(tool); err != nil || !sameNetworkNamespace(1) {
		return nil
	}
	return func(ctx context.Context, index int, host string, v6 bool) netip.Addr {
		family := "-4"
		if v6 {
			family = "-6"
		}
		if index <= 0 {
			return netip.Addr{}
		}
		out, err := exec.CommandContext(ctx, tool, family, "--legend=no", "--interface="+strconv.Itoa(index), "query", host).Output()
		fields := strings.Fields(string(out))
		if err != nil || len(fields) < 2 || fields[0] != host+":" {
			return netip.Addr{}
		}
		ip, err := netip.ParseAddr(fields[1])
		if err != nil || ip.Is6() != v6 {
			return netip.Addr{}
		}
		return ip
	}
}

// Use resolved's local Varlink endpoint directly. This also works for
// service accounts without a passwd entry or access to the system bus.
func resolvedLookup(path string) scopedLookup {
	return func(ctx context.Context, index int, host string, v6 bool) netip.Addr {
		if index <= 0 {
			return netip.Addr{}
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
		if err != nil {
			return netip.Addr{}
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		fd, err := conn.(*net.UnixConn).SyscallConn()
		if err != nil {
			return netip.Addr{}
		}
		var peer *unix.Ucred
		err = fd.Control(func(s uintptr) {
			peer, _ = unix.GetsockoptUcred(int(s), unix.SOL_SOCKET, unix.SO_PEERCRED)
		})
		if err != nil || peer == nil || !sameNetworkNamespace(int(peer.Pid)) {
			return netip.Addr{}
		}
		family := unix.AF_INET
		if v6 {
			family = unix.AF_INET6
		}
		request, err := json.Marshal(map[string]any{
			"method":     "io.systemd.Resolve.ResolveHostname",
			"parameters": map[string]any{"ifindex": index, "family": family, "name": host},
		})
		if err != nil {
			return netip.Addr{}
		}
		if _, err := conn.Write(append(request, 0)); err != nil {
			return netip.Addr{}
		}
		frame, err := bufio.NewReaderSize(conn, 64<<10).ReadSlice(0)
		if err != nil {
			return netip.Addr{}
		}
		var reply struct {
			Error      string
			Parameters struct {
				Addresses []struct {
					IfIndex, Family int
					Address         []byte
				}
			}
		}
		if json.Unmarshal(frame[:len(frame)-1], &reply) != nil || reply.Error != "" {
			return netip.Addr{}
		}
		for _, record := range reply.Parameters.Addresses {
			ip, ok := netip.AddrFromSlice(record.Address)
			if ok && record.IfIndex == index && record.Family == family && ip.Is6() == v6 {
				return ip
			}
		}
		return netip.Addr{}
	}
}
