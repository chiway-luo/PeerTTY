package transport

import (
	"context"
	"net/netip"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// Use the system DNS-SD API so scoped DNS, including the VPN's resolver,
// follows macOS network policy in the static release binaries as well.
type dnsServiceAPI struct {
	lookup  func(*uintptr, uint32, uint32, uint32, string, uintptr, *dnsAnswer) int32
	fd      func(uintptr) int32
	process func(uintptr) int32
	close   func(uintptr)
	reply   uintptr
}

// DNSServiceGetAddrInfo retains its context until the reference is released.
// This pinned, pointer-free value is filled synchronously by ProcessResult.
type dnsAnswer struct {
	addr [16]byte
	size int
	done bool
}

var systemDNSSD = sync.OnceValue(func() *dnsServiceAPI {
	lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_LOCAL|purego.RTLD_LAZY)
	if err != nil {
		return nil
	}
	var api dnsServiceAPI
	for name, target := range map[string]any{
		"DNSServiceGetAddrInfo": &api.lookup, "DNSServiceRefSockFD": &api.fd,
		"DNSServiceProcessResult": &api.process, "DNSServiceRefDeallocate": &api.close,
	} {
		symbol, err := purego.Dlsym(lib, name)
		if err != nil {
			_ = purego.Dlclose(lib)
			return nil
		}
		purego.RegisterFunc(target, symbol)
	}
	api.reply = purego.NewCallback(func(_ uintptr, flags, _ uint32, code int32, _ *byte, sa *unix.RawSockaddr, _ uint32, result *dnsAnswer) {
		if code != 0 {
			result.done = true
			return
		}
		if flags&2 == 0 || sa == nil { // kDNSServiceFlagsAdd
			return
		}
		switch sa.Family {
		case unix.AF_INET:
			if int(sa.Len) >= unix.SizeofSockaddrInet4 {
				a := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
				result.size = copy(result.addr[:], a.Addr[:])
			}
		case unix.AF_INET6:
			if int(sa.Len) >= unix.SizeofSockaddrInet6 {
				a := (*unix.RawSockaddrInet6)(unsafe.Pointer(sa))
				result.addr, result.size = a.Addr, len(a.Addr)
			}
		}
		result.done = result.size != 0
	})
	return &api
})

func platformScopedLookup() scopedLookup {
	api := systemDNSSD()
	if api == nil {
		return nil
	}
	return api.address
}

func (api *dnsServiceAPI) address(ctx context.Context, index int, host string, ipv6 bool) netip.Addr {
	protocol := uint32(1) // kDNSServiceProtocol_IPv4
	if ipv6 {
		protocol = 2
	}
	var answer dnsAnswer
	var pin runtime.Pinner
	pin.Pin(&answer)
	defer pin.Unpin()
	var ref uintptr
	const returnIntermediates = 0x1000 // deliver negative DNS answers (e.g. no AAAA) promptly
	if ctx.Err() != nil || api.lookup(&ref, returnIntermediates, uint32(index), protocol, host, api.reply, &answer) != 0 {
		return netip.Addr{}
	}
	defer api.close(ref)
	fd := api.fd(ref)
	if fd < 0 {
		return netip.Addr{}
	}
	poll := []unix.PollFd{{Fd: fd, Events: unix.POLLIN}}
	for !answer.done && ctx.Err() == nil {
		n, err := unix.Poll(poll, 50)
		if err == unix.EINTR {
			continue
		}
		if err != nil || (n > 0 && (poll[0].Revents&unix.POLLIN == 0 || api.process(ref) != 0)) {
			break
		}
	}
	ip, _ := netip.AddrFromSlice(answer.addr[:answer.size])
	return ip
}
