//go:build windows && (amd64 || arm64)

package transport

import (
	"context"
	"net/netip"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DNS_QUERY_REQUEST_VERSION1 and DNS_QUERY_RESULT_VERSION1 (windns.h).
type dnsQueryRequest struct {
	version           uint32
	name              *uint16
	kind              uint16
	options           uint64
	servers           uintptr
	index             uint32
	callback, context uintptr
}

type dnsQueryResult struct {
	version  uint32
	status   int32
	options  uint64
	records  *windows.DNSRecord
	reserved uintptr
}

var dnsQueryEx = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsQueryEx")
var windowsDNSQueries = make(chan struct{}, 12)

func platformScopedLookup() scopedLookup {
	if dnsQueryEx.Find() != nil {
		return nil
	}
	return func(ctx context.Context, index int, host string, ipv6 bool) netip.Addr {
		select {
		case windowsDNSQueries <- struct{}{}:
		case <-ctx.Done():
			return netip.Addr{}
		}
		// The native synchronous query owns its buffers until Windows returns.
		// Bound outstanding OS calls even if their caller's budget has expired.
		answer := make(chan netip.Addr, 1)
		go func() {
			defer func() { <-windowsDNSQueries }()
			answer <- windowsInterfaceAddress(index, host, ipv6)
		}()
		select {
		case ip := <-answer:
			return ip
		case <-ctx.Done():
			return netip.Addr{}
		}
	}
}

func windowsInterfaceAddress(index int, host string, ipv6 bool) netip.Addr {
	name, err := windows.UTF16PtrFromString(host)
	if err != nil {
		return netip.Addr{}
	}
	req := dnsQueryRequest{version: 1, name: name, index: uint32(index), kind: windows.DNS_TYPE_A}
	size := 4
	if ipv6 {
		req.kind, size = windows.DNS_TYPE_AAAA, 16
	}
	result := dnsQueryResult{version: 1}
	status, _, _ := dnsQueryEx.Call(uintptr(unsafe.Pointer(&req)), uintptr(unsafe.Pointer(&result)), 0)
	runtime.KeepAlive(name)
	if result.records != nil {
		defer windows.DnsRecordListFree(result.records, 1)
	}
	if status == 0 && result.status == 0 {
		for r := result.records; r != nil; r = r.Next {
			if r.Type == req.kind && int(r.Length) == size {
				ip, _ := netip.AddrFromSlice(r.Data[:size])
				return ip
			}
		}
	}
	return netip.Addr{}
}
