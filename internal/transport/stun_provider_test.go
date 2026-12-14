package transport

import (
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProviderSupplementOnlyForBuiltInSyntheticNames(t *testing.T) {
	ip := netip.MustParseAddr
	const cf = "stun.cloudflare.com"
	const gs = "stun.l.google.com"
	fake := ip("198.18.3.2")
	real := ip("1.1.1.1")
	entries := map[stunQuery]netip.Addr{
		{cf, 3478, 0, false}: fake, {cf, 3478, 1, false}: fake, {cf, 3478, 2, false}: {},
		{cf, 3478, 1, true}:   ip("2001:db8::1"),
		{gs, 19302, 0, false}: fake, {gs, 19302, 1, false}: ip("8.8.8.8"),
		{"internal.test", 3478, 0, false}: fake, {"internal.test", 3478, 1, false}: fake,
	}
	var calls atomic.Int32
	extra := supplementSTUN(t.Context(), entries, func(ctx context.Context, host string) netip.Addr {
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > 3*time.Second || host != cf {
			t.Errorf("unexpected query for %q or unbounded lookup", host)
		}
		calls.Add(1)
		return real
	})
	if calls.Load() != 1 || len(extra) != 1 || extra[cf] != real || entries[stunQuery{cf, 3478, 1, false}] != fake {
		t.Fatalf("wrong source selection: calls=%d %+v", calls.Load(), extra)
	}
	for _, answer := range []netip.Addr{{}, fake, ip("127.0.0.1"), ip("10.0.0.1"), ip("2001:db8::1")} {
		inputs := map[stunQuery]netip.Addr{{cf, 3478, 0, false}: fake, {cf, 3478, 3, false}: fake}
		extra := supplementSTUN(t.Context(), inputs, func(context.Context, string) netip.Addr { return answer })
		if len(extra) != 0 || inputs[stunQuery{cf, 3478, 3, false}] != fake {
			t.Fatal("unusable response changed normal path")
		}
	}
	for _, v := range []netip.Addr{{}, ip("192.168.1.1"), real} {
		inputs := map[stunQuery]netip.Addr{{cf, 3478, 0, false}: v, {cf, 3478, 1, false}: fake}
		supplementSTUN(t.Context(), inputs, func(context.Context, string) netip.Addr { t.Error("unexpected resolver contact"); return real })
	}
	if providerURL("my.stun.local") != "" || providerURL(gs) == "" || providerURL(cf) == "" {
		t.Fatal("unexpected provider allowlist")
	}
}

func TestProviderAddressValidation(t *testing.T) {
	const host = "stun.l.google.com"
	const good = `{"Status":0,"Question":[{"name":"stun.l.google.com.","type":1}],"Answer":[{"name":"stun.l.google.com.","type":1,"data":"8.8.8.8"}]}`
	if got := parseProviderIPv4(strings.NewReader(good), host); got.String() != "8.8.8.8" {
		t.Fatal(got)
	}
	for _, bad := range []string{good + good, "{}", good + strings.Repeat(" ", 1<<16),
		strings.Replace(good, "8.8.8.8", "198.19.1.2", 1),
		strings.Replace(good, "8.8.8.8", "10.1.1.2", 1),
		strings.Replace(good, "stun.l.google.com.", "other.example.", 1),
		strings.Replace(good, `"Status":0`, `"Status":3`, 1),
		strings.Replace(good, `"Status":0`, `"TC":true,"Status":0`, 1),
		strings.Replace(good, `"type":1,"data"`, `"type":28,"data"`, 1)} {
		if got := parseProviderIPv4(strings.NewReader(bad), host); got.IsValid() {
			t.Errorf("accepted %v from malformed response", got)
		}
	}
}

func TestSTUNWriteSummaryDoesNotClaimAReply(t *testing.T) {
	var a stunAttempts
	ip := netip.MustParseAddr
	if got := a.summary(nil); got != "" {
		t.Fatal(got)
	}
	names := map[string]string{"10.0.0.2": "wgpt0", "192.168.0.3": "eth0", "2001:db8::4": "eth0"}
	for range 2 {
		a.record(ip("10.0.0.2"), ip("198.19.0.9"))
		a.record(ip("10.0.0.2"), ip("1.1.1.1"))
		a.record(ip("192.168.0.3"), ip("1.1.1.1"))
		a.record(ip("2001:db8::4"), ip("2001:db8::1"))
		a.record(ip("172.16.0.1"), ip("1.1.1.1"))
	}
	if got := a.summary(names); got != "eth0（IPv6、公网 IPv4），wgpt0（198.18.0.0/15、公网 IPv4）" {
		t.Fatal(got)
	}
}
