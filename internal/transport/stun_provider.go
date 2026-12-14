package transport

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

var benchmarkIPv4 = netip.MustParsePrefix("198.18.0.0/15")

// Only the two built-in STUN names may go to their respective providers.
// Never forward custom server names, peer addresses, or pairing data.
func providerURL(host string) string {
	switch host {
	case "stun.cloudflare.com":
		return "https://cloudflare-dns.com/dns-query?type=A&name=stun.cloudflare.com"
	case "stun.l.google.com":
		return "https://dns.google/resolve?type=A&name=stun.l.google.com"
	}
	return ""
}

// Some VPN resolvers return benchmark addresses even on the other links.
// Keep the original hostname (it may work inside the VPN). Only supplement
// it when no link supplied a regular IPv4 address for this service.
func supplementSTUN(parent context.Context, answers map[stunQuery]netip.Addr, lookup func(context.Context, string) netip.Addr) map[string]netip.Addr {
	needed := make(map[string]bool)
	for q, ip := range answers {
		if q.index == 0 && !q.v6 && benchmarkIPv4.Contains(ip) && providerURL(q.host) != "" {
			needed[q.host] = true
		}
	}
	for q, ip := range answers {
		if ip.Is4() && !benchmarkIPv4.Contains(ip) {
			delete(needed, q.host)
		}
	}
	if len(needed) == 0 || parent.Err() != nil {
		return nil
	}
	extra := make(map[string]netip.Addr)
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	for host := range needed {
		wg.Go(func() {
			ip := lookup(ctx, host)
			if !publicIPv4(ip) {
				return
			}
			mu.Lock()
			extra[host] = ip
			mu.Unlock()
		})
	}
	wg.Wait()
	return extra
}

func providerIPv4(ctx context.Context, host string) netip.Addr {
	url := providerURL(host)
	if url == "" {
		return netip.Addr{}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return netip.Addr{}
	}
	req.Header.Set("Accept", "application/dns-json")
	req.Close = true
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return netip.Addr{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}
	}
	return parseProviderIPv4(resp.Body, host)
}

func parseProviderIPv4(body io.Reader, host string) netip.Addr {
	var reply struct {
		Status   *int
		TC       bool
		Question []struct {
			Name string
			Type int
		}
		Answer []struct {
			Name, Data string
			Type       int
		}
	}
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &reply) != nil || reply.Status == nil || *reply.Status != 0 || reply.TC ||
		len(reply.Question) != 1 || reply.Question[0].Type != 1 || strings.TrimSuffix(reply.Question[0].Name, ".") != host {
		return netip.Addr{}
	}
	for _, r := range reply.Answer {
		if r.Type == 1 && strings.TrimSuffix(r.Name, ".") == host {
			if ip, err := netip.ParseAddr(r.Data); err == nil && publicIPv4(ip) {
				return ip
			}
		}
	}
	return netip.Addr{}
}
