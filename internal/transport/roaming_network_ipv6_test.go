package transport

import (
	"bytes"
	"fmt"
	"os"
	"testing"
	"time"
)

// The new IPv6 prefix is reachable without NAT. Keep temporary loss out of
// the independent B pairing and inject it only on the handover network.
func (p *handoverNetwork) allowIPv6(outbound bool, data []byte) bool {
	if !p.testing.Load() {
		return true
	}
	if p.blocked.Load() && (outbound && p.obstruction == "egress" || !outbound && p.obstruction == "ingress") {
		p.drops.Add(1)
		return false
	}
	if p.loseEvery > 0 && bytes.HasPrefix(data, []byte(roamMagic)) && p.packets.Add(1)%p.loseEvery < max(1, p.burst) {
		p.drops.Add(1)
		return false
	}
	return true
}

func TestRoamingIPv6Destination(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_IPV6") != "1" {
		t.Skip("set PEERTTY_NETWORK_IPV6=1 to exercise handovers to a new IPv6 prefix")
	}
	for _, v6 := range []bool{false, true} {
		for _, role := range []string{"device", "controller"} {
			for _, mode := range []string{"gap8", "gap25", "upstream", "downstream", "jitter", "loss"} {
				name := fmt.Sprintf("%s/%s/%s/to_v6", handoverFamily(v6), role, mode)
				t.Run(name, func(t *testing.T) {
					p := &handoverNetwork{toIPv6: true, controllerMoves: role == "controller",
						idle: 1300 * time.Millisecond, delay: 55 * time.Millisecond}
					c := handoverCase{initialIPv6: v6, rewritten: true, network: p, gap: 4 * time.Second}
					switch mode {
					case "gap8":
						c.gap = 8 * time.Second
					case "gap25":
						c.gap = 25 * time.Second
					case "upstream":
						p.obstruction = "egress"
					case "downstream":
						p.obstruction = "ingress"
					case "jitter":
						p.delay, p.jitter = 140*time.Millisecond, 40*time.Millisecond
					case "loss":
						p.loseEvery, p.burst = 17, 2
						p.packets.Store(14)
					}
					exerciseHandover(t, c)
				})
			}
		}
	}
}
