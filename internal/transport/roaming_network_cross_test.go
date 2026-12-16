package transport

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// Keep a separate set of combinations for checking whether a fix still
// works when the viable hint and the viable data port are disjoint.
// Each subtest uses a different router for fresh pairing and handover.
func TestRoamingCrossFaults(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_CROSS") != "1" {
		t.Skip("set PEERTTY_NETWORK_CROSS=1 to combine split paths with other faults")
	}
	for _, v6 := range []bool{false, true} {
		for wifi := uint8(1); wifi <= 2; wifi++ {
			for moving := uint8(1); moving <= 2; moving++ {
				for _, scenario := range []string{"old07", "old11", "old17", "shared", "same_lease", "burst"} {
					name := fmt.Sprintf("%s/%s/wifi%d_station%d", scenario, handoverFamily(v6), wifi, moving)
					t.Run(name, func(t *testing.T) {
						p := &handoverNetwork{splitPorts: true, wifiSource: wifi, stationSource: moving,
							idle: 1370 * time.Millisecond, delay: 85 * time.Millisecond}
						c := handoverCase{network: p, rewritten: true, initialIPv6: v6, mappedPair: true}
						switch scenario {
						case "old07", "old11", "old17":
							// Only discovery still responds on A. The working VPN
							// address is the last of six on the fixed machine.
							p.singleVPN, p.extraVPN, p.beforeVPN = true, 5, 5
							c.oldDiscovery = true
							c.gap = map[string]time.Duration{"old07": 7, "old11": 11, "old17": 17}[scenario] * time.Second
						case "shared":
							c.sameExit, c.gap = true, 9*time.Second
							p.skipReplies = 2
						case "same_lease":
							c.gap = 5 * time.Second
							p.controllerMoves = true
							c.fault = &stationFault{kind: "new_read"}
							defer func() {
								if c.fault.injected.Load() != c.fault.minimum() {
									t.Error("both transient socket errors must be observed")
								}
							}()
						case "burst":
							c.gap = 4 * time.Second
							p.jitter, p.loseEvery, p.burst = 30*time.Millisecond, 29, 2
							p.packets.Store(25)
						}
						exerciseHandover(t, c)
					})
				}
			}
		}
	}
}
