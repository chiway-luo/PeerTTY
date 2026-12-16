package transport

import (
	"bytes"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v4"
)

// The isolated WAN inspects a copy of its own test datagram to discard
// only the first N verification replies. decrypt works in place. Never
// touch the real packet or advance the receiving peer's replay window.
type handoverReplyLoss struct {
	fromMoving bool
	ice        bool
	count      int
	receiver   *roamCipher
	dropped    atomic.Int32 // only the targeted replies, excluding other injected faults
}

func (l *handoverReplyLoss) drop(src, dst string, wire []byte) bool {
	from, to := wifiExit, replacement
	if l.fromMoving {
		from, to = to, from
	}
	if src != from || dst != to || int(l.dropped.Load()) >= l.count {
		return false
	}
	frame, ok := l.receiver.decrypt(bytes.Clone(wire))
	if !ok {
		return false
	}
	if l.ice {
		if frame.kind != pathData {
			return false
		}
		ack := bindingMessage(frame.body, stun.BindingSuccess)
		if ack == nil || !ack.Contains(stun.AttrMessageIntegrity) {
			return false
		}
	} else if frame.kind != pathResponse {
		return false
	}
	l.dropped.Add(1)
	return true
}

// Even after each endpoint has proved its new UDP path, ICE needs a
// successful response to clear the worker's loss-of-connectivity state.
func TestRoamingICEHealth(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_MATRIX") != "1" {
		t.Skip("set PEERTTY_NETWORK_MATRIX=1 to drop specific ICE responses after a handover")
	}
	for _, v6 := range []bool{false, true} {
		for _, moving := range []bool{false, true} {
			for n := 1; n <= 3; n++ {
				t.Run(fmt.Sprintf("%s/fromMoving=%t/dropped%d", handoverFamily(v6), moving, n), func(t *testing.T) {
					p := &handoverNetwork{idle: time.Second, delay: 45 * time.Millisecond,
						twoServers: true, preserveSource: true, wifiSource: 1, stationSource: 2, splitPorts: true,
						replies: &handoverReplyLoss{fromMoving: moving, count: n, ice: true}}
					exerciseHandover(t, handoverCase{rewritten: true, initialIPv6: v6, mappedPair: true, network: p, gap: 8 * time.Second})
				})
			}
		}
	}
}

func TestRoamingReplyLoss(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_MATRIX") != "1" {
		t.Skip("set PEERTTY_NETWORK_MATRIX=1 to drop specific path responses")
	}
	for _, initial := range []string{"v4", "v6"} {
		for _, from := range []string{"moving", "fixed"} {
			for n := 1; n <= 2; n++ {
				t.Run(fmt.Sprintf("%s/%s_%d", initial, from, n), func(t *testing.T) {
					profile := &handoverNetwork{idle: 2400 * time.Millisecond, delay: 65 * time.Millisecond,
						replies: &handoverReplyLoss{fromMoving: from == "moving", count: n}}
					exerciseHandover(t, handoverCase{rewritten: true, initialIPv6: initial == "v6",
						network: profile, mappedPair: true, gap: 8 * time.Second})
				})
			}
		}
	}
}

func TestRoamingLossPhase(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_MATRIX") != "1" {
		t.Skip("set PEERTTY_NETWORK_MATRIX=1 to vary periodic loss")
	}
	for offset := range 11 {
		t.Run(fmt.Sprintf("v4/phase%02d", offset), func(t *testing.T) {
			profile := &handoverNetwork{idle: 2400 * time.Millisecond, delay: 65 * time.Millisecond, loseEvery: 11}
			profile.packets.Store(int64(offset))
			exerciseHandover(t, handoverCase{rewritten: true, network: profile, mappedPair: true, gap: 8 * time.Second})
		})
	}
}

// One outbound port can carry the authenticated hint through the VPN.
// Only the other can pass the actual Wi-Fi return check. A signed fresh
// exchange on B is independently checked for every permutation.
func TestRoamingSplitPorts(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_MATRIX") != "1" {
		t.Skip("set PEERTTY_NETWORK_MATRIX=1 to isolate discovery and data ports")
	}
	runSplitPortCases(t, false)
}

func runSplitPortCases(t *testing.T, withSSH bool) {
	for _, family := range []string{"v4", "v6"} {
		for wifi := uint8(1); wifi <= 2; wifi++ {
			for station := uint8(1); station <= 2; station++ {
				t.Run(fmt.Sprintf("%s/wifi%d_station%d", family, wifi, station), func(t *testing.T) {
					p := &handoverNetwork{wifiSource: wifi, stationSource: station, splitPorts: true,
						idle: 2400 * time.Millisecond, delay: 65 * time.Millisecond}
					if withSSH {
						p.ssh = &handoverSSH{}
					}
					exerciseHandover(t, handoverCase{initialIPv6: family == "v6", network: p,
						rewritten: true, mappedPair: true, gap: 8 * time.Second})
				})
			}
		}
	}
}

// Cross a long candidate list with the loss and latency tests. The VPN's
// usable port is either first or last in a group of six signed mappings.
func TestRoamingHotspot(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_MATRIX") != "1" {
		t.Skip("set PEERTTY_NETWORK_MATRIX=1 to combine hotspot faults")
	}
	for _, family := range []string{"v4", "v6"} {
		for _, tc := range []struct {
			name                            string
			offlineSec, delayMS, priorPorts int
			loss                            *handoverReplyLoss
		}{
			{"first_lost", 0, 75, 0, &handoverReplyLoss{fromMoving: true, count: 1}},
			{"last_lost", 0, 75, 5, &handoverReplyLoss{fromMoving: true, count: 1}},
			{"last_reverse", 0, 75, 5, &handoverReplyLoss{count: 1}},
			{"last_two_lost", 8, 75, 5, &handoverReplyLoss{fromMoving: true, count: 2}},
			{"first_slow", 8, 160, 0, &handoverReplyLoss{fromMoving: true, count: 1}},
			{"first_late", 0, 75, 0, nil},
			{"last_late", 8, 75, 5, nil},
			{"first_late_slow", 8, 150, 0, nil},
		} {
			t.Run(family+"/"+tc.name, func(t *testing.T) {
				p := &handoverNetwork{wifiSource: 2, stationSource: 2, singleVPN: true,
					extraVPN: 5, beforeVPN: tc.priorPorts, idle: 2400 * time.Millisecond,
					delay: time.Duration(tc.delayMS) * time.Millisecond, replies: tc.loss}
				if tc.loss == nil {
					p.aliasDelay = 4900 * time.Millisecond
				}
				exerciseHandover(t, handoverCase{initialIPv6: family == "v6", network: p, rewritten: true,
					mappedPair: true, gap: time.Duration(tc.offlineSec) * time.Second})
			})
		}
	}
}
