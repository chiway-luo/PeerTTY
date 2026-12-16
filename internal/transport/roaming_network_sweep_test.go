package transport

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func TestRoamingSharedExit(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_STRESS") != "1" {
		t.Skip("set PEERTTY_NETWORK_STRESS=1 to change private IP behind a common gateway")
	}
	for _, v6 := range []bool{false, true} {
		for _, gap := range []int{0, 8} {
			for _, misses := range []int64{0, 2} {
				name := fmt.Sprintf("%s/gap%d_queries_lost%d", handoverFamily(v6), gap, misses)
				t.Run(name, func(t *testing.T) {
					p := &handoverNetwork{idle: 2400 * time.Millisecond, delay: 65 * time.Millisecond, skipReplies: misses}
					exerciseHandover(t, handoverCase{network: p, rewritten: true, initialIPv6: v6,
						sameExit: true, mappedPair: true, gap: time.Duration(gap) * time.Second})
				})
			}
		}
	}
}

// A working STUN query on an old socket is insufficient evidence that
// the peer is still reachable on that network.
func TestRoamingOldDiscovery(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_STRESS") != "1" {
		t.Skip("set PEERTTY_NETWORK_STRESS=1 to leave the old STUN path alive")
	}
	for _, v6 := range []bool{false, true} {
		for _, ms := range []int{320, 1300, 2150, 2520} {
			for _, gap := range []int{8, 15} {
				name := fmt.Sprintf("%s/idle%d_gap%d", handoverFamily(v6), ms, gap)
				t.Run(name, func(t *testing.T) {
					p := &handoverNetwork{idle: time.Duration(ms) * time.Millisecond, delay: 65 * time.Millisecond}
					exerciseHandover(t, handoverCase{network: p, rewritten: true, initialIPv6: v6,
						oldDiscovery: true, mappedPair: true, gap: time.Duration(gap) * time.Second})
				})
			}
		}
	}
}

// Test the gaps on either side of a socket refresh as well as longer
// outages. A change that merely shifts the worst delay from one Wi-Fi
// join time to another should be visible in this sweep.
func TestRoamingOldExitTiming(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_STRESS") != "1" {
		t.Skip("set PEERTTY_NETWORK_STRESS=1 to vary old-exit lifetimes")
	}
	for _, v6 := range []bool{false, true} {
		for _, gap := range []int{6, 7, 9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20, 21, 23, 27} {
			t.Run(fmt.Sprintf("%s/gap%02d", handoverFamily(v6), gap), func(t *testing.T) {
				p := &handoverNetwork{idle: 2400 * time.Millisecond, delay: 65 * time.Millisecond}
				exerciseHandover(t, handoverCase{network: p, rewritten: true, initialIPv6: v6,
					oldDiscovery: true, mappedPair: true, gap: time.Duration(gap) * time.Second})
			})
		}
	}
}

// Sweep several periods so an improvement on a single offset does not
// hide a regression at another cadence. TestRoamingLossPhase covers 11.
func TestRoamingLossSweep(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_STRESS") != "1" {
		t.Skip("set PEERTTY_NETWORK_STRESS=1 to sweep UDP loss periods")
	}
	for _, period := range []int64{7, 9, 13, 17} {
		for offset := range period {
			t.Run(fmt.Sprintf("every%02d/phase%02d", period, offset), func(t *testing.T) {
				profile := &handoverNetwork{idle: 2400 * time.Millisecond, delay: 65 * time.Millisecond, loseEvery: period}
				profile.packets.Store(offset)
				exerciseHandover(t, handoverCase{rewritten: true, network: profile, mappedPair: true, gap: 8 * time.Second})
			})
		}
	}
}

// Unlike dropping just a response, this also reaches the first challenge
// on a usable pair. Filter after rejecting all the unreachable ports.
func TestRoamingFirstReturnLoss(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_STRESS") != "1" {
		t.Skip("set PEERTTY_NETWORK_STRESS=1 to drop early return traffic")
	}
	for _, v6 := range []bool{false, true} {
		for _, n := range []int64{1, 2} {
			for wifi := uint8(1); wifi <= 2; wifi++ {
				for station := uint8(1); station <= 2; station++ {
					name := fmt.Sprintf("%s/lost%d_pair%d%d", handoverFamily(v6), n, wifi, station)
					t.Run(name, func(t *testing.T) {
						profile := &handoverNetwork{idle: 2400 * time.Millisecond, delay: 65 * time.Millisecond,
							skipReturn: n, wifiSource: wifi, stationSource: station}
						exerciseHandover(t, handoverCase{rewritten: true, initialIPv6: v6, network: profile,
							mappedPair: true, gap: 8 * time.Second})
					})
				}
			}
		}
	}
}

// Vary the first burst's position as well as its length. Jitter is
// independent at the router, including during the fresh B control.
func TestRoamingBurst(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_STRESS") != "1" {
		t.Skip("set PEERTTY_NETWORK_STRESS=1 to combine jitter with bursts of loss")
	}
	for _, v6 := range []bool{false, true} {
		for _, schedule := range []struct{ burst, period int64 }{{2, 23}, {3, 31}} {
			for _, start := range []int64{1, 6} {
				name := fmt.Sprintf("%s/drop%dof%d_at%d", handoverFamily(v6), schedule.burst, schedule.period, start)
				t.Run(name, func(t *testing.T) {
					profile := &handoverNetwork{idle: 2400 * time.Millisecond, delay: 50 * time.Millisecond,
						jitter: 20 * time.Millisecond, loseEvery: schedule.period, burst: schedule.burst}
					profile.packets.Store(schedule.period - start)
					exerciseHandover(t, handoverCase{rewritten: true, initialIPv6: v6, network: profile,
						mappedPair: true, gap: 8 * time.Second})
				})
			}
		}
	}
}
