package transport

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"peertty/internal/bridge"
	"peertty/internal/builtinssh"
	"peertty/internal/grant"
	"peertty/internal/localssh"
)

// Use the real SSH server, host key pin and command pipes over the same
// isolated network as the split-port tests. No TCP port is opened for SSH.
func TestRoamingSplitSSH(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_SSH") != "1" || runtime.GOOS == "windows" {
		t.Skip("set PEERTTY_NETWORK_SSH=1 on macOS or Linux to exercise a local shell")
	}
	runSplitPortCases(t, true)
}

func TestRoamingRecoverySSH(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_SSH") != "1" || runtime.GOOS == "windows" {
		t.Skip("set PEERTTY_NETWORK_SSH=1 on macOS or Linux to exercise a local shell")
	}
	for _, ipv6 := range []bool{false, true} {
		for _, controller := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/controller=%t", handoverFamily(ipv6), controller), func(t *testing.T) {
				p := &handoverNetwork{controllerMoves: controller, idle: time.Second, delay: 45 * time.Millisecond,
					twoServers: true, ssh: &handoverSSH{},
					preserveSource: true, splitPorts: true, wifiSource: 1, stationSource: 2}
				exerciseHandover(t, handoverCase{rewritten: true, initialIPv6: ipv6, mappedPair: true,
					network: p, gap: 6 * time.Second})
			})
		}
	}
}

// Revisit slow phases from the transport sweep with a queued SSH command.
// A bidirectional path by itself says nothing about terminal delivery.
func TestRoamingLossSSH(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_SSH") != "1" || runtime.GOOS == "windows" {
		t.Skip("set PEERTTY_NETWORK_SSH=1 on macOS or Linux to exercise a local shell")
	}
	for _, v6 := range []bool{false, true} {
		for _, loss := range []struct{ period, offset int64 }{{7, 2}, {9, 0}, {11, 4}, {13, 3}, {17, 12}} {
			name := fmt.Sprintf("%s/every%02d_phase%02d", handoverFamily(v6), loss.period, loss.offset)
			t.Run(name, func(t *testing.T) {
				p := &handoverNetwork{idle: 2400 * time.Millisecond, delay: 65 * time.Millisecond,
					loseEvery: loss.period, ssh: &handoverSSH{}}
				p.packets.Store(loss.offset)
				exerciseHandover(t, handoverCase{rewritten: true, initialIPv6: v6, network: p,
					mappedPair: true, gap: 8 * time.Second})
			})
		}
	}
}

// A stale discovery port can outlive a short outage. Exercise a queued
// command around refresh boundaries, not just the eventual data path.
func TestRoamingOldExitSSH(t *testing.T) {
	if testing.Short() || os.Getenv("PEERTTY_NETWORK_SSH") != "1" || runtime.GOOS == "windows" {
		t.Skip("set PEERTTY_NETWORK_SSH=1 on macOS or Linux to exercise a local shell")
	}
	for _, v6 := range []bool{false, true} {
		for gap := 6; gap <= 11; gap++ {
			t.Run(fmt.Sprintf("%s/gap%02d", handoverFamily(v6), gap), func(t *testing.T) {
				p := &handoverNetwork{idle: 2400 * time.Millisecond, delay: 65 * time.Millisecond, ssh: &handoverSSH{}}
				exerciseHandover(t, handoverCase{network: p, rewritten: true, initialIPv6: v6,
					oldDiscovery: true, mappedPair: true, gap: time.Duration(gap) * time.Second})
			})
		}
	}
}

// There is no active worker inside the virtual WAN. Check each peer's
// continuous loss of connectivity against its 15-second cleanup window.
func watchSSHOutage(t *testing.T, pair *handoverPeers) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	var longest time.Duration
	go func() {
		defer close(done)
		var down [2]time.Time
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-tick.C:
				for i, peer := range []*Peer{pair.host, pair.controller} {
					if peer.Connected() {
						down[i] = time.Time{}
					} else if down[i].IsZero() {
						down[i] = now
					} else {
						longest = max(longest, now.Sub(down[i]))
					}
				}
			}
		}
	}()
	return func() {
		close(stop)
		<-done
		t.Logf("longest continuous SSH outage sample_ms=%d", longest.Milliseconds())
		if longest >= 15*time.Second {
			t.Error("exceeded the worker's standard 15s stalled-terminal window")
		}
	}
}

const handoverAlias = "peertty-local-handover"

type handoverSSH struct {
	server          *builtinssh.Server
	identity, known string
	login           ed25519.PublicKey
	expires         time.Time
}

func checkHandoverSSH(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (s *handoverSSH) newOffer(t *testing.T, key ed25519.PrivateKey, raw string, expiry time.Time) (grant.Ticket, ed25519.PublicKey) {
	t.Helper()
	var err error
	s.server, err = builtinssh.NewServer()
	checkHandoverSSH(t, err)
	dir := t.TempDir()
	s.identity, s.known = filepath.Join(dir, "identity"), filepath.Join(dir, "known_hosts")
	s.login, err = localssh.NewLoginKey(s.identity)
	checkHandoverSSH(t, err)
	offer, err := grant.NewBuiltinOffer(key, raw, s.server.User(), s.server.PublicKey(), expiry)
	checkHandoverSSH(t, err)
	checkHandoverSSH(t, offer.VerifyOpenOffer(time.Now()))
	checkHandoverSSH(t, localssh.PinLoginHost(s.known, handoverAlias, offer.Claims.SSHHostKey))
	s.expires = offer.Deadline()
	return offer, s.login
}

type handoverCommand struct {
	pid    string
	input  io.WriteCloser
	output *bufio.Reader
	wait   func() error
	close  func()
}

func (s *handoverSSH) start(t *testing.T, ctx context.Context, pair *handoverPeers) *handoverCommand {
	t.Helper()
	life, cancel, err := grant.WithLifetime(ctx, s.expires)
	checkHandoverSSH(t, err)
	t.Cleanup(cancel)
	wire := pair.open(t, life)
	remote, server := bridge.Pipe()
	local, client := bridge.Pipe()
	go func() { _ = bridge.Run(life, wire.a, local) }()
	go func() { _ = bridge.Run(life, wire.b, remote) }()
	go func() { _ = s.server.Serve(life, server, s.login) }()
	conn, err := builtinssh.Connect(life, client, s.server.User(), handoverAlias, s.identity, s.known)
	checkHandoverSSH(t, err)
	session, err := conn.NewSession()
	checkHandoverSSH(t, err)
	in, err := session.StdinPipe()
	checkHandoverSSH(t, err)
	out, err := session.StdoutPipe()
	checkHandoverSSH(t, err)
	checkHandoverSSH(t, session.Start(`printf '%s\n' "$$"; while read marker; do printf '%s-%s\n' "$marker" "$$"; done`))
	reader := bufio.NewReader(out)
	line, err := reader.ReadString('\n')
	checkHandoverSSH(t, err)
	pid := strings.TrimSpace(line)
	if n, err := strconv.Atoi(pid); err != nil || n <= 0 {
		t.Fatal("missing initial SSH process ID")
	}
	return &handoverCommand{pid, in, reader, session.Wait, func() {
		cancel()
		_ = conn.Close()
		wire.close()
	}}
}

func (c *handoverCommand) send(t *testing.T, token string) {
	t.Helper()
	_, err := fmt.Fprintln(c.input, token)
	checkHandoverSSH(t, err)
}

func (c *handoverCommand) expect(t *testing.T, token string) {
	t.Helper()
	line, err := c.output.ReadString('\n')
	checkHandoverSSH(t, err)
	if line != token+"-"+c.pid+"\n" {
		t.Fatal("SSH process ID, output or input order changed")
	}
}

func (c *handoverCommand) finish(t *testing.T) {
	t.Helper()
	checkHandoverSSH(t, c.input.Close())
	checkHandoverSSH(t, c.wait())
}
