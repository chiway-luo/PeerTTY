package transport

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
)

// ICE sends connectivity checks for standby candidates on the same task
// loop as the selected pair. A backed-up UDP interface must not block
// consent checks, statistics or shutdown for the whole grant.
const datagramWriteBudget = 50 * time.Millisecond
const standbyRetryDelay = 300 * time.Millisecond

// An immediate ENOBUFS costs no wait. Only back off when the kernel has
// already held up the shared ICE task loop for a full datagram budget.
var errDatagramStalled = fmt.Errorf("UDP write budget exhausted: %w", syscall.ENOBUFS)

// Single-use foreground sessions have no roaming layer. Give their ICE
// loop the same bound so a blocked interface cannot delay disconnection.
type foregroundNet struct{ transport.Net }

func (n foregroundNet) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	conn, err := n.Net.ListenUDP(network, addr)
	if err != nil {
		return nil, err
	}
	return &boundedUDP{UDPConn: conn, foreground: true}, nil
}

// Do not suppress transactions with a STUN server or application data.
func peerICECheck(data []byte) bool {
	if !stun.IsMessage(data) {
		return false
	}
	m := stun.Message{Raw: data}
	return m.Decode() == nil && m.Contains(stun.AttrMessageIntegrity) &&
		(m.Type == stun.BindingRequest || m.Type == stun.BindingSuccess)
}

type boundedUDP struct {
	transport.UDPConn
	send              sync.Mutex
	mu                sync.Mutex
	requested, active time.Time

	// Only foreground sockets track their DTLS destination here. Reusable
	// grants know the nominated pair even after migrating the physical path.
	foreground   bool
	selected     netip.AddrPort
	standbyAfter time.Time
}

func (c *boundedUDP) deadline() time.Time {
	if !c.active.IsZero() && (c.requested.IsZero() || c.active.Before(c.requested)) {
		return c.active
	}
	return c.requested
}

// SetWriteDeadline may interrupt an in-flight write. Extending the caller's
// deadline never removes the independent bound on the current datagram.
func (c *boundedUDP) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requested = t
	return c.UDPConn.SetWriteDeadline(c.deadline())
}

func (c *boundedUDP) WriteTo(p []byte, to net.Addr) (int, error) {
	until := time.Now().Add(datagramWriteBudget)
	c.send.Lock()
	defer c.send.Unlock()
	c.mu.Lock()
	if dst, ok := to.(*net.UDPAddr); c.foreground && ok && len(p) > 0 {
		if p[0] >= 20 && p[0] <= 63 {
			c.selected = dst.AddrPort()
		} else if !c.standbyAfter.IsZero() && dst.AddrPort() != c.selected && (c.requested.IsZero() || until.Before(c.requested)) &&
			time.Now().Before(c.standbyAfter) && peerICECheck(p) {
			c.mu.Unlock()
			return 0, errDatagramStalled
		}
	}
	c.active = until
	err := c.UDPConn.SetWriteDeadline(c.deadline())
	if err != nil {
		c.active = time.Time{}
		c.mu.Unlock()
		return 0, err
	}
	c.mu.Unlock()
	n, err := c.UDPConn.WriteTo(p, to)
	c.mu.Lock()
	internal := c.requested.IsZero() || until.Before(c.requested)
	c.active = time.Time{}
	restore := c.UDPConn.SetWriteDeadline(c.requested)
	stalled := internal && errors.Is(err, os.ErrDeadlineExceeded)
	if c.foreground && stalled {
		c.standbyAfter = time.Now().Add(standbyRetryDelay)
	}
	c.mu.Unlock()
	if stalled {
		// Treat local queue exhaustion like ENOBUFS. ICE/SCTP can retry.
		return n, errDatagramStalled
	}
	if err == nil {
		err = restore
	}
	return n, err
}
