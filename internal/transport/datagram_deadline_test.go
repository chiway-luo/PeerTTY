package transport

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
)

// A pipe without a reader models a kernel send queue that never drains.
type stalledDatagram struct {
	transport.UDPConn
	conn    net.Conn
	entered chan struct{}
}

func (s *stalledDatagram) SetWriteDeadline(t time.Time) error { return s.conn.SetWriteDeadline(t) }
func (s *stalledDatagram) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case s.entered <- struct{}{}:
	default:
	}
	return s.conn.Write(b)
}

func TestStandbyDatagramCannotStallICE(t *testing.T) {
	tx, rx := net.Pipe()
	defer tx.Close()
	defer rx.Close()
	raw := &stalledDatagram{conn: tx, entered: make(chan struct{}, 1)}
	c := &boundedUDP{UDPConn: raw}
	done := make(chan error, 1)
	send := func() { _, err := c.WriteTo([]byte("probe"), &net.UDPAddr{}); done <- err }
	go send()
	select {
	case <-raw.entered:
	case <-time.After(time.Second):
		t.Fatal("did not reach socket")
	}
	later := time.Now().Add(time.Minute)
	if err := c.SetWriteDeadline(later); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, syscall.ENOBUFS) {
			t.Fatalf("internal queue saturation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("backup path blocked the ICE event loop")
	}
	if c.requested != later || !c.active.IsZero() {
		t.Fatal("write did not restore caller state")
	}
	if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WriteTo([]byte("late"), &net.UDPAddr{}); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("caller cancellation was hidden: %v", err)
	}
	if err := c.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	go send()
	if err := rx.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := rx.Read(make([]byte, 10)); err != nil || n != 5 {
		t.Fatalf("path did not recover: %d %v", n, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type stalledCandidateNet struct {
	transport.Net
	socket transport.UDPConn
}

func (n stalledCandidateNet) ListenUDP(string, *net.UDPAddr) (transport.UDPConn, error) {
	return n.socket, nil
}

func TestForegroundBackpressureDoesNotBlockDisconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tx, rx := net.Pipe()
		defer tx.Close()
		defer rx.Close()
		raw := &stalledDatagram{conn: tx, entered: make(chan struct{}, 256)}
		s, err := (foregroundNet{stalledCandidateNet{socket: raw}}).ListenUDP("udp4", nil)
		if err != nil {
			t.Fatal(err)
		}
		primary := net.UDPAddrFromAddrPort(endpoint("127.0.0.1", 4101))
		backup := net.UDPAddrFromAddrPort(endpoint("127.0.0.1", 4102))
		request := stun.MustBuild(stun.TransactionID, stun.BindingRequest,
			stun.NewUsername("fixture:peer"), stun.NewShortTermIntegrity("fixture")).Raw
		reply := stun.MustBuild(stun.TransactionID, stun.BindingSuccess, stun.NewShortTermIntegrity("fixture")).Raw
		discovery := stun.MustBuild(stun.TransactionID, stun.BindingRequest).Raw
		block := func(data []byte, dest *net.UDPAddr) {
			t.Helper()
			if _, err := s.WriteTo(data, dest); err != errDatagramStalled {
				t.Fatalf("unexpected result on saturated socket: %v", err)
			}
		}
		start := time.Now()
		for range 64 {
			block(request, backup)
			block(reply, backup)
		}
		if elapsed := time.Since(start); elapsed != datagramWriteBudget || len(raw.entered) != 1 {
			t.Fatalf("standby checks took %v in %d writes", elapsed, len(raw.entered))
		}
		block(startupRecord(), primary)
		block(request, primary)
		block(discovery, backup)
		block(reply, backup)
		if len(raw.entered) != 4 {
			t.Fatal("backoff affected DTLS, the selected ICE path or STUN discovery")
		}
		if err := s.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.WriteTo(request, backup); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("standby backoff hid a caller deadline")
		}
		if err := s.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(standbyRetryDelay)
		go func() { _, _ = rx.Read(make([]byte, 1024)) }()
		if n, err := s.WriteTo(request, backup); n != len(request) || err != nil {
			t.Fatal("standby checks did not resume")
		}
	})
}

func TestBackedUpStandbyChecksShareOneWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := roamingPair(t, t.Context())
		tx, rx := net.Pipe()
		defer tx.Close()
		defer rx.Close()
		raw := &stalledDatagram{conn: tx, entered: make(chan struct{}, 256)}
		s := &roamSocket{owner: r, UDPConn: &boundedUDP{UDPConn: raw}}
		r.logical = wirePath{s, endpoint("127.0.0.1", 4101)}
		r.nominated = true
		primary := net.UDPAddrFromAddrPort(r.logical.addr)
		backup := net.UDPAddrFromAddrPort(endpoint("127.0.0.1", 4102))
		request := stun.MustBuild(stun.TransactionID, stun.BindingRequest,
			stun.NewUsername("fixture:peer"), stun.NewShortTermIntegrity("fixture")).Raw
		reply := stun.MustBuild(stun.TransactionID, stun.BindingSuccess, stun.NewShortTermIntegrity("fixture")).Raw
		send := func(b []byte, dst *net.UDPAddr) {
			t.Helper()
			if n, err := s.WriteTo(b, dst); err != nil || n != len(b) {
				t.Fatalf("transient failure reached ICE: %d, %v", n, err)
			}
		}
		start := time.Now()
		for range 64 {
			send(request, backup)
			send(reply, backup)
		}
		if elapsed := time.Since(start); elapsed != datagramWriteBudget || len(raw.entered) != 1 {
			t.Fatalf("standby batch blocked for %v in %d writes", elapsed, len(raw.entered))
		}
		send(request, primary)
		send(reply, primary)
		r.startupDone.Store(true)
		send(startupRecord(), primary)
		if len(raw.entered) != 4 {
			t.Fatal("backoff affected the nominated pair")
		}
		other := &startupUDPFixture{}
		healthy := &roamSocket{owner: r, UDPConn: other}
		if _, err := healthy.WriteTo(request, backup); err != nil || len(other.data) != 1 {
			t.Fatal("backoff affected a healthy socket")
		}
		time.Sleep(time.Second)
		go func() { _, _ = rx.Read(make([]byte, 1024)) }()
		send(request, backup)
		if len(raw.entered) != 5 {
			t.Fatal("the standby port was never retried")
		}
	})
}
