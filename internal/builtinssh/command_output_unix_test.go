//go:build darwin || linux

package builtinssh

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/creack/pty"
)

// A background process can keep its slave descriptor open after the
// shell exits. Exercise the same master (including ioctl) as startTerminal.
func TestTerminalWithInheritedSlaveFinishes(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	master, err = pollableMaster(master)
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	if err := pty.Setsize(master, &pty.Winsize{Rows: 24, Cols: 80}); err != nil {
		t.Fatal(err)
	}
	p := &runningTerminal{master: master, wait: func() (*os.ProcessState, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = interact(ctx, &outputChannel{}, p, nil, false)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("an inherited terminal descriptor prevented session cleanup")
	}
}
