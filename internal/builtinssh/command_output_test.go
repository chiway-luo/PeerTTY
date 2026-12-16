package builtinssh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The OS has accepted the final bytes and the command can already exit,
// but SSH is still waiting for a window update after a network change.
type blockedOutput struct {
	buf     bytes.Buffer
	started chan struct{}
	resume  <-chan struct{}
	once    sync.Once
}

func (out *blockedOutput) Write(p []byte) (int, error) {
	out.once.Do(func() { close(out.started) })
	<-out.resume
	return out.buf.Write(p)
}

func (out *blockedOutput) Read(p []byte) (int, error) { return out.buf.Read(p) }
func (out *blockedOutput) String() string             { return out.buf.String() }

type outputChannel struct {
	ssh.Channel
	stdout, stderr *blockedOutput
}

func (*outputChannel) Read([]byte) (int, error)      { return 0, io.EOF }
func (c *outputChannel) Write(b []byte) (int, error) { return c.stdout.Write(b) }
func (c *outputChannel) Stderr() io.ReadWriter       { return c.stderr }

func TestCommandDrainsBothStreamsAcrossSlowSSH(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a command as the current account")
	}
	a, err := Current()
	if err != nil {
		t.Skipf("requires a supported terminal account: %v", err)
	}
	a.Home = t.TempDir()
	for _, status := range []uint32{0, 37} {
		t.Run(map[uint32]string{0: "success", 37: "failure"}[status], func(t *testing.T) {
			cmd := "printf result; printf diagnostic >&2"
			if runtime.GOOS == "windows" {
				cmd = "[Console]::Out.Write('result'); [Console]::Error.Write('diagnostic')"
			} else {
				a.Shell = "/bin/sh"
			}
			if status != 0 {
				cmd += "; exit 37"
			}
			resume := make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			defer release()
			output := func() *blockedOutput {
				return &blockedOutput{started: make(chan struct{}), resume: resume}
			}
			ch := &outputChannel{stdout: output(), stderr: output()}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			done := make(chan struct{})
			var code uint32
			var runErr error
			go func() {
				defer close(done)
				code, runErr = a.run(ctx, ch, task{command: cmd}, nil)
			}()
			for _, stream := range []*blockedOutput{ch.stdout, ch.stderr} {
				select {
				case <-stream.started:
				case <-done:
					t.Fatalf("command ended before output, code=%d err=%v", code, runErr)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			select {
			case <-done:
				t.Fatalf("returned before SSH consumed the output, code=%d err=%v", code, runErr)
			case <-time.After(1500 * time.Millisecond):
				release()
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if runErr != nil || code != status || ch.stdout.String() != "result" || ch.stderr.String() != "diagnostic" {
				t.Fatalf("exit=%d err=%v stdout=%q stderr=%q", code, runErr, ch.stdout.String(), ch.stderr.String())
			}
		})
	}
}

func TestTerminalWaitsForLastSSHWrite(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a PTY as the current account")
	}
	a, err := Current()
	if err != nil {
		t.Skipf("requires a supported terminal account: %v", err)
	}
	a.Home = t.TempDir()
	cmd := "printf handover-ok"
	if runtime.GOOS == "windows" {
		cmd = "Write-Output handover-ok"
	} else {
		a.Shell = "/bin/sh"
	}
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	ch := &outputChannel{stdout: &blockedOutput{started: make(chan struct{}), resume: resume}}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	done := make(chan struct{})
	var code uint32
	var runErr error
	go func() {
		defer close(done)
		code, runErr = a.run(ctx, ch, task{tty: &terminal{Type: "xterm", Cols: 80, Rows: 24}, command: cmd}, nil)
	}()
	select {
	case <-ch.stdout.started:
	case <-done:
		t.Fatalf("terminal exited without output: %d %v", code, runErr)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case <-done:
		t.Fatalf("terminal returned before SSH accepted its last bytes: %d %v", code, runErr)
	case <-time.After(1500 * time.Millisecond):
		release()
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if code != 0 || runErr != nil || !bytes.Contains(ch.stdout.buf.Bytes(), []byte("handover-ok")) {
		t.Fatalf("terminal output %q code %d err %v", ch.stdout.String(), code, runErr)
	}
}

func TestInheritedPipeStillHasAReadLimit(t *testing.T) {
	for _, pending := range []bool{true, false} {
		p, err := openCommandOutput()
		if err != nil {
			t.Fatal(err)
		}
		defer p.close()
		p.remaining = 100 * time.Millisecond
		done := make(chan error, 1)
		read := func() { _, err := p.Read(make([]byte, 8)); done <- err }
		if pending {
			go read()
			for deadline := time.Now().Add(time.Second); ; {
				p.mu.Lock()
				reading := p.reading
				p.mu.Unlock()
				if reading {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("read did not start")
				}
				time.Sleep(time.Millisecond)
			}
		}
		p.childExited()
		if !pending {
			go read()
		}
		select {
		case err = <-done:
			if !errors.Is(err, exec.ErrWaitDelay) {
				t.Fatalf("unexpected inherited pipe result: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("a pipe left open by a descendant blocked completion")
		}
	}
}

func TestRevocationInterruptsBlockedSSHOutput(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a local SSH command")
	}
	a, err := Current()
	if err != nil {
		t.Skipf("requires a supported terminal account: %v", err)
	}
	a.Home = t.TempDir()
	command := "head -c 8388608 /dev/zero"
	if runtime.GOOS == "windows" {
		command = "$data = [byte[]]::new(8388608); [Console]::OpenStandardOutput().Write($data, 0, $data.Length)"
	} else {
		a.Shell = "/bin/sh"
	}
	client, revoke, stopped := connectTest(t, a, "")
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stream, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Start(command); err != nil {
		t.Fatal(err)
	}
	// Read just the first byte. Leave the rest of the output blocked
	// behind the client's receive window, then revoke the real session.
	var first [1]byte
	if _, err := io.ReadFull(stream, first[:]); err != nil || first[0] != 0 {
		t.Fatalf("first byte = %d, error = %v", first[0], err)
	}
	select {
	case err := <-stopped:
		t.Fatalf("server returned before revocation: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	revoke()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("blocked command output prevented revocation")
	}
	if session.Wait() == nil {
		t.Fatal("reported successful completion after revocation")
	}
}
