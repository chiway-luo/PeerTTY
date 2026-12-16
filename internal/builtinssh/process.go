package builtinssh

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"peertty/internal/grant"
)

// Run SFTP in a child so even a blocked filesystem operation cannot hold the
// grant worker open after revocation. Only SSH subsystem data uses its stdio.
const SFTPCommand = "_builtin-sftp"

func ServeFiles(in, out *os.File) error {
	if _, err := Current(); err != nil {
		return err
	}
	rw := struct {
		io.Reader
		io.WriteCloser
	}{in, out}
	server, err := sftp.NewServer(rw, sftp.WindowsRootEnumeratesDrives())
	if err != nil {
		return err
	}
	defer server.Close()
	err = server.Serve()
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

type runningTerminal struct {
	master io.ReadWriteCloser
	// ConPTY owns the master's pipes. Keep a separate reader alive until
	// SSH has consumed the output buffered before and during console close.
	output io.ReadCloser
	resize func(size) error
	wait   func() (*os.ProcessState, error)
}

func (a Account) run(ctx context.Context, ch ssh.Channel, t task, resize <-chan size) (uint32, error) {
	if err := grant.CheckLifetime(ctx); err != nil {
		return 1, err
	}
	path, args := a.shellArgs(t.command)
	if t.files {
		self, err := os.Executable()
		if err != nil {
			return 1, err
		}
		path, args = self, []string{SFTPCommand}
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = a.Home
	cmd.Env = a.environment()
	if t.tty != nil {
		p, err := startTerminal(ctx, cmd, *t.tty)
		if err != nil {
			return 1, err
		}
		return interact(ctx, ch, p, resize, t.command == "")
	}
	configureCommand(cmd)
	err := runCommand(ctx, cmd, ch)
	return exitStatus(cmd.ProcessState, err)
}

func interact(ctx context.Context, ch ssh.Channel, p *runningTerminal, resize <-chan size, shell bool) (uint32, error) {
	go func() {
		_, err := io.Copy(p.master, ch)
		if err == nil && shell && runtime.GOOS != "windows" {
			_, _ = p.master.Write([]byte{4})
		}
	}()
	src := p.output
	if src == nil {
		src = p.master
	} else {
		defer src.Close()
	}
	output := newOutputReader(src)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		if _, err := io.Copy(ch, output); err != nil && p.output != nil {
			// Closing ConPTY can block until its final output has a reader.
			_, _ = io.Copy(io.Discard, src)
		}
	}()
	done := make(chan struct{})
	var state *os.ProcessState
	var err error
	go func() { state, err = p.wait(); close(done) }()
	for {
		select {
		case d := <-resize:
			_ = p.resize(d)
		case <-ctx.Done():
			_ = p.master.Close()
			<-done
			return 1, context.Cause(ctx)
		case <-done:
			// UNIX closes the slave at exit. ConPTY emits its last output on Close,
			// while the reader is still draining the output pipe.
			if p.output != nil {
				_ = p.master.Close()
			} else {
				// A descendant may keep the slave open. Bound only that
				// read, not delivery of the last bytes to the SSH peer.
				output.childExited()
			}
			select {
			case <-drained:
			case <-ctx.Done():
				_ = p.master.Close()
				return 1, context.Cause(ctx)
			}
			_ = p.master.Close()
			return exitStatus(state, err)
		}
	}
}

func exitStatus(state *os.ProcessState, err error) (uint32, error) {
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return 1, err
	}
	if state == nil || state.ExitCode() < 0 {
		return 255, nil
	}
	return uint32(state.ExitCode()), nil
}
