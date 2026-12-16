package builtinssh

import (
	"context"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"peertty/internal/grant"
)

// A descendant can inherit stdout or stderr and never close it. After
// the command exits, limit time spent reading those handles, not time
// spent delivering bytes to SSH while a network path is recovering.
const inheritedPipeBudget = time.Second

// outputReader has one reader. childExited can race an outstanding Read.
// SSH writes happen between calls to Read, outside the cleanup budget.
type outputReader struct {
	reader    io.ReadCloser
	mu        sync.Mutex
	reading   bool
	exited    bool
	remaining time.Duration
	started   time.Time
	timer     *time.Timer
}

func newOutputReader(src io.ReadCloser) *outputReader {
	return &outputReader{reader: src, remaining: inheritedPipeBudget}
}

type commandOutput struct {
	*outputReader
	child *os.File
	done  chan error
}

func openCommandOutput() (*commandOutput, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	return &commandOutput{outputReader: newOutputReader(r), child: w, done: make(chan error, 1)}, nil
}

func (p *commandOutput) close() {
	_ = p.child.Close()
	_ = p.reader.Close()
}

// Start the timer even when a read was already pending at process exit.
// The caller holds mu. Closing the reader also interrupts a blocking
// read on platforms that do not support pipe deadlines.
func (p *outputReader) limitRead() {
	p.started = time.Now()
	p.timer = time.AfterFunc(p.remaining, func() { _ = p.reader.Close() })
}

func (p *outputReader) childExited() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.exited = true
	if p.reading {
		p.limitRead()
	}
}

func (p *outputReader) Read(buf []byte) (int, error) {
	p.mu.Lock()
	p.reading = true
	if p.exited {
		p.limitRead()
	}
	p.mu.Unlock()
	n, err := p.reader.Read(buf)
	p.mu.Lock()
	p.reading = false
	if p.timer != nil {
		if !p.timer.Stop() {
			err = exec.ErrWaitDelay
		}
		p.timer = nil
		p.remaining -= time.Since(p.started)
	}
	p.mu.Unlock()
	return n, err
}

func (p *commandOutput) forward(dst io.Writer) {
	_ = p.child.Close() // only the child should keep the write end
	go func() {
		_, err := io.Copy(dst, p)
		_ = p.reader.Close()
		p.done <- err
	}()
}

func runCommand(ctx context.Context, cmd *exec.Cmd, ch ssh.Channel) error {
	stdout, err := openCommandOutput()
	if err != nil {
		return err
	}
	defer stdout.close()
	stderr, err := openCommandOutput()
	if err != nil {
		return err
	}
	defer stderr.close()
	// Own both reads so os/exec neither closes them in Wait nor counts
	// blocked SSH writes against its process cancellation timeout.
	cmd.Stdout, cmd.Stderr = stdout.child, stderr.child
	cmd.WaitDelay = inheritedPipeBudget
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer stdin.Close()
	if err = cmd.Start(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { stdout.close(); stderr.close() })
	defer stop()
	stdout.forward(ch)
	stderr.forward(ch.Stderr())
	// Wait must not depend on the SSH client first closing its input.
	go func() { _, _ = io.Copy(stdin, ch); _ = stdin.Close() }()
	err = cmd.Wait()
	stdout.childExited()
	stderr.childExited()
	outErr, diagErr := <-stdout.done, <-stderr.done
	if cause := grant.CheckLifetime(ctx); cause != nil {
		return cause
	}
	if err != nil {
		return err
	}
	if outErr != nil {
		return outErr
	}
	return diagErr
}
