package console

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.design/x/clipboard"

	"peertty/internal/grant"
)

// X11 and Wayland transfer data when the receiving app pastes. Keep the
// selection owner alive across menu exits, without tying up the terminal.
func startLinuxClipboard(ctx context.Context, text string) (bool, error) {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return true, err
	}
	ack, ready, err := os.Pipe()
	if err != nil {
		return true, err
	}
	defer ack.Close()
	cmd := exec.Command(exe, ClipboardOwnerCommand)
	cmd.Stdin, cmd.Stdout = strings.NewReader(text), ready
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	ready.Close()
	if err != nil {
		return true, err
	}
	// A slow or broken display must not block the receipt or SSH handoff.
	startup, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	stop := context.AfterFunc(startup, func() { ack.Close() })
	defer stop()
	var result [1]byte
	if _, err := io.ReadFull(ack, result[:]); err != nil || result[0] != 1 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return true, errors.New("桌面剪贴板未确认写入")
	}
	go cmd.Wait()
	return true, nil
}

// ServeClipboardOwner receives one ticket through stdin and acknowledges
// desktop ownership before the parent reports success. The private pipe keeps
// the ticket out of the command line, task listings and filesystem.
func ServeClipboardOwner(ctx context.Context, in io.Reader, ack io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(in, maxPaste+1))
	if err != nil {
		return err
	}
	if len(data) > maxPaste {
		return oversizePaste
	}
	if !bytes.HasPrefix(data, []byte(ticketBegin+"\n")) {
		return incompletePaste
	}
	ticket, err := readTicket(string(data))
	if err != nil {
		return err
	}
	lifetime := min(time.Until(ticket.Deadline()), grant.MaxTTL)
	if lifetime <= 0 {
		return errors.New("凭证已过期")
	}
	deadline, cancel := context.WithTimeout(ctx, lifetime)
	defer cancel()
	if err := clipboard.Init(); err != nil {
		return err
	}
	// GTK/Qt clients may request a MIME type while X11 clients ask for
	// UTF8_STRING. Offer the identical PEM under each plain-text target.
	replaced, err := clipboard.WriteAll(deadline,
		clipboard.Item{Format: clipboard.FmtText, Bytes: data},
		clipboard.Item{Format: clipboard.Register("text/plain;charset=utf-8"), Bytes: data},
		clipboard.Item{Format: clipboard.Register("text/plain"), Bytes: data},
	)
	if err != nil {
		return err
	}
	if _, err := ack.Write([]byte{1}); err != nil {
		return err
	}
	select {
	case <-replaced:
	case <-deadline.Done():
	}
	return nil
}
