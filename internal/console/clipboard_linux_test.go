package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"peertty/internal/active"
	"peertty/internal/grant"
)

func TestDesktopClipboardRoundTrip(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"wl-copy": `cat > "$PEERTTY_TEST_CLIP"`, "wl-paste": `cat "$PEERTTY_TEST_CLIP"`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/bin")
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "fixture")
	t.Setenv("PEERTTY_TEST_CLIP", filepath.Join(dir, "clipboard"))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ticket := grant.Ticket{Claims: grant.Claims{SDP: "fixture"}}
	status, err := copyTicket(ctx, io.Discard, ticket)
	if err != nil || !strings.Contains(status, "已复制") {
		t.Fatal(status, err)
	}
	text, err := ticketInput(ctx, "p")
	if err != nil {
		t.Fatal(err)
	}
	read, err := readTicket(text)
	if err != nil || read.Claims.SDP != "fixture" {
		t.Fatal("wrong clipboard payload", err)
	}
}

func TestClipboardOwnerRejectsInvalidInputBeforeClaimingSelection(t *testing.T) {
	var expired bytes.Buffer
	if err := writeTicketText(&expired, grant.Ticket{Claims: grant.Claims{ExpiresMS: time.Now().Add(-time.Minute).UnixMilli()}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, input string
		want        error
	}{
		{"file path", "/tmp/session.answer", incompletePaste},
		{"oversized", strings.Repeat("x", maxPaste+1), oversizePaste},
		{"expired", expired.String(), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ack bytes.Buffer
			err := ServeClipboardOwner(t.Context(), strings.NewReader(tc.input), &ack)
			if ack.Len() != 0 || err == nil || (tc.want != nil && !errors.Is(err, tc.want)) ||
				(tc.name == "expired" && !strings.Contains(err.Error(), "过期")) {
				t.Fatalf("ack=%x, err=%v", ack.Bytes(), err)
			}
		})
	}
}

// The runner supplies a private display and an independent paste client.
// Ordinary test runs must never write to the developer's desktop clipboard.
func TestReceiptCopiesToIsolatedDesktopWithoutHelpers(t *testing.T) {
	for _, tc := range []struct {
		name, testDisplay, display, reader string
		args                               []string
	}{
		{"X11", "PEERTTY_TEST_X11_DISPLAY", "DISPLAY", "xclip", []string{"-selection", "clipboard", "-out"}},
		{"Wayland", "PEERTTY_TEST_WAYLAND_DISPLAY", "WAYLAND_DISPLAY", "wl-paste", []string{"--type", "text", "--no-newline"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			display := os.Getenv(tc.testDisplay)
			if display == "" {
				if os.Getenv("PEERTTY_REQUIRE_DESKTOP_TESTS") == "1" {
					t.Fatalf("%s is required for the desktop suite", tc.testDisplay)
				}
				t.Skip("requires a dedicated test display")
			}
			reader, err := exec.LookPath(tc.reader)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("DISPLAY", "")
			t.Setenv("WAYLAND_DISPLAY", "")
			t.Setenv(tc.display, display)
			checkReceiptClipboard(t, reader, tc.args)
			if tc.display == "DISPLAY" {
				t.Run("missing Wayland socket with working X11", func(t *testing.T) {
					t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
					t.Setenv("WAYLAND_DISPLAY", "wayland-removed")
					checkReceiptClipboard(t, reader, tc.args)
				})
				t.Run("stopped Wayland compositor with working X11", func(t *testing.T) {
					socket, stop := testWaylandListener(t)
					stop()
					t.Setenv("WAYLAND_DISPLAY", socket)
					checkReceiptClipboard(t, reader, tc.args)
				})
			} else if x11 := os.Getenv("PEERTTY_TEST_X11_DISPLAY"); x11 != "" {
				t.Run("working Wayland with X11 also available", func(t *testing.T) {
					t.Setenv("DISPLAY", x11)
					checkReceiptClipboard(t, reader, tc.args)
				})
			}
		})
	}
}

// Keep the socket pathname after close, as when a compositor exits abruptly.
func testWaylandListener(t *testing.T) (string, func()) {
	t.Helper()
	dir, err := os.MkdirTemp("", "pt-wl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "display")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	t.Cleanup(func() { listener.Close() })
	return path, func() { listener.Close() }
}

func TestMixedClipboardUsesReachableDisplay(t *testing.T) {
	path, stop := testWaylandListener(t)
	t.Setenv("DISPLAY", ":fixture")
	t.Setenv("WAYLAND_SOCKET", "")
	t.Setenv("WAYLAND_DISPLAY", path)
	if !preferWaylandClipboard(t.Context(), os.Getenv) {
		t.Fatal("passed over a listening Wayland compositor")
	}
	stop()
	if preferWaylandClipboard(t.Context(), os.Getenv) {
		t.Fatal("selected a leftover socket after the compositor exited")
	}
}

func checkReceiptClipboard(t *testing.T, reader string, args []string) {
	t.Helper()
	in, screen := sshMenuInput(t, "c\n")
	c := Console{in: in, out: screen, fullScreen: true}
	st := active.State{Phase: "waiting", Deadline: time.Now().Add(time.Minute)}
	_, host, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := grant.NewPairingOffer(host, "fixture offer", "fixture", st.Deadline)
	if err != nil {
		t.Fatal(err)
	}
	_, controller, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := grant.NewAnswer(controller, offer, "fixture answer")
	if err != nil {
		t.Fatal(err)
	}
	if err := fixtureCode.Seal(&receipt); err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	if err := writeTicketText(&want, receipt); err != nil {
		t.Fatal(err)
	}
	path := os.Getenv("PATH")
	t.Setenv("PATH", t.TempDir())
	if open, err := c.receiptAction(t.Context(), &receiptMenu{}, st, receipt); open || err != nil {
		t.Fatalf("c action: open=%t, err=%v", open, err)
	}
	t.Setenv("PATH", path) // Some independent paste clients invoke cat.
	if !strings.Contains(screen.String(), "已复制到系统剪贴板") || strings.Contains(screen.String(), ticketBegin) {
		t.Fatal("c did not report a desktop clipboard copy")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	got, err := exec.CommandContext(ctx, reader, args...).Output()
	if err != nil || !bytes.Equal(want.Bytes(), got) {
		t.Fatalf("independent paste: got %d of %d bytes, err=%v", len(got), want.Len(), err)
	}
	if filepath.Base(reader) == "xclip" {
		got, err = exec.CommandContext(ctx, reader, "-selection", "clipboard", "-out", "-target", "text/plain").Output()
		if err != nil || !bytes.Equal(want.Bytes(), got) {
			t.Fatalf("MIME text paste: got %d of %d bytes, err=%v", len(got), want.Len(), err)
		}
	}
	input, err := ticketInput(ctx, "p")
	if err != nil {
		t.Fatalf("p could not read the receipt the desktop just pasted: %v", err)
	}
	imported, err := readTicket(input)
	if err != nil || !bytes.Equal(imported.Signature, receipt.Signature) {
		t.Fatalf("p imported a different receipt, err=%v", err)
	}
}
