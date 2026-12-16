package console

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestMenuResetsFocusAfterInterruptedSSH(t *testing.T) {
	var out bytes.Buffer
	c := Console{out: &out, fullScreen: true}
	lost := errors.New("lost connection")
	err := c.nativeSSH(func() error {
		out.WriteString("\x1b[?1004h")
		return lost
	})
	if !errors.Is(err, lost) || strings.LastIndex(out.String(), "\x1b[?1004l") < strings.LastIndex(out.String(), "\x1b[?1004h") {
		t.Fatalf("focus reporting still enabled after child failed: %q", out.String())
	}
}

func TestMenuQueuedFocusReports(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"\x1b[I/li\x1b[Onk\x1b[I", "/link"},
		{"\x1b[O\x1b[I", ""},
		{"^[[I", "^[[I"},
		{"\x1b[A", "\x1b[A"},
		{"\x1b[I" + pasteStart + "{\"keep\":\"\x1b[O\"}" + pasteEnd + "\x1b[O", "{\"keep\":\"\x1b[O\"}"},
	} {
		in := strings.NewReader(tt.in + "\n\x1b[Ifirst SSH command\n")
		got, err := readEntry(in)
		if err != nil || got != tt.want {
			t.Errorf("input %q: got %q, %v; want %q", tt.in, got, err, tt.want)
		}
		if left, _ := io.ReadAll(in); string(left) != "\x1b[Ifirst SSH command\n" {
			t.Fatal("read beyond menu entry")
		}
	}
}
func TestReceiptIgnoresFocusAcrossPolls(t *testing.T) {
	in, _ := sshMenuInput(t, strings.Repeat("\x1b[I\x1b[O", 5)+"v\nSSH\n")
	var k receiptKeys
	for i := 0; i < 32; i++ {
		once := true
		got, ok, err := k.readAvailable(in, func() (bool, error) { ready := once; once = false; return ready, nil })
		if err != nil || ok != (i == 31) || ok && got != "v" {
			t.Fatalf("poll %d: %q %v %v", i, got, ok, err)
		}
	}
}
