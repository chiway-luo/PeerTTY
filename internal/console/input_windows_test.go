package console

import (
	"errors"
	"io"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsReceiptPipePreservesSSHInput(t *testing.T) {
	in, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	defer out.Close()
	if nativeCookedLine(in) != nil || enableScreenOutput(out) != nil {
		t.Fatal("treated an anonymous pipe as an interactive console")
	}
	var keys receiptKeys
	for _, step := range []struct {
		input string
		ready bool
		want  string
	}{
		{"", false, ""},
		{"v", false, ""},
		{"\r\nfirst SSH command\r\n", true, "v"},
	} {
		if step.input != "" {
			if _, err := io.WriteString(out, step.input); err != nil {
				t.Fatal(err)
			}
		}
		if got, ready, err := keys.poll(in); got != step.want || ready != step.ready || err != nil {
			t.Fatalf("poll = %q, %v, %v", got, ready, err)
		}
	}
	if got, err := readLine(in); got != "first SSH command" || err != nil {
		t.Fatalf("SSH handoff = %q, %v", got, err)
	}
	out.Close()
	if _, ready, err := keys.poll(in); ready || !errors.Is(err, io.EOF) {
		t.Fatalf("closed writer = %v, %v", ready, err)
	}
	in.Close()
	if _, ready, err := keys.poll(in); ready || err == nil {
		t.Fatalf("closed reader = %v, %v", ready, err)
	}
}

func TestWindowsCookedLineKeyEvents(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event inputRecord
		want  bool
	}{
		{"focus", inputRecord{kind: windows.FOCUS_EVENT}, false},
		{"Enter up", inputRecord{kind: windows.KEY_EVENT, key: 0x0d, char: '\r'}, false},
		{"Alt up", inputRecord{kind: windows.KEY_EVENT, key: 0x12}, false},
		{"Alt character completion", inputRecord{kind: windows.KEY_EVENT, key: 0x12, char: 'é'}, true},
		{"Shift down", inputRecord{kind: windows.KEY_EVENT, down: 1, key: 0x10}, false},
		{"right Alt down", inputRecord{kind: windows.KEY_EVENT, down: 1, key: 0xa5}, false},
		{"editing key", inputRecord{kind: windows.KEY_EVENT, down: 1, key: 0x25}, true},
		{"text input", inputRecord{kind: windows.KEY_EVENT, down: 1, char: '文'}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.event.startsLine() != tc.want {
				t.Fatalf("startsLine() for %+v should be %v", tc.event, tc.want)
			}
		})
	}
}
