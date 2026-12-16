package identitystate

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsControlKeyFollowsWorkerElevation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.key")
	if err := ReplaceControlKey(path, []byte("standard"), false); err != nil {
		t.Fatal(err)
	}
	verify := func(elevated bool, want string) {
		t.Helper()
		got, err := Read(path, 64)
		if err != nil || !bytes.Equal(got, []byte(want)) {
			t.Fatalf("worker cannot reopen its own credential: %v", err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := checkAdminKey(windows.Handle(f.Fd())); (err == nil) != elevated {
			t.Fatalf("unexpected label for elevated=%t: %v", elevated, err)
		}
	}
	verify(false, "standard")
	if windows.GetCurrentProcessToken().IsElevated() {
		if err := ReplaceControlKey(path, []byte("admin"), true); err != nil {
			t.Fatal(err)
		}
		verify(true, "admin")
		if err := ReplaceControlKey(path, []byte("regular"), false); err != nil {
			t.Fatal(err)
		}
		verify(false, "regular")
	}
}
