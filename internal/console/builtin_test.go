package console

import (
	"path/filepath"
	"testing"
)

func TestBuiltinHostModePrecedence(t *testing.T) {
	key := filepath.Join(t.TempDir(), "state")
	for _, tc := range []struct {
		mode           string
		port           int
		explicit, want bool
	}{
		{"", 22, false, true}, {"system", 22, false, false}, {"", 22, true, false},
		{"", 2222, false, false}, {"builtin", 2222, false, true},
	} {
		s := Settings{KeyPath: key, SSHPort: tc.port, ExplicitSSHPort: tc.explicit, SSHMode: tc.mode}
		applySavedSettings(&s)
		if s.builtinHost() != tc.want {
			t.Fatalf("unexpected mode: %+v", tc)
		}
	}
	mode := "builtin"
	port := 2222
	if err := saveSettings(key, persistedSettings{SSHMode: &mode, SSHPort: &port}); err != nil {
		t.Fatal(err)
	}
	s := Settings{KeyPath: key, SSHPort: 22}
	applySavedSettings(&s)
	if !s.builtinHost() || s.SSHPort != 2222 {
		t.Fatal("saved mode or port lost")
	}
	explicit := Settings{KeyPath: key, ExplicitSSHPort: true, SSHPort: 22}
	applySavedSettings(&explicit)
	if explicit.builtinHost() || explicit.SSHPort != 22 {
		t.Fatal("saved mode overrode explicit port")
	}
	mode = "system"
	if err := saveSettings(key, persistedSettings{SSHMode: &mode}); err != nil {
		t.Fatal(err)
	}
	s = Settings{KeyPath: key, SSHPort: 22}
	applySavedSettings(&s)
	if s.builtinHost() || s.SSHPort != 2222 {
		t.Fatal("saved port lost on mode switch")
	}
}
