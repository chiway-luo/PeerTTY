package builtinssh

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsBuiltinHostKeepsProcessPrivileges(t *testing.T) {
	if _, err := account(&user.User{Uid: "S-1-5-18", Username: "SYSTEM"}); err == nil {
		t.Fatal("accepted LocalSystem as an interactive user")
	}
	a, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	elevated, err := Elevated()
	if err != nil || elevated != windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("host token elevation %t, %v", elevated, err)
	}
	if _, err := NewServer(); err != nil {
		t.Fatal(err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := windows.Token(0).IsMember(admins)
	if err != nil {
		t.Fatal(err)
	}
	a.Home = t.TempDir()
	client, _, _ := connectTest(t, a, "")
	s, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, err := s.Output(`$p = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)`)
	if err != nil || !strings.EqualFold(strings.TrimSpace(string(b)), strconv.FormatBool(admin)) {
		t.Fatalf("host administrator=%t, SSH PowerShell returned %q, %v", admin, b, err)
	}
}

func TestWindowsPowerShellCommand(t *testing.T) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	a := Account{Shell: filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")}
	for _, tc := range []struct {
		name, command, stdout, stderr string
		status                        int
	}{
		{"streams", `param($msg = '中文输出'); Write-Output $msg; [Console]::WriteLine([Console]::ReadLine()); [Console]::Error.WriteLine('错误输出'); exit 37`,
			"中文输出\r\n中文输入🌱\r\n", "错误输出\r\n", 37},
		{"native output", "cmd.exe /d /c echo 子进程", "子进程\r\n", "", 0},
		{"native failure", "cmd.exe /d /c exit 7", "", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			path, args := a.shellArgs(tc.command)
			cmd := exec.CommandContext(ctx, path, args...)
			configureCommand(cmd)
			cmd.Dir = t.TempDir()
			cmd.Env = a.environment()
			cmd.Stdin = strings.NewReader("中文输入🌱\r\n")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			if cmd.ProcessState.ExitCode() != tc.status || string(out) != tc.stdout || stderr.String() != tc.stderr {
				t.Fatalf("exit=%d stdout=%q stderr=%q", cmd.ProcessState.ExitCode(), out, stderr.String())
			}
		})
	}
}
