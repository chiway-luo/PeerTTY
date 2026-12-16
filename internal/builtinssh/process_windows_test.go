package builtinssh

import (
	"bufio"
	"errors"
	"io"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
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

// A command can ask for a line before the client has sent any data.
// Exercise that exchange independently of the pre-filled stdin case.
func TestWindowsPowerShellLiveInput(t *testing.T) {
	a, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	a.Home = t.TempDir()
	client, _, _ := connectTest(t, a, "")
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	in, err := session.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Start(`[Console]::WriteLine('ready'); [Console]::WriteLine([Console]::ReadLine())`); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(out)
	if line, err := r.ReadString('\n'); err != nil || line != "ready\r\n" {
		t.Fatalf("before input: got %q, %v", line, err)
	}
	const input = "中文输入🌱\r\n"
	if _, err := io.WriteString(in, input); err != nil {
		t.Fatal(err)
	}
	if line, err := r.ReadString('\n'); err != nil || line != input {
		t.Fatalf("before stdin EOF: got %q, %v", line, err)
	}
	_ = in.Close()
	if err := session.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsPowerShellModulePath(t *testing.T) {
	a := Account{Shell: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`}
	builtin := filepath.Join(filepath.Dir(a.Shell), "Modules")
	t.Setenv("ProgramFiles", `C:\Program Files`)
	const shared = `C:\Program Files\WindowsPowerShell\Modules`
	t.Setenv("PSModulePath", "")
	if got := a.modulePath(); got != builtin+";"+shared {
		t.Fatalf("default module path %q", got)
	}
	t.Setenv("PSModulePath", `D:\tools;`+shared+";"+strings.ToLower(builtin)+`\;D:\other`)
	if got := a.modulePath(); got != builtin+`;D:\tools;`+shared+`;D:\other` {
		t.Fatalf("inherited module path %q", got)
	}
}

func TestWindowsPowerShellFindsBuiltinModules(t *testing.T) {
	// The program launching PeerTTY may supply a path with no Windows
	// PowerShell modules. The child still needs its own standard commands.
	t.Setenv("PSModulePath", t.TempDir())
	a, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	a.Home = t.TempDir()
	client, _, _ := connectTest(t, a, "")
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	out, err := session.Output(`Write-Output (Get-Command Write-Output).ModuleName`)
	if err != nil || strings.TrimSpace(string(out)) != "Microsoft.PowerShell.Utility" {
		t.Fatalf("built-in module: got %q, %v", out, err)
	}
}

func TestWindowsPowerShellCommand(t *testing.T) {
	a, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, command, stdout, stderr string
		status                        int
	}{
		{"redirected console", `param($msg = '中文输出'); [Console]::Out.WriteLine($msg); [Console]::WriteLine([Console]::ReadLine()); [Console]::Error.WriteLine('错误输出'); exit 37`,
			"中文输出\r\n中文输入🌱\r\n", "错误输出\r\n", 37},
		{"pipeline", `[Console]::WriteLine('ready'); Write-Output '管道输出'`, "ready\r\n管道输出\r\n", "", 0},
		{"streams", `param($msg = '中文输出'); Write-Output $msg; [Console]::WriteLine([Console]::ReadLine()); [Console]::Error.WriteLine('错误输出'); exit 37`,
			"中文输出\r\n中文输入🌱\r\n", "错误输出\r\n", 37},
		{"native output", "cmd.exe /d /c echo 子进程", "子进程\r\n", "", 0},
		{"native failure", "cmd.exe /d /c exit 7", "", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Use the server's stdin pipe and separate output readers. A
			// standalone exec.Cmd would set up a different set of pipes.
			a.Home = t.TempDir()
			client, _, _ := connectTest(t, a, "")
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			session.Stdin = strings.NewReader("中文输入🌱\r\n")
			var stderr strings.Builder
			session.Stderr = &stderr
			out, err := session.Output(tc.command)
			status := 0
			if err != nil {
				var exit *ssh.ExitError
				if !errors.As(err, &exit) {
					t.Fatalf("SSH command: %v stdout=%q stderr=%q", err, out, stderr.String())
				}
				status = exit.ExitStatus()
			}
			if status != tc.status || string(out) != tc.stdout || stderr.String() != tc.stderr {
				t.Fatalf("exit=%d stdout=%q stderr=%q", status, out, stderr.String())
			}
		})
	}
}
