package builtinssh

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/charmbracelet/x/conpty"
	"golang.org/x/sys/windows"
)

// Elevated reports the effective token, not group membership. Unlike
// Token.IsElevated it distinguishes a failed query from a standard token.
func Elevated() (bool, error) {
	var flag, n uint32
	size := uint32(unsafe.Sizeof(flag))
	if err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenElevation,
		(*byte)(unsafe.Pointer(&flag)), size, &n); err != nil {
		return false, err
	}
	if n != size {
		return false, errors.New("无法确认当前窗口的管理员权限")
	}
	return flag != 0, nil
}

func account(u *user.User) (Account, error) {
	// An elevated interactive account is allowed. Do not turn a LocalSystem
	// service into an interactive SSH login.
	if u.Uid == "S-1-5-18" {
		return Account{}, errors.New("请使用自己的 Windows 账号启动内置 SSH")
	}
	if windows.NewLazySystemDLL("kernel32.dll").NewProc("CreatePseudoConsole").Find() != nil {
		return Account{}, errors.New("内置终端需要 Windows 10 1809 或更新版本，亦可使用 menu -ssh-mode system")
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return Account{}, err
	}
	shell := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(shell); err != nil {
		return Account{}, err
	}
	name := u.Username
	if _, local, ok := strings.Cut(name, `\`); ok {
		name = local
	}
	return Account{name, u.HomeDir, shell}, nil
}

func (a Account) shellArgs(command string) (string, []string) {
	args := []string{"-NoLogo", "-NoProfile"}
	if command != "" {
		// Windows PowerShell 5.1 otherwise uses the OEM code page for
		// redirected streams. Only change the child console, never the host.
		const utf8 = "[Console]::InputEncoding = [Console]::OutputEncoding = $OutputEncoding = [Text.UTF8Encoding]::new($false)"
		// Keep param() at the start of its script block. A block by itself
		// masks a failing last command, so propagate PowerShell's status.
		args = append(args, "-Command", utf8+"; & {\n"+command+"\nif (-not $?) { exit 1 }\n}")
	}
	return a.Shell, args
}

// Search the modules shipped with the selected Windows PowerShell first.
// Otherwise a command like Write-Output may search every module installed
// by the launcher before finding Microsoft.PowerShell.Utility.
func (a Account) modulePath() string {
	builtin := filepath.Join(filepath.Dir(a.Shell), "Modules")
	paths := []string{builtin}
	// Windows PowerShell inserts the shared directory before its own
	// modules if the shared directory is absent. Include it explicitly.
	var shared string
	if dir := os.Getenv("ProgramFiles"); dir != "" {
		shared = filepath.Join(dir, "WindowsPowerShell", "Modules")
	}
	for _, dir := range filepath.SplitList(os.Getenv("PSModulePath")) {
		if dir == "" || strings.EqualFold(filepath.Clean(dir), builtin) {
			continue
		}
		if strings.EqualFold(filepath.Clean(dir), shared) {
			shared = ""
		}
		paths = append(paths, dir)
	}
	if shared != "" {
		paths = append(paths, shared)
	}
	return strings.Join(paths, string(os.PathListSeparator))
}

func (a Account) environment() []string {
	env := []string{"PSModulePath=" + a.modulePath()}
	for _, k := range []string{"SystemRoot", "SystemDrive", "WINDIR", "ComSpec", "Path", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "USERNAME", "USERDOMAIN", "HOMEDRIVE", "HOMEPATH", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "APPDATA", "LOCALAPPDATA", "PUBLIC", "COMPUTERNAME", "PROCESSOR_ARCHITECTURE"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}
func configureCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}

func startTerminal(ctx context.Context, cmd *exec.Cmd, t terminal) (*runningTerminal, error) {
	pc, err := conpty.New(int(t.Cols), int(t.Rows), 0)
	if err != nil {
		return nil, err
	}
	// pc.Close flushes the console and closes its read handle in one call.
	// SSH may still be blocked on an earlier write when the child exits.
	self := windows.CurrentProcess()
	var read windows.Handle
	if err := windows.DuplicateHandle(self, windows.Handle(pc.OutPipeReadFd()), self, &read, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		pc.Close()
		return nil, err
	}
	output := os.NewFile(uintptr(read), "conpty-output")
	pid, handle, err := pc.Spawn(cmd.Path, cmd.Args, &syscall.ProcAttr{Dir: cmd.Dir, Env: cmd.Env})
	if err != nil {
		output.Close()
		pc.Close()
		return nil, err
	}
	defer windows.CloseHandle(windows.Handle(handle))
	proc, err := os.FindProcess(pid)
	if err != nil {
		_ = windows.TerminateProcess(windows.Handle(handle), 1)
		output.Close()
		pc.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = proc.Kill() })
	return &runningTerminal{master: pc, output: output, resize: func(d size) error { return pc.Resize(int(d.Cols), int(d.Rows)) },
		wait: func() (*os.ProcessState, error) { defer stop(); return proc.Wait() }}, nil
}
