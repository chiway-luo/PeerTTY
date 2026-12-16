//go:build darwin || linux

package builtinssh

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// Elevated reports whether the built-in host grants Windows administrator access.
func Elevated() (bool, error) { return false, nil }

func account(u *user.User) (Account, error) {
	if os.Geteuid() == 0 || os.Geteuid() != os.Getuid() || os.Getegid() != os.Getgid() {
		return Account{}, errors.New("请用普通用户启动内置 SSH，系统账号登录请使用 menu -ssh-mode system")
	}
	shell := os.Getenv("SHELL")
	if !filepath.IsAbs(shell) {
		shell = "/bin/bash"
		if runtime.GOOS == "darwin" {
			shell = "/bin/zsh"
		}
		if unix.Access(shell, unix.X_OK) != nil {
			shell = "/bin/sh"
		}
	}
	if err := unix.Access(shell, unix.X_OK); err != nil {
		return Account{}, errors.New("当前账号的 shell 不可用")
	}
	return Account{u.Username, u.HomeDir, shell}, nil
}

func (a Account) shellArgs(command string) (string, []string) {
	if command == "" {
		return a.Shell, []string{"-l"}
	}
	return a.Shell, []string{"-c", command}
}

func (a Account) environment() []string {
	// Do not pass the host menu's tokens, SSH agent or startup hooks through.
	path := "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"
	if runtime.GOOS == "darwin" {
		path = "/opt/homebrew/bin:/opt/homebrew/sbin:" + path
	}
	env := []string{"HOME=" + a.Home, "SHELL=" + a.Shell, "USER=" + a.Name, "LOGNAME=" + a.Name,
		"PATH=" + path}
	for _, k := range []string{"LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func configureCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error {
		err := unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
		if err == unix.ESRCH {
			return os.ErrProcessDone
		}
		return err
	}
}

// pty uses Fd for its ioctls, putting the master in blocking mode. A
// blocking read can survive Close while a descendant holds the slave.
// Take ownership via a nonblocking duplicate so Go can interrupt reads
// and writes on timeout or revocation, including after a later resize.
func pollableMaster(master *os.File) (*os.File, error) {
	defer master.Close()
	fd, err := unix.FcntlInt(master.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), master.Name())
	if err := f.SetReadDeadline(time.Time{}); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func startTerminal(_ context.Context, cmd *exec.Cmd, t terminal) (*runningTerminal, error) {
	configureCommand(cmd)
	cmd.Env = append(cmd.Env, "TERM="+t.Type)
	master, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(t.Cols), Rows: uint16(t.Rows)})
	if err != nil {
		return nil, err
	}
	master, err = pollableMaster(master)
	if err != nil {
		_ = cmd.Cancel()
		_ = cmd.Wait()
		return nil, err
	}
	return &runningTerminal{master: master, resize: func(d size) error {
		return pty.Setsize(master, &pty.Winsize{Cols: uint16(d.Cols), Rows: uint16(d.Rows)})
	}, wait: func() (*os.ProcessState, error) { err := cmd.Wait(); return cmd.ProcessState, err }}, nil
}
