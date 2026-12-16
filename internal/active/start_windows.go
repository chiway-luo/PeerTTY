package active

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
	"peertty/internal/localssh"
)

// This worker is dedicated to one grant. Its non-inheritable job handle is
// kept until process exit, including abnormal termination of the worker.
func guardBuiltinHost() error {
	_, err := localssh.OwnProcessTree()
	return err
}

func detach(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS, HideWindow: true}
}
