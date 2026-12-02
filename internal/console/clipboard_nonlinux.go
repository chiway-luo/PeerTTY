//go:build !linux

package console

import (
	"context"
	"errors"
	"io"
)

func startLinuxClipboard(context.Context, string) (bool, error) { return false, nil }

func ServeClipboardOwner(context.Context, io.Reader, io.Writer) error {
	return errors.New("此平台无需 Linux 剪贴板进程")
}
