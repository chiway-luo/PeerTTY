//go:build !windows

package console

import "context"

func nativeWriteClipboard(ctx context.Context, text string) (bool, error) {
	return startLinuxClipboard(ctx, text)
}
func nativeReadClipboard() (string, bool, error) { return "", false, nil }
func windowsPowerShellPath() string              { return "" }
