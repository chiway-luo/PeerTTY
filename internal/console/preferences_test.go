package console

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"peertty/internal/localssh"
)

func TestMenuPreferencesPersistIndependentlyAcrossStarts(t *testing.T) {
	dir := t.TempDir()
	opts := Settings{StateDir: dir, SSHPort: 22, STUN: "auto", TTL: time.Hour}
	first, out := sshMenuInput(t, "3\n1\nnone\n2\n2222\n3\n75m\n4\n0\n0\n")
	if err := Run(t.Context(), opts, first, out); err != nil {
		t.Fatal(err)
	}
	second, next := sshMenuInput(t, "3\n0\n0\n")
	if err := Run(t.Context(), opts, second, next); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"3 设置", "STUN 服务  none", "本机 SSH 端口  2222", "默认授权时长  1h15m0s", "凭证自动复制  关闭"} {
		if !strings.Contains(next.String(), text) {
			t.Fatalf("missing %q on a fresh launch: %s", text, next)
		}
	}
	opts.SSHPort, opts.ExplicitSSHPort = 4400, true
	in, overridden := sshMenuInput(t, "3\n3\n30m\n0\n0\n")
	if err := Run(t.Context(), opts, in, overridden); err != nil {
		t.Fatal(err)
	}
	saved := Settings{KeyPath: filepath.Join(dir, "device.key")}
	applySavedSettings(&saved)
	if saved.SSHPort != 2222 || saved.TTL != 30*time.Minute || !saved.NoClipboard || saved.STUN != "none" {
		t.Fatalf("unrelated settings or a CLI override were saved: %+v", saved)
	}
}

func TestMissingSSHShowsFeedbackBeforeChecksAndSystemActions(t *testing.T) {
	for _, role := range []string{"客户端", "服务端"} {
		t.Run(role, func(t *testing.T) {
			in, out := sshMenuInput(t, "1\n0\n")
			c := &Console{in: in, out: out, fullScreen: true, section: "本机 SSH", Settings: Settings{SSHPort: 22}}
			page := func() string { pages := strings.Split(out.String(), erasePage); return pages[len(pages)-1] }
			attempts := 0
			err := c.checkSSH(t.Context(), role == "服务端", func() localssh.Check {
				if !strings.Contains(page(), "正在检查本机 SSH "+role) {
					t.Fatal("blank screen during check", page())
				}
				return localssh.Check{Message: "本机缺少 OpenSSH " + role, Action: "使用 Windows 安装 OpenSSH " + role,
					Apply: func(context.Context, *os.File, io.Writer, string) error {
						attempts++
						if !strings.Contains(page(), "正在执行 使用 Windows 安装 OpenSSH") {
							t.Fatal("blank screen while waiting for installer", page())
						}
						return errors.New("用户取消安装")
					}}
			})
			if !errors.Is(err, errBack) || attempts != 1 {
				t.Fatalf("actions=%d, err=%v", attempts, err)
			}
			for _, want := range []string{"本机缺少 OpenSSH " + role, "重新检查", "返回主菜单", "用户取消安装"} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("missing %q", want)
				}
			}
		})
	}
}
