package console

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"peertty/internal/builtinssh"
	"peertty/internal/localssh"
)

var errNewWindow = errors.New("已转到管理员窗口")

func (t *Console) option(key, label string) {
	if t.terminalUI() {
		t.line(t.view().key(key), label)
		return
	}
	fmt.Fprintf(t.out, "  %s  %s\n", key, label)
}

func (t *Console) hostReady(ctx context.Context) (localssh.Check, error) {
	var state localssh.Check
	if t.builtinHost() {
		if err := ctx.Err(); err != nil {
			return state, err
		}
		account, err := builtinssh.Current()
		if err != nil {
			return state, err
		}
		elevated, err := builtinssh.Elevated()
		if err != nil {
			return state, fmt.Errorf("检查内置 SSH 权限失败: %w", err)
		}
		state = builtinCheck(account.Name, elevated)
		color, mark := sshIndicator(state)
		t.notice(color, mark, state.Message)
		return state, nil
	}
	err := t.checkSSH(ctx, true, func() localssh.Check {
		state = localssh.CheckHost(ctx, t.SSHPort)
		return state
	})
	return state, err
}

func builtinCheck(name string, elevated bool) localssh.Check {
	state := localssh.Check{Ready: true, ScopedOnly: true, Builtin: true, Elevated: elevated,
		Message: "内置 SSH 已就绪 · 仅允许当前账号 " + name,
		Detail:  "无需系统 SSH 或 22 端口。选 3 → 5 可切换系统模式。"}
	if elevated {
		state.Message = "管理员权限 · 内置 SSH 已就绪 · " + name
		state.Detail = "批准后对方可用管理员权限操作本机。"
	}
	return state
}

func sshIndicator(st localssh.Check) (string, string) {
	if st.Elevated {
		return "33", "!"
	}
	if st.Closed && st.Ready {
		return "33", "○"
	}
	if st.Ready {
		return "32", "✓"
	}
	return "33", "!"
}

func (t *Console) checkSSH(ctx context.Context, host bool, inspect func() localssh.Check) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if host {
			t.line("正在检查本机 SSH 服务端和端口", t.SSHPort, "…")
		} else {
			t.line("正在检查本机 SSH 客户端…")
		}
		st := inspect()
		if !st.Ready && st.Message == "" {
			st.Message = "本机 SSH 检查未通过。可重新检查或返回主菜单。"
		}
		color, mark := sshIndicator(st)
		t.notice(color, mark, st.Message)
		if st.Detail != "" {
			t.line(st.Detail)
		}
		if st.Ready {
			return nil
		}
		if st.Action != "" {
			t.option("1", st.Action)
		}
		t.option("2", "重新检查")
		if host {
			t.option("3", "修改本机 SSH 端口")
		}
		t.option("0", "返回主菜单")
		choice, err := t.prompt(ctx, "输入操作编号 > ")
		if err != nil {
			return err
		}
		switch choice {
		case "0":
			return errBack
		case "1":
			if st.StartAdmin != nil {
				t.line("正在打开管理员窗口，请留意 Windows 权限提示。")
				// Only menu settings travel to the new window. No invitation or
				// approval is created or carried across an elevation boundary.
				args := []string{"menu", "-key", t.KeyPath, "-stun", t.STUN, "-ttl", t.TTL.String(), "-ssh-port", strconv.Itoa(t.SSHPort)}
				if err := st.StartAdmin(args); err == nil {
					return errNewWindow
				} else {
					t.notice("33", "!", "未打开管理员窗口 · "+err.Error())
				}
			} else if st.Apply != nil {
				var path string
				if st.PackageExt != "" {
					name, err := t.prompt(ctx, "PeerTTY "+st.PackageExt+" 安装包路径（q 返回） > ")
					if err != nil {
						return err
					}
					if name == "" {
						continue
					}
					if path, err = userPath(name); err != nil {
						t.notice("33", "!", "无法读取安装包路径 · "+err.Error())
						continue
					}
				}
				t.line("正在执行", st.Action, "… 请留意系统权限提示。")
				if err := st.Apply(ctx, t.in, t.pageOut(), path); err != nil {
					t.notice("33", "!", "系统操作未完成 · "+err.Error())
				}
			} else {
				t.notice("33", "!", "请选择屏幕列出的操作。")
			}
		case "2":
		case "3":
			if host {
				port, _, err := t.selectSSHPort(ctx)
				if err != nil {
					return err
				}
				t.SSHPort = port
			} else {
				t.notice("33", "!", "请选择屏幕列出的操作。")
			}
		default:
			t.notice("33", "!", "请选择屏幕列出的操作。")
		}
	}
}
