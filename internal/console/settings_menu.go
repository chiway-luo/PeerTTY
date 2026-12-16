package console

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"peertty/internal/transport"
)

// Edits apply to future operations. An active grant retains its signed
// deadline, sockets, and SSH endpoint.
func (t *Console) settings(ctx context.Context) error {
	for {
		stun := t.STUN
		if stun == "" || stun == "-" {
			stun = "none"
		}
		t.option("1", "STUN 服务  "+stun)
		t.option("2", "本机 SSH 端口  "+strconv.Itoa(t.SSHPort)+"（仅系统模式）")
		t.option("3", "默认授权时长  "+ttlLabel(t.TTL))
		copyState := "开启"
		if t.NoClipboard {
			copyState = "关闭"
		}
		t.option("4", "凭证自动复制  "+copyState)
		backend := "系统 OpenSSH"
		if t.builtinHost() {
			backend = "内置 SSH"
		}
		t.option("5", "切换 SSH 模式  当前使用"+backend)
		t.option("0", "返回主菜单")
		choice, err := t.prompt(ctx, "选择要修改的默认设置 > ")
		if err != nil {
			return err
		}
		switch choice {
		case "0", "b":
			return errBack
		case "1":
			input, err := t.checkedPrompt(ctx, "STUN 服务\nauto 使用默认服务，none 关闭，多个 stun:主机:端口 用英文逗号分隔。回车保留。 > ", checkSTUN)
			if err != nil {
				return err
			}
			if err = t.setConnectionDefaults(input, t.SSHPort, false); err != nil {
				return err
			}
		case "2":
			port, changed, err := t.selectSSHPort(ctx)
			if err != nil {
				return err
			}
			if err = t.setConnectionDefaults("", port, changed); err != nil {
				return err
			}
		case "3":
			input, err := t.checkedPrompt(ctx, "默认授权时长\n例如 30m、2h，范围 1 分钟至 24 小时。回车保留。 > ", func(s string) (string, error) {
				if s == "" {
					return "", nil
				}
				if _, ok := parseGrantDuration(s); !ok {
					return "", errors.New("请输入 1 分钟至 24 小时的时长，例如 30m 或 2h。")
				}
				return s, nil
			})
			if err != nil {
				return err
			}
			if input != "" {
				d, _ := parseGrantDuration(input)
				value := d.String()
				if err := saveSettings(t.KeyPath, persistedSettings{TTL: &value}); err != nil {
					return err
				}
				t.TTL = d
				t.notice("32", "✓", "已保存默认授权时长。已有授权的到期时间保持不变。")
			}
		case "4":
			if err := t.toggleClipboard(); err != nil {
				return err
			}
		case "5":
			mode := "builtin"
			if t.builtinHost() {
				mode = "system"
			}
			if err := saveSettings(t.KeyPath, persistedSettings{SSHMode: &mode}); err != nil {
				return err
			}
			t.SSHMode = mode
			t.notice("32", "✓", "已保存 SSH 模式，下一次配对生效。")
		default:
			// Scripts for the original form send a STUN value and then a
			// port. Preserve their atomic two-field update.
			if _, err := checkSTUN(choice); err != nil {
				if !t.terminalUI() {
					return err
				}
				if strings.Contains(choice, ":") {
					t.notice("33", "!", err.Error())
				} else {
					t.notice("33", "!", "请输入设置项编号或 0 返回。")
				}
				continue
			}
			port, changed, err := t.selectSSHPort(ctx)
			if err != nil {
				return err
			}
			return t.setConnectionDefaults(choice, port, changed)
		}
	}
}

func checkSTUN(input string) (string, error) {
	_, err := transport.STUNServers(input)
	return input, err
}

func (t *Console) setConnectionDefaults(input string, port int, portEntered bool) error {
	var changes persistedSettings
	if input != "" {
		if input == "-" {
			input = ""
		}
		changes.STUN = &input
	}
	if portEntered {
		changes.SSHPort = &port
		mode := "system"
		changes.SSHMode = &mode
	}
	if err := saveSettings(t.KeyPath, changes); err != nil {
		return err
	}
	if changes.STUN != nil {
		t.STUN, t.stunSource = input, "配置文件 "+settingsPath(t.KeyPath)
	}
	t.SSHPort = port
	if portEntered {
		t.SSHMode = "system"
		t.line("指定端口后使用系统 OpenSSH。可选 5 切换回内置 SSH。")
	}
	t.notice("32", "✓", "连接设置已应用。")
	if path := settingsPath(t.KeyPath); path != "" && changes != (persistedSettings{}) {
		t.line("本地配置 ", path)
	}
	return nil
}

func (t *Console) toggleClipboard() error {
	disabled := !t.NoClipboard
	if err := saveSettings(t.KeyPath, persistedSettings{NoClipboard: &disabled}); err != nil {
		return err
	}
	t.NoClipboard, t.autoCopy = disabled, t.interactive && !disabled
	if disabled {
		t.notice("32", "✓", "凭证自动复制已关闭。")
	} else {
		t.notice("32", "✓", "凭证自动复制已开启。")
	}
	return nil
}
