// Package console implements the interactive device menu. Native OpenSSH owns
// the actual terminal, including authentication, interrupts and window sizing.
package console

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"peertty/internal/active"
	"peertty/internal/grant"
	"peertty/internal/transport"
)

type Settings struct {
	StateDir, KeyPath, STUN, SSHConfig string
	Version                            string
	SSHPort                            int
	TTL                                time.Duration
	NoClipboard                        bool
	stunSource                         string
	// Explicit* marks flags supplied on the command line so saved settings.json
	// defaults do not override them.
	ExplicitSTUN, ExplicitSSHPort, ExplicitTTL, ExplicitNoClipboard bool
}

type Console struct {
	Settings
	in              *os.File
	out             io.Writer
	pending         chan line
	lineEdit        *cookedLine
	editStatus      string
	pasteTTY        *os.File
	interactive     bool
	fullScreen      bool
	autoCopy        bool
	copyToClipboard func(context.Context, io.Writer, grant.Ticket) (string, error)
	section         string
	headingDrawn    bool
	activity        string
	grantClock      string
	frame           int
}

var errBack = errors.New("返回菜单")

func Run(ctx context.Context, opts Settings, in *os.File, out io.Writer) error {
	if opts.SSHPort < 1 || opts.SSHPort > 65535 || opts.TTL <= 0 || opts.TTL > grant.MaxTTL {
		return errors.New("SSH 端口或授权时长无效")
	}
	if _, err := transport.STUNServers(opts.STUN); err != nil {
		return err
	}
	if opts.KeyPath == "" {
		if opts.StateDir == "" {
			base, err := os.UserConfigDir()
			if err != nil {
				return err
			}
			opts.StateDir = filepath.Join(base, "PeerTTY")
		}
		if err := os.MkdirAll(opts.StateDir, 0700); err != nil {
			return err
		}
		opts.KeyPath = filepath.Join(opts.StateDir, "device.key")
	}
	path, err := filepath.Abs(opts.KeyPath)
	if err != nil {
		return err
	}
	opts.KeyPath = path
	if opts.SSHConfig != "" && opts.SSHConfig != "none" {
		opts.SSHConfig, err = userPath(opts.SSHConfig)
		if err != nil {
			return err
		}
	}
	if err := opts.loadDefaults(); err != nil {
		return err
	}
	t := &Console{Settings: opts, in: in, out: out}
	t.pasteTTY = pasteTerminal(in, out)
	t.interactive = terminalFile(in) && terminalFile(out)
	t.autoCopy = t.interactive && !opts.NoClipboard
	err = t.menu(ctx)
	if errors.Is(err, errNewWindow) {
		fmt.Fprintln(out, "已打开管理员窗口。请在新窗口选择“允许被控制”。")
		return nil
	}
	return err
}

type menuGrantActions struct {
	status  func(context.Context, string) (active.State, error)
	control func(context.Context, string) error
	panel   func(context.Context, active.State, bool, bool) error
	link    func(context.Context, active.State) error
	revoke  func(context.Context, string, string) error
}

func (t *Console) menu(ctx context.Context) error {
	return t.menuWithGrantActions(ctx, menuGrantActions{active.Status, t.control, t.controlPanel, t.linkSSH, active.Revoke})
}

func (t *Console) menuWithGrantActions(ctx context.Context, actions menuGrantActions) error {
	closeScreen := t.openScreen()
	defer closeScreen()
	defer t.finishEntry()
	page := homePage
	var reconnectID string
	for ctx.Err() == nil {
		choice, err := t.menuChoiceWith(ctx, page, actions.status)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		page = resultPage
		command, title := menuCommand(choice)
		selectedReconnect := reconnectID
		reconnectID = ""
		t.section = title
		switch command {
		case "/quit":
			return nil
		case "/connect":
			if s, e := actions.status(ctx, t.KeyPath); e == nil && s.Role == "control" {
				err = actions.panel(ctx, s, false, false)
			} else {
				err = actions.control(ctx, "")
			}
		case "/link":
			var s active.State
			if s, err = actions.status(ctx, t.KeyPath); err == nil {
				err = actions.link(ctx, s)
			}
			if err == nil && t.terminalUI() {
				page = homePage
			}
		case "/receipt":
			var s active.State
			if s, err = actions.status(ctx, t.KeyPath); err == nil {
				if s.Role == "control" {
					err = actions.panel(ctx, s, false, true)
				} else {
					err = errors.New("请在本次授权的控制端查看回执")
				}
			}
		case "/status":
			page = statusPage
		case "/revoke":
			if selectedReconnect == "" {
				err = EndGrant(ctx, t.KeyPath, t.pageOut())
			} else {
				err = actions.revoke(ctx, t.KeyPath, selectedReconnect)
				if err == nil {
					t.line("本次授权已撤销。")
				}
			}
		case "/host":
			err = t.host(ctx)
		case "/settings":
			err = t.settings(ctx)
		case "/doctor":
			err = t.Settings.networkCheck(ctx, t.pageOut(), false)
		case "/check":
			_, err = t.hostReady(ctx)
		case "/help":
			page = helpPage
		case "/clipboard":
			disabled := !t.NoClipboard
			if err = saveSettings(t.KeyPath, persistedSettings{NoClipboard: &disabled}); err != nil {
				break
			}
			t.NoClipboard, t.autoCopy = disabled, t.interactive && !disabled
			if !disabled {
				t.notice("32", "✓", "凭证自动复制已开启。")
			} else {
				t.notice("32", "✓", "凭证自动复制已关闭。")
			}
		case "", "b", "/back":
			if t.terminalUI() {
				page = homePage
			}
			continue
		default:
			if isTicketText(choice) || clipboardChoice(command) {
				t.section = connectAction.title
				err = actions.control(ctx, command)
			} else {
				t.section = "命令"
				t.notice("33", "!", "输入 /help 查看命令，或直接粘贴邀请。")
				continue
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if errors.Is(err, errNewWindow) {
			return err
		}
		var reconnect reconnectingGrant
		if errors.As(err, &reconnect) {
			reconnectID = reconnect.id
			page = statusPage
			continue
		}
		if errors.Is(err, errBack) {
			if t.terminalUI() {
				page = homePage
			}
			continue
		}
		if err != nil && ctx.Err() == nil {
			t.clearPage()
			t.notice("31", "!", "操作结束 · "+err.Error())
			if errors.Is(err, grant.ErrInUse) {
				fmt.Fprintln(t.out, "输入 /status 查看本机授权，/host 返回被控面板。旧版会话可在原被控窗口输入 q 撤销。")
			}
		}
	}
	return ctx.Err()
}

func (t *Console) settings(ctx context.Context) error {
	t.line("填完两项后，修改会保存为默认设置。")
	urls, _ := transport.STUNServers(t.STUN)
	prompt := "STUN 服务\n当前设置  " + serverList(urls) + "\n回车保留，auto 使用默认服务，none 关闭。自定义地址用英文逗号分隔。 > "
	v, err := t.checkedPrompt(ctx, prompt, func(input string) (string, error) {
		_, err := transport.STUNServers(input)
		return input, err
	})
	if err != nil {
		return err
	}
	newSTUN := t.STUN
	switch v {
	case "-":
		newSTUN = ""
	case "":
	default:
		newSTUN = v
	}
	port, entered, err := t.selectSSHPort(ctx)
	if err != nil {
		return err
	}
	var changes persistedSettings
	if v != "" {
		changes.STUN = &newSTUN
	}
	if entered {
		changes.SSHPort = &port
	}
	if err := saveSettings(t.KeyPath, changes); err != nil {
		return err
	}
	t.STUN, t.SSHPort = newSTUN, port
	if changes.STUN != nil {
		t.stunSource = "配置文件 " + settingsPath(t.KeyPath)
	}
	t.notice("32", "✓", "连接设置已应用。")
	if path := settingsPath(t.KeyPath); path != "" && changes != (persistedSettings{}) {
		t.line("本地配置 ", path)
	}
	return nil
}

func (t *Console) selectSSHPort(ctx context.Context) (int, bool, error) {
	for {
		v, err := t.prompt(ctx, fmt.Sprintf("本机 SSH 端口 [%d]\n回车保留当前端口 > ", t.SSHPort))
		if err != nil || v == "" {
			return t.SSHPort, false, err
		}
		port, err := strconv.Atoi(v)
		if err == nil && port >= 1 && port <= 65535 {
			return port, true, nil
		}
		t.notice("33", "!", "请输入 1–65535 的端口，或输入 q 返回。")
	}
}

func userPath(s string) (string, error) {
	if len(s) > 1 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == 39 && s[len(s)-1] == 39)) {
		s = s[1 : len(s)-1]
	}
	if strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		s = filepath.Join(home, s[2:])
	}
	return filepath.Abs(s)
}
