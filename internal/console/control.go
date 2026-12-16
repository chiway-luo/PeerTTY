package console

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"peertty/internal/active"
	"peertty/internal/bridge"
	"peertty/internal/filelock"
	"peertty/internal/grant"
	"peertty/internal/localssh"
	"peertty/internal/session"
)

const proxyEnv = "PEERTTY_CONSOLE_PROXY"
const programEnv = "PEERTTY_CONSOLE_PROGRAM"

type handoff struct {
	Key, Peer, Offer, Answer, STUN string
	Text, Copy, Interactive        bool
}

// RunProxy is OpenSSH's child. It owns the role lease until its stream closes.
func RunProxy(ctx context.Context, end bridge.Endpoint, log io.Writer) error {
	var h handoff
	if err := json.Unmarshal([]byte(os.Getenv(proxyEnv)), &h); err != nil {
		return errors.New("请从 PeerTTY 终端菜单发起连接")
	}
	if !filepath.IsAbs(h.Key) || !filepath.IsAbs(h.Offer) || !filepath.IsAbs(h.Answer) || !grant.ValidFingerprint(h.Peer) {
		return errors.New("无效的本地连接参数")
	}
	worker, err := filelock.Try(h.workerPath())
	if err != nil {
		return err
	}
	defer worker.Close()
	if busy, err := held(h.Offer); err != nil || !busy {
		return errors.New("发起连接的终端已关闭")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	connected := make(chan struct{})
	go h.watchMenu(ctx, cancel, connected)
	foreground, err := active.ReserveForeground(h.Key, "control")
	if err != nil {
		return err
	}
	defer foreground.Close()
	offer, err := grant.Read(h.Offer)
	if err != nil {
		return err
	}
	var code grant.PairingCode
	if offer.RequiresPairingCode() {
		codePath := h.Offer + ".pair"
		code, err = grant.ReadPairingCode(codePath)
		if err != nil {
			return err
		}
		if err = os.Remove(codePath); err != nil {
			return err
		}
	}
	var key ed25519.PrivateKey
	if offer.Pinned() {
		key, err = grant.LoadIdentity(h.Key)
		if err != nil {
			return err
		}
	}
	panel := &Console{out: log, autoCopy: h.Copy, section: "控制端回执"}
	if h.Interactive && terminalFile(log) {
		if keyboard, err := os.Open(terminalInputPath); err == nil {
			defer keyboard.Close()
			panel.in, panel.interactive = keyboard, true
		}
	}
	st := active.State{Role: "control", Phase: "gathering", Deadline: offer.Deadline(), Exchange: h.Answer}
	cfg := session.Config{Key: key, Peer: h.Peer, STUN: h.STUN, Profile: h.Key, PairingCode: code, Foreground: foreground}
	return panel.singleUseReceipt(ctx, st, h.Text, func(ctx context.Context, publish func(grant.Ticket) error, ready func(string)) error {
		return session.RunControl(ctx, cfg, offer, end, publish, func(route string) {
			close(connected)
			ready(route)
		})
	})
}
func proxyCommand(exe, platform, command string) string {
	if platform == "windows" {
		// Windows filenames cannot contain quotes. OpenSSH expands percent tokens.
		return `ProxyCommand="` + strings.ReplaceAll(exe, "%", "%%") + `" ` + command
	}
	// Expansion by the shell happens inside double quotes; no path becomes shell syntax.
	return `ProxyCommand="$PEERTTY_CONSOLE_PROGRAM" ` + command
}

type controllerServices struct {
	check  func() localssh.Check
	status func(context.Context, string) (active.State, error)
	start  func(context.Context, active.Options) (active.State, error)
}

func (t *Console) control(ctx context.Context, invitation string) error {
	return t.controlWith(ctx, invitation, controllerServices{localssh.CheckClient, active.Status, active.Start})
}

func (t *Console) controlWith(ctx context.Context, invitation string, services controllerServices) (result error) {
	if !t.terminalUI() {
		fmt.Fprintln(t.out, "控制设备 · 输入 q 返回")
	}
	offer, text, err := t.readInvitation(ctx, invitation, services.status)
	if errors.Is(err, errInvitationLink) {
		st, err := services.status(ctx, t.KeyPath)
		if err != nil {
			return err
		}
		if err := t.linkSSH(ctx, st); err != nil {
			return err
		}
		return errBack
	}
	if err != nil {
		return err
	}
	peer := offer.Sender()
	if offer.Pinned() {
		var profile ed25519.PrivateKey
		profile, err = grant.LoadIdentity(t.KeyPath)
		if err == nil {
			err = offer.VerifyOffer(peer, grant.Fingerprint(profile.Public().(ed25519.PublicKey)), time.Now())
		}
	} else {
		err = offer.VerifyOpenOffer(time.Now())
	}
	if err != nil {
		return fmt.Errorf("邀请校验失败，请对方重新发送本次邀请 · %w", err)
	}
	if st, statusErr := services.status(ctx, t.KeyPath); statusErr == nil {
		if st.OneShot {
			return active.ErrOneShot
		}
		if st.Role == "control" && st.Exchange != "" {
			answer, err := grant.Read(st.Exchange)
			if err != nil {
				return err
			}
			if answer.VerifyAnswer(offer, time.Now()) == nil {
				return t.controlPanel(ctx, st, text, st.Phase != "waiting")
			}
		}
		return grant.ErrInUse
	} else if !errors.Is(statusErr, active.ErrInactive) {
		return statusErr
	}
	var code grant.PairingCode
	if offer.RequiresPairingCode() {
		code, err = t.askPairingCode(ctx, offer)
		if err != nil {
			return err
		}
	}
	t.notice("32", "✓", fmt.Sprintf("邀请签名已核验，有效至 %s。", offer.Deadline().Local().Format("15:04:05")))
	showSessionIdentity(t.out, "被控设备", offer.Claims.Issuer, offer.Claims.DeviceName)
	user, scoped, err := t.askLoginUser(ctx, offer)
	if err != nil {
		return err
	}
	builtin := scoped && offer.Reusable() && t.builtinHost() && t.SSHConfig == ""
	if !builtin {
		if err := t.checkSSH(ctx, false, services.check); err != nil {
			return err
		}
	}
	var identity string
	if !scoped {
		identity, err = t.checkedPrompt(ctx, "SSH 登录私钥路径\n回车使用系统 SSH 默认认证 > ", loginIdentityPath)
		if err != nil {
			return err
		}
	}
	if offer.Reusable() {
		st, err := services.start(ctx, active.Options{Role: "control", Key: t.KeyPath, STUN: t.STUN, User: user, Identity: identity, SSHConfig: t.SSHConfig, Offer: offer, Scoped: scoped, PairingCode: code, Builtin: builtin})
		if err != nil {
			return err
		}
		return t.waitControl(ctx, st, text)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "peertty-control-*")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(dir)) }()
	h := handoff{Key: t.KeyPath, Peer: peer, Offer: filepath.Join(dir, "received.offer"), Answer: filepath.Join(dir, "session.answer"), STUN: t.STUN, Text: text, Copy: t.autoCopy, Interactive: t.interactive}
	if err = offer.WriteNew(h.Offer); err != nil {
		return err
	}
	if offer.RequiresPairingCode() {
		if err = os.WriteFile(h.Offer+".pair", []byte(code), 0600); err != nil {
			return err
		}
	}
	alias := "peertty-" + strings.TrimPrefix(peer, "sha256:")
	args := sshArgs(exe, "_menu-proxy", active.State{Alias: alias, Identity: identity, User: user, SSHConfig: t.SSHConfig}, RemoteCommand{})
	data, err := json.Marshal(h)
	if err != nil {
		return err
	}
	ssh, err := localssh.ClientPath()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, ssh, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = t.in, t.out, t.out
	cmd.Env = append(os.Environ(), programEnv+"="+exe, proxyEnv+"="+string(data))
	restore, err := keepSSHInput(t.in)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, restore()) }()
	t.line("回执生成后发给被控方。对方批准后进入 SSH 终端，输入 exit 返回菜单。")
	if err = t.nativeSSH(func() error { return h.runSSH(cmd) }); err != nil {
		return fmt.Errorf("SSH 连接结束: %w", err)
	}
	if t.terminalUI() {
		return errBack
	}
	fmt.Fprintln(t.out, "控制会话已结束。")
	return nil
}

var errInvitationLink = errors.New("从邀请页打开当前授权")

const waitingForInvitation = "等待邀请 · 本机暂无授权"

// Another window may establish a grant while this window is waiting for an
// invitation. Keep the same line reader and reserve the top row before the
// first keystroke. Never reinterpret a partial paste as a menu command.
func (t *Console) invitationField(ctx context.Context, status func(context.Context, string) (active.State, error)) (string, error) {
	const field = "邀请文件路径或整段邀请文本\n粘贴被控方发来的邀请，或输入 p 从剪贴板读取 > "
	if !t.fullScreen {
		return t.prompt(ctx, field)
	}
	t.setStatusRow("", waitingForInvitation)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	refresh := func() {
		st, err := status(ctx, t.KeyPath)
		switch {
		case errors.Is(err, active.ErrInactive):
			t.setStatusRow("", waitingForInvitation)
		case err != nil:
			t.setStatusRow("", "暂时无法读取授权 · 回车返回主菜单")
		case st.Role == "control" && st.Phase == "ready" && !st.OneShot:
			t.setStatusRow("", "已连接 · /link 打开 SSH 终端")
		default:
			t.setStatusRow("", phaseName(st)+" · 回车查看当前授权")
		}
	}
	prompt := t.view().fieldPrompt(field, "输入后按回车   留空或 q 返回主菜单")
	value, err := t.askRefreshing(ctx, prompt, ticker.C, refresh)
	if err == nil {
		switch value {
		case "q", "Q", "":
			return "", errBack
		case "/link":
			return "", errInvitationLink
		}
	}
	return value, err
}

func (t *Console) readInvitation(ctx context.Context, input string, status func(context.Context, string) (active.State, error)) (grant.Ticket, bool, error) {
	defer t.setActivity("")
	for {
		if input == "" {
			var err error
			input, err = t.invitationField(ctx, status)
			if err != nil {
				return grant.Ticket{}, false, err
			}
		}
		value, err := ticketInput(ctx, input)
		text := isTicketText(value)
		var offer grant.Ticket
		if err == nil {
			offer, err = readTicket(value)
			if err == nil && offer.Claims.Kind == "answer" {
				err = errors.New("收到的是控制端回执，请粘贴被控端发来的邀请")
			}
			if err == nil && text {
				t.line("已收到邀请文本。")
			}
		}
		if err == nil || !t.terminalUI() {
			return offer, text, err
		}
		t.setStatusRow("", waitingForInvitation)
		t.notice("33", "!", "无法读取邀请 · "+err.Error())
		input = ""
	}
}

func (t *Console) askLoginUser(ctx context.Context, offer grant.Ticket) (string, bool, error) {
	suggested := offer.Claims.SSHUser
	if offer.BuiltinSSH() {
		if suggested == "" || len(suggested) > 256 || strings.HasPrefix(suggested, "-") || strings.ContainsFunc(suggested, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return "", false, errors.New("邀请中的内置 SSH 账号无效")
		}
		_, err := t.checkedPrompt(ctx, "远端 SSH 用户名\n内置 SSH 仅限本次授权账号 "+suggested+"，回车继续。 > ", func(input string) (string, error) {
			if input != "" && input != suggested {
				return "", errors.New("仅可使用邀请中的账号。其他账号请被控方切换系统 SSH 后重新邀请。")
			}
			return input, nil
		})
		return suggested, true, err
	}
	if !validSSHUser(suggested) {
		suggested = ""
	}
	scoped := len(offer.Claims.SSHHostKey) > 0 && suggested != ""
	parse := func(input string) (string, error) {
		if input == "" && suggested != "" {
			return "", nil
		}
		if !validSSHUser(input) {
			return "", errors.New("请输入有效的 SSH 用户名")
		}
		return input, nil
	}
	hint := "输入被控设备上的登录账号"
	if scoped {
		hint = "回车使用本次授权登录 " + suggested + "，输入 /ssh 可改用已有的 SSH 凭据。"
	} else if suggested != "" {
		hint = "回车使用邀请中的账号 " + suggested + "，或输入其他账号。"
	}
	user, err := t.checkedPrompt(ctx, "远端 SSH 用户名\n"+hint+" > ", parse)
	if err != nil {
		return "", false, err
	}
	if user == "/ssh" {
		scoped = false
		hint = "输入已有 SSH 凭据对应的账号"
		if suggested != "" {
			hint += "，回车使用 " + suggested
		}
		user, err = t.checkedPrompt(ctx, "远端 SSH 账号\n"+hint+" > ", parse)
		if err != nil {
			return "", false, err
		}
	}
	if user == "" {
		user = suggested
	}
	return user, scoped && user == suggested, nil
}

func loginIdentityPath(input string) (string, error) {
	if input == "" {
		return "", nil
	}
	path, err := userPath(input)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("登录私钥应为普通文件")
	}
	return path, nil
}

func (t *Console) askPairingCode(ctx context.Context, offer grant.Ticket) (grant.PairingCode, error) {
	entry, stop := context.WithDeadline(ctx, offer.Deadline())
	defer stop()
	for {
		input, err := t.prompt(entry, "旧版邀请需要一次性配对码\n输入被控方通过电话等可信渠道单独提供的一次性配对码 > ")
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if entry.Err() != nil || !time.Now().Before(offer.Deadline()) {
			return "", errors.New("邀请已到期，请被控方重新发起授权")
		}
		if err != nil {
			return "", err
		}
		code, err := grant.ParsePairingCode(input)
		if err == nil {
			err = code.VerifyProof(offer)
		}
		if err == nil {
			return code, nil
		}
		t.notice("33", "!", err.Error()+"。请重新输入配对码，或输入 q 返回。")
	}
}

func validSSHUser(name string) bool {
	return name != "" && len(name) <= 256 && !strings.HasPrefix(name, "-") &&
		!strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) })
}
