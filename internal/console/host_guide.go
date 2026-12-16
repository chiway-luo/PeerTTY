package console

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"peertty/internal/active"
	"peertty/internal/grant"
	"peertty/internal/transport"
)

func (t *Console) showHostGuide(ctx context.Context, st active.State, offer grant.Ticket, copyOn bool) {
	status := t.guideCopyStatus(ctx, "邀请", offer, copyOn)
	fmt.Fprint(t.pageOut(), t.view().hostGuide(st, status))
}

func (v terminalView) hostGuide(st active.State, copyStatus string) string {
	var b strings.Builder
	compact := v.compactGuide()
	indent, gap := "   ", "\n"
	if compact {
		indent, gap = "", ""
	}
	detail := func(value string) { b.WriteString(v.guideLine(indent, value)) }
	if v.linear {
		b.WriteString(v.guideLine("", v.bold("等待控制端回执")))
	}
	b.WriteString(v.guideStep(1, "将邀请私发给对方"))
	if copyStatus != "" {
		if !compact && strings.HasPrefix(copyStatus, "已复制") {
			copyStatus += "在与控制方的私聊中粘贴发送。"
		}
		detail(copyStatus)
	}
	if !compact {
		detail(v.actionKey("c 复制邀请") + "  " + v.actionKey("v 显示邀请全文"))
	} else if copyStatus == "" {
		detail("输入 c 复制邀请")
	}
	detail("授权有效至 " + st.Deadline.Local().Format("01-02 15:04"))
	if st.PairingCode != "" {
		// A v4 background grant may still be waiting when the menu is upgraded.
		detail("旧版授权，请单独传递一次性配对码")
		detail(v.accent(string(st.PairingCode)))
	}
	if st.Note != "" && !compact {
		detail("本次使用系统 SSH 认证 · 输入 d 查看原因")
	}
	b.WriteString(gap)
	if compact {
		b.WriteString(v.guideStep(2, "粘贴回执或输入回执文件路径"))
		detail(v.actionKey("p 读取剪贴板回执"))
		b.WriteString(v.composer("输入后按回车", v.actionKey("d 详情与快捷键")))
		return b.String()
	}
	b.WriteString(v.guideStep(2, "收到回执后，在下方粘贴"))
	detail(v.actionKey("p 读取剪贴板回执") + "  或输入回执文件路径")
	detail("批准前通过电话等可信渠道核对回执页的会话指纹。")
	footer := v.actionKey("d 文件与网络详情") + "  " + v.actionKey("b 返回菜单并保留授权") + "  " + v.actionKey("q 撤销本次授权")
	if ansi.StringWidth(footer) > v.width {
		footer = v.actionKey("d 详情与快捷键")
	}
	b.WriteString(v.composer("粘贴回执或输入命令后按回车", footer))
	return b.String()
}

func (t *Console) showHostDetails(st active.State, offer grant.Ticket) {
	v := t.view()
	t.line(v.bold("邀请文件与网络详情"))
	t.line("邀请文件 ", st.Exchange)
	t.line("邀请中的直连地址 ·", transport.CountCandidates(offer.Claims.SDP))
	if st.Note != "" {
		t.line("本次使用系统 SSH 认证 ·", st.Note)
	}
	fmt.Fprint(t.out, v.actionKeys("c 复制邀请", "v 显示邀请全文", "p 读取剪贴板回执", "b 返回菜单并保留授权", "q 撤销本次授权"))
	t.hostDetailsPrompt()
}

func (t *Console) hostDetailsPrompt() {
	v := t.view()
	fmt.Fprint(t.pageOut(), v.composer("回车返回配对步骤", "也可粘贴回执或输入快捷键后回车"))
}

func adminApproval(name string) string {
	return "管理员权限 · 账号 " + name + " 可执行命令及读写文件"
}

func (v terminalView) hostApproval(offer, answer grant.Ticket, elevated bool) string {
	var b strings.Builder
	compact := v.height < 23 || v.width < 58
	indent := "   "
	if compact {
		indent = ""
	}
	detail := func(s string) { b.WriteString(v.guideLine(indent, s)) }
	if v.linear {
		b.WriteString(v.guideLine("", "回执已核验 · 等待本机批准"))
	}
	if !compact {
		b.WriteString(v.guideStep(1, "核对请求控制的设备"))
	}
	detail("请核对控制方回执页上的指纹")
	if !compact {
		detail("请通过电话等可信渠道确认，指纹不符请撤销。")
	}
	if name := answer.Claims.DeviceName; validDeviceName(name) {
		detail("控制设备  " + name)
	}
	if fp := sessionFingerprint(answer.Claims.Issuer); fp != "" {
		detail("本次会话指纹  " + v.accent(fp))
	}
	if !compact {
		b.WriteString("\n" + v.guideStep(2, "确认本次授权范围"))
	}
	if offer.BuiltinSSH() && elevated {
		detail(v.ink("1;33", adminApproval(offer.Claims.SSHUser)))
	} else if offer.BuiltinSSH() {
		detail("内置 SSH · 账号 " + offer.Claims.SSHUser + " 可执行命令及读写文件")
	} else if len(answer.Claims.SSHLoginKey) > 0 {
		detail("批准后可直接登录账号 " + offer.Claims.SSHUser)
	} else if compact {
		detail(systemAccountScope)
	} else {
		detail(systemAccountScope + "，每次登录均需通过系统认证。")
	}
	if !elevated && (runtime.GOOS == "linux" || runtime.GOOS == "darwin") {
		detail("可按账号已有的 sudo 规则提权")
	}
	detail("授权期内可开多终端，关菜单仍有效")
	if !compact {
		b.WriteString("\n" + v.guideStep(3, "选择是否批准"))
	}
	b.WriteString(v.actionKeys("y 批准本次连接", "r 重选回执", "q 撤销本次授权"))
	b.WriteString(v.composer("输入快捷键后按回车", ""))
	return b.String()
}
