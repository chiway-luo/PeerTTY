package console

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"peertty/internal/active"
	"peertty/internal/grant"
	"peertty/internal/transport"
)

func receiptEnter(st active.State) string {
	if st.Phase == "ready" {
		return "已连接 · 回车打开 SSH 终端"
	}
	return "回车复制回执"
}

func receiptBack(st active.State) string {
	if st.OneShot {
		return "b 取消本次连接"
	}
	return "b 返回菜单并保留授权"
}

func (v terminalView) receiptGuide(st active.State, answer grant.Ticket, copyStatus string, review bool) string {
	var b strings.Builder
	compact := v.compactGuide()
	indent, gap := "   ", "\n"
	if compact {
		indent, gap = "", ""
	}
	line := func(value string) { b.WriteString(v.guideLine(indent, value)) }
	waiting := st.Phase == "waiting"
	if waiting {
		b.WriteString(v.guideStep(1, "将回执私发给被控方"))
	} else if st.Phase == "disconnected" {
		b.WriteString(v.guideLine("", v.bold(reconnectNotice)))
		line("直连恢复后可打开 SSH 终端。")
	} else {
		b.WriteString(v.guideLine("", v.bold("直连已建立")))
		if st.Route != "" && !compact {
			line("直连路径  " + st.Route)
		}
	}
	if copyStatus != "" {
		if !compact && waiting && strings.HasPrefix(copyStatus, "已复制") {
			copyStatus += "在收到邀请的私聊中粘贴发送。"
		}
		line(copyStatus)
	}
	line(v.actionKey("c 复制回执") + "  " + v.actionKey("v 显示全文"))
	b.WriteString(gap)
	if waiting {
		b.WriteString(v.guideStep(2, "与被控方核对本次会话指纹"))
		if !compact {
			line("请对方粘贴回执，通过电话核对两端显示的指纹。")
		}
	} else {
		b.WriteString(v.guideLine("", v.bold("本次会话指纹")))
	}
	fingerprint := v.accent(sessionFingerprint(answer.Claims.Issuer))
	if name := answer.Claims.DeviceName; validDeviceName(name) && !compact {
		line("本机  " + ansi.Truncate(name, v.width-len(indent)-6, "…"))
	}
	if fingerprint != "" {
		line(fingerprint)
	}
	if waiting {
		b.WriteString(gap)
		if compact {
			next := "批准并直连后自动登录 SSH"
			if review {
				next = "直连后按回车登录 SSH"
			}
			b.WriteString(v.guideStep(3, next))
		} else {
			b.WriteString(v.guideStep(3, "被控方批准后，等待直连"))
			if review {
				line("直连建立后，按回车打开 SSH 终端。")
			} else {
				line("直连建立后，本窗口自动登录 SSH。")
			}
		}
	}
	if !compact && !st.Deadline.IsZero() {
		line("授权有效至 " + st.Deadline.Local().Format("01-02 15:04"))
	}
	footer := v.actionKey("d 文件与网络详情") + "  " + v.actionKey(receiptBack(st))
	if ansi.StringWidth(footer) > v.width || compact {
		back := "b 返回"
		if st.OneShot {
			back = "b 取消连接"
		}
		footer = v.actionKey("d 详情") + "  " + v.actionKey(back)
	}
	prompt := receiptEnter(st) + " · 输入快捷键后按回车"
	if ansi.StringWidth(prompt)+4 > v.width {
		prompt = "回车复制 · 快捷键后按回车"
		if st.Phase == "ready" {
			prompt = "回车登录 SSH · 快捷键后按回车"
		}
	}
	b.WriteString(v.composer(prompt, footer))
	return b.String()
}

func (t *Console) showReceiptDetails(st active.State, answer grant.Ticket) {
	v := t.view()
	t.line(v.bold("回执文件与网络详情"))
	t.line("回执文件 ", st.Exchange)
	t.line("回执中的直连地址 ·", transport.CountCandidates(answer.Claims.SDP))
	t.line("授权有效至 ", st.Deadline.Local().Format("01-02 15:04"))
	showSessionIdentity(t.pageOut(), "本机", answer.Claims.Issuer, answer.Claims.DeviceName)
	if st.Route != "" {
		t.line("直连路径 ", st.Route)
	}
	if st.Phase == "waiting" && st.Note != "" {
		t.line(st.Note)
	}
	fmt.Fprint(t.out, v.actionKeys("c 复制回执", "v 显示全文"))
	fmt.Fprint(t.pageOut(), v.composer("回车返回回执页", v.actionKey(receiptBack(st))))
}
