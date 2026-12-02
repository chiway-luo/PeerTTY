package console

import (
	"context"
	"strconv"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"peertty/internal/grant"
)

const unconfirmedCopyHint = "终端未确认复制。输入 v 后回车可手动复制。"

func (t *Console) guideCopyStatus(ctx context.Context, kind string, ticket grant.Ticket, copyOn bool) string {
	if !copyOn {
		return ""
	}
	status, err := t.copyTicket(ctx, t.out, ticket)
	if err != nil {
		return "复制失败，可输入 v 查看" + kind + "全文。"
	}
	if status == terminalCopyRequest {
		return unconfirmedCopyHint
	}
	return status
}

func (v terminalView) compactGuide() bool { return v.height < 20 || v.width < 42 }

func (v terminalView) guideStep(n int, title string) string {
	return v.guideLine("", v.accent(strconv.Itoa(n)+". ")+v.bold(title))
}

// Wrap complete labels and secrets in terminal cells. Indents are outside the
// wrap so a continuation line starts in the same column as the first one.
func (v terminalView) guideLine(indent, value string) string {
	prefix := v.margin + indent
	wrapped := ansi.Wrap(value, max(1, v.width-len(indent)), "-")
	return prefix + strings.ReplaceAll(wrapped, "\n", "\n"+prefix) + "\n"
}

func (v terminalView) actionKey(label string) string {
	key, action, _ := strings.Cut(label, " ")
	return v.key(key) + " " + action
}

func (v terminalView) actionKeys(labels ...string) string {
	var rows strings.Builder
	var row string
	for _, label := range labels {
		button := v.actionKey(label)
		if row != "" && ansi.StringWidth(row+"  "+button) > v.width {
			rows.WriteString(v.guideLine("", row))
			row = ""
		}
		if row != "" {
			row += "  "
		}
		row += button
	}
	rows.WriteString(v.guideLine("", row))
	return rows.String()
}
