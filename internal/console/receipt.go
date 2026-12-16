package console

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"peertty/internal/active"
	"peertty/internal/grant"
	"peertty/internal/transport"
)

// Keep the keyboard local to this panel. OpenSSH takes the same descriptor on
// approval, so a pending menu read must never outlive the panel.
type receiptMenu struct {
	keys    receiptKeys
	review  bool
	subpage string // "d" or "v". Enter on either page returns to the steps.
}

func (m *receiptMenu) acceptsInput(t *Console) bool {
	return t.in != nil && (t.terminalUI() || m.review)
}

func (t *Console) showReceipt(ctx context.Context, menu *receiptMenu, st active.State, answer grant.Ticket, copyOn, text bool) error {
	menu.subpage = ""
	t.clearPage()
	if t.terminalUI() && menu.acceptsInput(t) {
		status := t.guideCopyStatus(ctx, "回执", answer, copyOn)
		fmt.Fprint(t.pageOut(), t.view().receiptGuide(st, answer, status, menu.review))
		return nil
	}

	// File and pipe callers exchange the path or the full signed text directly.
	t.line("回执中的直连地址 ·", transport.CountCandidates(answer.Claims.SDP))
	if !t.fullScreen {
		t.line("回执文件 ", st.Exchange)
	}
	if err := t.shareTicket(ctx, "回执", answer, copyOn, text); err != nil {
		return err
	}
	if t.fullScreen {
		t.line("回执文件 ", st.Exchange)
	}
	t.line("有效至   ", st.Deadline.Local().Format("01-02 15:04"))
	showSessionIdentity(t.pageOut(), "本机", answer.Claims.Issuer, answer.Claims.DeviceName)
	switch st.Phase {
	case "waiting":
		t.line("将回执发给被控方。")
	case "disconnected":
		t.line(reconnectNotice)
	case "ready":
		t.line("直连已建立。")
	}
	if menu.acceptsInput(t) {
		t.line("c 复制回执，v 显示全文，d 查看详情，b 返回。")
		fmt.Fprint(t.out, t.view().composer(receiptEnter(st), "输入快捷键后按回车"))
	} else if st.Phase == "waiting" {
		t.line(waitForApprovalAndRoute + "。")
	}
	return nil
}

func (t *Console) receiptAction(ctx context.Context, menu *receiptMenu, st active.State, answer grant.Ticket) (open bool, err error) {
	cmd, ok, err := menu.keys.poll(t.in)
	if !ok || err != nil {
		return false, err
	}
	cmd = strings.ToLower(cmd)
	switch cmd {
	case "b", "/back", "q":
		return false, errBack
	case "":
		if menu.subpage != "" {
			return false, t.showReceipt(ctx, menu, st, answer, false, false)
		}
		if st.Phase == "ready" {
			return true, nil
		}
		fallthrough
	case "c", "/copy":
		return false, t.showReceipt(ctx, menu, st, answer, true, false)
	case "v", "d":
		t.clearPage()
		menu.subpage = cmd
		if cmd == "v" {
			if err := t.shareTicket(ctx, "回执", answer, false, true); err != nil {
				return false, err
			}
			v := t.view()
			footer := v.actionKey("d 文件与网络详情") + "  " + v.actionKey(receiptBack(st))
			fmt.Fprint(t.pageOut(), v.composer("回车返回回执页", footer))
		} else {
			t.showReceiptDetails(st, answer)
		}
		return false, nil
	case "/link":
		if st.Phase == "ready" {
			return true, nil
		}
	}
	t.clearPage()
	v := t.view()
	menu.subpage = ""
	if cmd == "/link" {
		t.notice("33", "!", "直连建立后可打开 SSH 终端。")
	} else {
		t.notice("33", "!", "请输入页面列出的快捷键。")
	}
	fmt.Fprint(t.pageOut(), v.receiptGuide(st, answer, "", menu.review))
	return false, nil
}

func (t *Console) waitControl(ctx context.Context, st active.State, text bool) error {
	return t.controlPanel(ctx, st, text, false)
}

type receiptPanelServices struct {
	status func(context.Context, string) (active.State, error)
	link   func(context.Context, active.State) error
}

func (t *Console) controlPanel(ctx context.Context, st active.State, text, review bool) error {
	if st.OneShot {
		return active.ErrOneShot
	}
	tick := time.NewTicker(spinInterval)
	defer tick.Stop()
	return t.receiptPanel(ctx, st, text, review, tick.C, receiptPanelServices{active.Status, t.linkSSH})
}

func (t *Console) receiptPanel(ctx context.Context, st active.State, text, review bool, tick <-chan time.Time, services receiptPanelServices) error {
	t.section = "控制端回执"
	defer t.setActivity("")
	menu := receiptMenu{review: review}
	var answer *grant.Ticket
	var lastPhase string
	var ticks int
	for {
		panel := st.Exchange != "" && (st.Phase == "waiting" || menu.review && (st.Phase == "ready" || st.Phase == "disconnected"))
		if !menu.review && st.Phase == "ready" {
			t.setActivity("")
			t.clearPage()
			t.notice("32", "●", "直连已建立 · "+st.Route)
			if err := services.link(ctx, st); err != nil {
				return fmt.Errorf("SSH 连接结束: %w", err)
			}
			if t.terminalUI() {
				return errBack
			}
			t.line("控制会话已结束。授权期内可再次输入 /link。")
			return nil
		}
		if t.fullScreen {
			label, clock := waitLabel(st), grantClock(st)
			if st.Phase == "ready" {
				clock = strings.TrimSpace("已连接  " + clock)
			}
			t.setStatusRow(label, clock)
		}
		if st.Phase != lastPhase || panel && answer == nil {
			switch {
			case panel:
				first := answer == nil
				if first {
					value, err := grant.Read(st.Exchange)
					if err != nil {
						return err
					}
					answer = &value
				}
				// A status update must not change Enter on a details page into
				// an SSH login. The status row can change above the user's text.
				if menu.subpage == "" {
					if err := t.showReceipt(ctx, &menu, st, *answer, first && t.autoCopy, first && !t.autoCopy && (text || t.interactive)); err != nil {
						return err
					}
				} else if !t.fullScreen {
					t.line(phaseName(st) + " · 回车返回回执页")
				}
			case st.Phase == "disconnected":
				return reconnectingGrant{id: st.ID}
			case st.Phase == "offline":
				return fmt.Errorf("直连已断开，请重新配对 · %s", st.Note)
			default:
				t.clearPage()
				t.line(waitLabel(st) + "…")
			}
			lastPhase = st.Phase
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick:
		}
		t.advanceActivity()
		ticks++
		fresh := st
		if st.Phase == "gathering" || ticks%3 == 0 {
			var err error
			fresh, err = services.status(ctx, t.KeyPath)
			if err != nil {
				return err
			}
			if fresh.ID != st.ID {
				return errors.New("本次授权已结束")
			}
		}
		// In review mode a submitted command belongs to the page that named
		// it, even if approval arrived during this tick. An automatic handoff
		// leaves the keyboard untouched for SSH as soon as the route is ready.
		reviewUpdate := menu.review && (fresh.Phase == "ready" || fresh.Phase == "disconnected")
		if panel && (fresh.Phase == st.Phase || reviewUpdate) && menu.acceptsInput(t) {
			// A user may already have opened details before the 60 s
			// diagnostic. Never reprint the ticket or interrupt typed input.
			if fresh.Phase == "waiting" && fresh.Note != st.Note {
				st.Note = fresh.Note
				if menu.subpage == "d" && len(menu.keys.partial) == 0 {
					t.clearPage()
					t.showReceiptDetails(st, *answer)
				}
			}
			open, err := t.receiptAction(ctx, &menu, st, *answer)
			if err != nil {
				return err
			}
			if open {
				menu.review = false
			}
		}
		st = fresh
	}
}
