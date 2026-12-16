package console

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"peertty/internal/active"
	"peertty/internal/grant"
)

func TestReceiptGuideNavigation(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	answer := grant.Ticket{Claims: grant.Claims{Kind: "answer", Issuer: make(ed25519.PublicKey, ed25519.PublicKeySize), DeviceName: "Fixture Mac"}}
	path := filepath.Join(t.TempDir(), "session.answer")
	if err := answer.WriteNew(path); err != nil {
		t.Fatal(err)
	}
	in, out := sshMenuInput(t, "d\n\nv\n\nb\nfirst SSH input\n")
	c := Console{in: in, out: out, fullScreen: true}
	st := active.State{ID: "selected", Role: "control", Phase: "waiting", Exchange: path, Deadline: time.Now().Add(time.Hour)}
	err := c.receiptPanel(t.Context(), st, true, true, reconnectTicks(5), receiptPanelServices{
		status: func(_ context.Context, _ string) (active.State, error) { return st, nil },
	})
	if !errors.Is(err, errBack) {
		t.Fatal(err)
	}
	pages := strings.Split(out.String(), erasePage)[1:]
	if len(pages) != 5 {
		t.Fatalf("expected steps, details, steps, text, steps; got %d pages", len(pages))
	}
	fp := grant.ShortFingerprint(grant.Fingerprint(answer.Claims.Issuer))
	for _, i := range []int{0, 2, 4} {
		page := ansi.Strip(pages[i])
		for _, label := range []string{"1. ", "私发", "2. ", "会话指纹", fp, "3. ", "回车", "[c]", "[v]", "[d]", "[b]"} {
			if !strings.Contains(page, label) {
				t.Fatalf("guide lacks %q on page %d: %s", label, i, page)
			}
		}
		if strings.Contains(page, path) || strings.Contains(page, "直连地址") || strings.Contains(page, ticketBegin) {
			t.Fatal("diagnostics or ticket text displaced the pairing steps")
		}
	}
	if !strings.Contains(pages[1], path) || !strings.Contains(pages[1], "直连地址") || strings.Count(out.String(), ticketBegin) != 1 {
		t.Fatal("details or explicit receipt text missing")
	}
	start := strings.Index(pages[3], ticketBegin)
	end := strings.Index(pages[3], ticketEnd)
	if start < 0 || end <= start {
		t.Fatal("no complete receipt on text page")
	}
	if decoded, err := readTicket(pages[3][start : end+len(ticketEnd)]); err != nil || decoded.Claims.DeviceName != answer.Claims.DeviceName {
		t.Fatal("displayed receipt did not round trip", err)
	}
	if got, _ := readLine(in); got != "first SSH input" {
		t.Fatalf("next input consumed: %q", got)
	}
}

func TestSlowReceiptShowsNetworkDetailWithoutAssumingApproval(t *testing.T) {
	state := active.State{Role: "control", Phase: "waiting", Note: "测试网络详情"}
	_, out := sshMenuInput(t, "")
	c := Console{out: out}
	c.showReceiptDetails(state, grant.Ticket{})
	if !strings.Contains(waitLabel(state), "按 d") || !strings.Contains(out.String(), state.Note) {
		t.Fatalf("waiting panel hid the network diagnosis: %q %q", waitLabel(state), out.String())
	}
	state.Note = ""
	if waitLabel(state) != waitForApprovalAndRoute {
		t.Fatal("ordinary approval guidance displaced")
	}
}

func TestLateDiagnosisRefreshesOnlyTheOpenDetailsPage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.answer")
	if err := (grant.Ticket{}).WriteNew(path); err != nil {
		t.Fatal(err)
	}
	for _, page := range []string{"d", "v"} {
		t.Run(page, func(t *testing.T) {
			in, out := sshMenuInput(t, "d\n"+page+"\nb\nnext input\n")
			c := Console{in: in, out: out, fullScreen: true}
			st := active.State{ID: "current", Role: "control", Phase: "waiting", Exchange: path}
			const note = "已验证探测，来源显示为 STUN 服务器"
			err := c.receiptPanel(t.Context(), st, false, true, reconnectTicks(3), receiptPanelServices{
				status: func(context.Context, string) (active.State, error) {
					st.Note = note
					return st, nil
				},
			})
			if !errors.Is(err, errBack) || strings.Contains(out.String(), note) != (page == "d") {
				t.Fatal("late diagnostic missing or printed on the full ticket", err)
			}
			if next, _ := readLine(in); next != "next input" || strings.Count(out.String(), ticketBegin) > 1 {
				t.Fatal("status update consumed input or reprinted the ticket")
			}
		})
	}
}

func TestReceiptGuideFitsTerminal(t *testing.T) {
	answer := grant.Ticket{Claims: grant.Claims{Issuer: make(ed25519.PublicKey, ed25519.PublicKeySize), DeviceName: strings.Repeat("控制端", 25)}}
	fp := sessionFingerprint(answer.Claims.Issuer)
	st := active.State{Phase: "waiting", Deadline: time.Now().Add(time.Hour)}
	for _, size := range [][2]int{{32, 14}, {36, 12}, {40, 12}, {46, 24}, {60, 18}, {80, 24}, {120, 30}} {
		for _, color := range []bool{false, true} {
			t.Run(fmt.Sprintf("%dx%d/color=%t", size[0], size[1], color), func(t *testing.T) {
				v := newTerminalView(size[0], size[1], color)
				for _, status := range []string{"", "已复制到系统剪贴板。", "复制失败，可输入 v 查看回执全文。", unconfirmedCopyHint} {
					for _, review := range []bool{false, true} {
						screen := ansi.Strip(waitForApprovalAndRoute + "\n" + v.heading("控制端回执") + v.receiptGuide(st, answer, status, review))
						rows := strings.Split(screen, "\n")
						if len(rows) > size[1] {
							t.Fatalf("%d rows hide the first step:\n%s", len(rows), screen)
						}
						for _, row := range rows {
							for _, part := range strings.Split(row, "\r") {
								if ansi.StringWidth(part) >= size[0] {
									t.Fatalf("row wraps: %q", part)
								}
							}
						}
						if !strings.Contains(screen, fp) || strings.Contains(screen, "自动登录") == review || !strings.Contains(screen, "回车") {
							t.Fatalf("wrong fingerprint or handoff instructions:\n%s", screen)
						}
					}
				}
			})
		}
	}
}

func TestReceiptCopyFeedbackAndReadyDetails(t *testing.T) {
	for _, tc := range []struct {
		status string
		err    error
		want   string
	}{
		{"已复制到系统剪贴板。", nil, "已复制到系统剪贴板。"},
		{terminalCopyRequest, nil, "手动复制"},
		{"", errors.New("unavailable"), "复制失败"},
	} {
		in, out := sshMenuInput(t, "d\n\n\nssh input\n")
		copies := 0
		c := Console{in: in, out: out, interactive: true, copyToClipboard: func(context.Context, io.Writer, grant.Ticket) (string, error) {
			copies++
			return tc.status, tc.err
		}}
		st := active.State{Phase: "ready"}
		menu := receiptMenu{review: true}
		if err := c.showReceipt(t.Context(), &menu, st, grant.Ticket{}, true, true); err != nil {
			t.Fatal(err)
		}
		if page := out.String(); !strings.Contains(page, tc.want) || strings.Contains(page, ticketBegin) || strings.Contains(page, "等待被控方批准") {
			t.Fatalf("incorrect copy outcome or connection state: %q", page)
		}
		for _, wantOpen := range []bool{false, false, true} {
			open, err := c.receiptAction(t.Context(), &menu, st, grant.Ticket{})
			if err != nil || open != wantOpen {
				t.Fatal("details Enter must return to the steps before an explicit SSH handoff", open, err)
			}
		}
		if next, _ := readLine(in); copies != 1 || next != "ssh input" {
			t.Fatal("navigation copied again or consumed SSH input", copies, next)
		}
	}
}

func TestApprovalWhileViewingReceiptDetailsKeepsEnterAsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.answer")
	if err := (grant.Ticket{}).WriteNew(path); err != nil {
		t.Fatal(err)
	}
	in, out := sshMenuInput(t, "d\nd\n\nb\n")
	c := Console{in: in, out: out, interactive: true}
	st := active.State{ID: "selected", Role: "control", Phase: "waiting", Exchange: path}
	err := c.receiptPanel(t.Context(), st, false, true, reconnectTicks(5), receiptPanelServices{
		status: func(context.Context, string) (active.State, error) {
			ready := st
			ready.Phase = "ready"
			return ready, nil
		},
		link: func(context.Context, active.State) error {
			t.Fatal("Enter on receipt details opened SSH after background approval")
			return nil
		},
	})
	if !errors.Is(err, errBack) || !strings.Contains(out.String(), "回车打开 SSH 终端") {
		t.Fatal("could not return to the connected receipt guide", err)
	}
}
