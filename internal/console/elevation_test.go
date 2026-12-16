package console

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"peertty/internal/active"
	"peertty/internal/grant"
)

func TestAdministratorHostDisclosesPowerBeforeApproval(t *testing.T) {
	host, issuer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	login, operator, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	offer, err := grant.NewBuiltinOffer(issuer, "host", "fixture", host, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	answer, err := grant.NewLoginAnswer(operator, offer, "controller", login)
	if err != nil {
		t.Fatal(err)
	}
	for _, elevated := range []bool{false, true} {
		pre := builtinCheck("fixture", elevated)
		if !pre.Ready || !pre.Builtin || !pre.ScopedOnly || pre.StartAdmin != nil || pre.Apply != nil {
			t.Fatalf("built-in launch requested a system change or lost key scoping: %+v", pre)
		}
		_, mark := sshIndicator(pre)
		if (mark == "!") != elevated || strings.Contains(pre.Message, "管理员权限") != elevated {
			t.Fatalf("unexpected preflight: %s %q", mark, pre.Message)
		}
		st := active.State{ID: "local", Role: "host", Phase: "waiting", Builtin: true,
			Elevated: elevated, RequireScoped: true, Deadline: now.Add(time.Hour)}
		if err := st.CheckAnswer(offer, answer, now); err != nil {
			t.Fatal(err)
		}
		wrong := answer
		wrong.Claims.SSHLoginKey = nil
		if err := st.CheckAnswer(offer, wrong, now); err == nil {
			t.Fatal("missing login key was accepted")
		}
		var prompt, status bytes.Buffer
		c := Console{out: &prompt}
		c.hostInputPrompt(st, offer, &answer)
		printStatus(&status, st)
		for _, text := range []string{prompt.String(), status.String(), newTerminalView(80, 24, false).status(st, nil)} {
			if strings.Contains(text, "管理员权限") != elevated {
				t.Fatalf("wrong permission disclosure: %s", text)
			}
		}
		for _, size := range [][2]int{{36, 12}, {80, 24}} {
			for _, color := range []bool{false, true} {
				v := newTerminalView(size[0], size[1], color)
				display := answer
				display.Claims.DeviceName = "控制端"
				screen := ansi.Strip("回执已核验 · 等待本机批准\n" + v.heading("被控面板") + v.hostApproval(offer, display, elevated))
				if elevated && strings.Count(screen, "\n")+1 > size[1] {
					t.Fatalf("approval does not fit: %s", screen)
				}
				text := strings.Join(strings.Fields(strings.NewReplacer("[", "", "]", "").Replace(screen)), "")
				if strings.Contains(text, "管理员权限") != elevated || (elevated && strings.Index(text, "管理员权限") > strings.Index(text, "y批准")) {
					t.Fatalf("power must appear before approval: %s", screen)
				}
				for _, want := range []string{"fixture", "指纹", "执行命令", "读写文件", "y批准", "q撤销"} {
					if !strings.Contains(text, want) {
						t.Fatalf("missing %q: %s", want, screen)
					}
				}
			}
		}
	}
}
