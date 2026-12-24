package main

import (
	"os"
	"strings"
	"testing"
)

// 0.1.5 修黑窗口闪一下：关环境、自动换节点时杀进程树用的 taskkill
// 是控制台程序，必须隐藏窗口，否则 GUI 程序每次杀进程都闪黑框。
func TestKillTreeCommandHidesConsole(t *testing.T) {
	cmd := killTreeCommand(1234)
	if got := strings.Join(cmd.Args, " "); got != "taskkill /PID 1234 /T /F" {
		t.Fatalf("killTreeCommand args = %q", got)
	}
	src, err := os.ReadFile("browser.go")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(src), "func killTreeCommand")
	if i < 0 || !strings.Contains(string(src)[i:i+400], "hideConsole(cmd)") {
		t.Fatal("killTreeCommand must call hideConsole(cmd) or taskkill flashes a black window")
	}
}

// 所有会起控制台子进程的地方都要隐藏窗口：sing-box（proxy.go）、
// rundll32 打开面板（main.go）、taskkill（browser.go）。
// Chrome/Edge 是图形程序，不在此列。
func TestConsoleChildrenHidden(t *testing.T) {
	for _, f := range []string{"proxy.go", "main.go", "browser.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "exec.Command(") && !strings.Contains(string(src), "hideConsole(") {
			t.Fatalf("%s starts a child process without hideConsole", f)
		}
	}
}

func TestVersion015Replace(t *testing.T) {
	if AppVersion != "0.1.13" {
		t.Fatalf("version not bumped: %s", AppVersion)
	}
	if decideInstanceAction("0.1.4", AppVersion, true) != actionPromptReplace {
		t.Fatal("old version running + new version double-click should prompt replace")
	}
}
