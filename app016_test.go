package main

import (
	"strings"
	"testing"
)

// 0.1.6 修面板固定在中间、两边空着：main 不能再限宽居中，
// 要铺满窗口宽度，只留左右边距；窄屏媒体查询和表格横向滚动保留。
func TestPanelFillsWidth(t *testing.T) {
	html := string(panelHTML)
	if strings.Contains(html, "max-width:1080px") {
		t.Fatal("panel main still capped at 1080px, wide screens leave empty sides")
	}
	if strings.Contains(html, "margin:18px auto") {
		t.Fatal("panel main still centered with auto margins")
	}
	for _, want := range []string{
		"main { width:100%; margin:18px 0 0; padding:0 18px 60px; }",
		"@media (max-width:760px)",
		".table-wrap { overflow-x:auto; }",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("panel missing %q", want)
		}
	}
}

func TestVersion016Replace(t *testing.T) {
	if AppVersion != "0.1.13" {
		t.Fatalf("version not bumped: %s", AppVersion)
	}
	if decideInstanceAction("0.1.5", AppVersion, true) != actionPromptReplace {
		t.Fatal("old version running + new version double-click should prompt replace")
	}
	if decideInstanceAction(AppVersion, AppVersion, true) != actionOpenPanel {
		t.Fatal("same version should open panel")
	}
}
