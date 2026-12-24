package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// 0.1.4 只换正式图标并升版本：旧版 0.1.3 在运行时双击新版仍走
// 一键替换提示，数据目录不变（环境/订阅/登录状态不丢）。
func TestVersion014ReplaceAndDataDir(t *testing.T) {
	if AppVersion != "0.1.13" {
		t.Fatalf("version not bumped: %s", AppVersion)
	}
	if decideInstanceAction("0.1.3", AppVersion, true) != actionPromptReplace {
		t.Fatal("old version running + new version double-click should prompt replace")
	}
	if decideInstanceAction(AppVersion, AppVersion, true) != actionOpenPanel {
		t.Fatal("same version should open panel")
	}
	t.Setenv("LINKGO_BROWSER_DATA", "")
	if got := filepath.Base(dataDir()); got != "LinkGoBrowser" {
		t.Fatalf("data dir changed, existing data would be lost: %s", dataDir())
	}
}

// 面板 favicon / 页眉图标走内嵌的正式图标，面板 HTML 引用它们。
func TestPanelIconRoutes(t *testing.T) {
	a := &app{}
	h := a.routes()
	for path, wantType := range map[string]string{
		"/favicon.ico": "image/x-icon",
		"/icon.png":    "image/png",
	} {
		req := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s status %d", path, w.Code)
		}
		if ct := w.Header().Get("Content-Type"); ct != wantType {
			t.Fatalf("%s content type %q, want %q", path, ct, wantType)
		}
		if w.Body.Len() < 1000 {
			t.Fatalf("%s body too small: %d bytes", path, w.Body.Len())
		}
	}
	if !bytes.HasPrefix(iconPNG, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatal("embedded icon.png is not a PNG")
	}
	if len(iconICO) < 6 || iconICO[0] != 0 || iconICO[1] != 0 || iconICO[2] != 1 || iconICO[3] != 0 {
		t.Fatal("embedded icon.ico header invalid")
	}
	html := string(panelHTML)
	for _, want := range []string{`rel="icon" href="/favicon.ico"`, `src="/icon.png"`} {
		if !strings.Contains(html, want) {
			t.Errorf("panel missing %q", want)
		}
	}
}
