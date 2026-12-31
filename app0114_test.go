package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// 0.1.14 独立窗口：重复双击经 /api/window/show 唤回面板窗口。
func TestWindowShowHandler(t *testing.T) {
	shown := false
	a := &app{showWindow: func() { shown = true }}
	srv := httptest.NewServer(a.routes())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/window/show")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !shown {
		t.Fatalf("status=%d shown=%v", resp.StatusCode, shown)
	}
	// 没注入窗口时明确报错，单实例逻辑据此退回浏览器打开旧面板。
	a2 := &app{}
	srv2 := httptest.NewServer(a2.routes())
	defer srv2.Close()
	resp, err = http.Get(srv2.URL + "/api/window/show")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("no window should not report ok")
	}
}
