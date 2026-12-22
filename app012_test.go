package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"linkgobrowser/internal/configimport"
)

// 6 个假节点，名字都写韩国（实际出口在测试里设为香港，验不一致处理）。
func fakeSixNodes() string {
	var lines []string
	for i := 1; i <= 6; i++ {
		lines = append(lines, fmt.Sprintf(
			"ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@192.0.2.%d:8388#%%E9%%9F%%A9%%E5%%9B%%BD-0%d", i, i))
	}
	return strings.Join(lines, "\n")
}

// openTestApp 建一个可控的打开环境测试环境：deadServers 里的节点
// 测不通，其余测通且出口为香港。浏览器用 sleep 假装。
func openTestApp(t *testing.T, deadServers map[string]bool) (*app, http.Handler, *int) {
	t.Helper()
	a, h := testApp(t)
	post(t, h, "/api/import", map[string]any{"content": fakeSixNodes()})
	post(t, h, "/api/envs/create", map[string]any{"count": 1})
	calls := 0
	a.findBrowserFn = func() (string, string) { return "/fake/chrome", "Chrome" }
	a.launchBrowserFn = func(path string, args []string) (*exec.Cmd, error) {
		cmd := exec.Command("sleep", "30")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return cmd, nil
	}
	a.startProxyFn = func(node configimport.Node, timeout time.Duration) (*exec.Cmd, int, string, string, string, error) {
		calls++
		if deadServers[node.Server] {
			return nil, 0, "", "", "", errors.New("节点连不通")
		}
		return nil, 19001, "", "203.0.113.9", "HK", nil
	}
	t.Cleanup(func() {
		a.st.mu.Lock()
		for _, run := range a.st.running {
			killTree(run.Browser)
		}
		a.st.mu.Unlock()
	})
	return a, h, &calls
}

// bindEnvToServer 把唯一环境绑到指定服务器的节点上，返回环境 ID 与节点 key。
func bindEnvToServer(t *testing.T, a *app, server string, openedOnce bool) (string, string) {
	t.Helper()
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	var key, name, country string
	for _, n := range a.st.allNodesLocked() {
		if n.Node.Server == server {
			key, name, country = n.Key, n.Node.Name, n.Country
		}
	}
	if key == "" {
		t.Fatalf("node %s not found", server)
	}
	env := &a.st.data.Envs[0]
	env.NodeKey, env.NodeName, env.Country = key, name, country
	env.OpenedOnce = openedOnce
	env.Fingerprint = newFingerprint(country)
	return env.ID, key
}

func TestOpenAutoSwapNeverOpened(t *testing.T) {
	a, h, calls := openTestApp(t, map[string]bool{"192.0.2.1": true, "192.0.2.2": true})
	envID, deadKey := bindEnvToServer(t, a, "192.0.2.1", false)
	code, out := post(t, h, "/api/envs/open", map[string]any{"id": envID})
	if code != 200 {
		t.Fatalf("open should auto-swap and succeed: %d %v", code, out)
	}
	if out["swapped"] != true || out["attempts"].(float64) < 2 {
		t.Fatalf("expected swapped after retries: %v", out)
	}
	notice := out["notice"].(string)
	for _, want := range []string{"已自动换了一个", "出口 IP 203.0.113.9", "香港", "实际出口"} {
		if !strings.Contains(notice, want) {
			t.Errorf("notice missing %q: %s", want, notice)
		}
	}
	a.st.mu.Lock()
	env := a.st.data.Envs[0]
	a.st.mu.Unlock()
	if env.NodeKey == deadKey || !env.OpenedOnce || env.LastExitLoc != "HK" {
		t.Fatalf("env not rebound/marked: %+v", env)
	}
	// 名字写韩国、实际出口香港：首次打开语言时区按实际出口修正。
	if env.Fingerprint.Timezone != "Asia/Hong_Kong" || env.Fingerprint.Language != "zh-HK" {
		t.Fatalf("locale not fixed to actual exit: %+v", env.Fingerprint)
	}
	if *calls < 2 {
		t.Fatalf("proxy should be tried multiple times, calls=%d", *calls)
	}
}

func TestOpenAllDeadFails(t *testing.T) {
	dead := map[string]bool{}
	for i := 1; i <= 6; i++ {
		dead[fmt.Sprintf("192.0.2.%d", i)] = true
	}
	a, h, calls := openTestApp(t, dead)
	envID, origKey := bindEnvToServer(t, a, "192.0.2.1", false)
	code, out := post(t, h, "/api/envs/open", map[string]any{"id": envID})
	if code != 400 || out["code"] != "node_all_dead" {
		t.Fatalf("all dead: %d %v", code, out)
	}
	if !strings.Contains(out["error"].(string), "试了 6 个节点") {
		t.Fatalf("error should say tried count: %v", out)
	}
	if *calls != 6 {
		t.Fatalf("should try all 6 candidates, calls=%d", *calls)
	}
	a.st.mu.Lock()
	env := a.st.data.Envs[0]
	failedCount := len(a.st.failedNodes)
	a.st.mu.Unlock()
	if env.OpenedOnce || env.NodeKey != origKey {
		t.Fatalf("failed open must not rebind/mark: %+v", env)
	}
	if failedCount != 6 {
		t.Fatalf("failed nodes should be remembered in-memory: %d", failedCount)
	}
}

func TestOpenUsedEnvNoSilentSwap(t *testing.T) {
	a, h, calls := openTestApp(t, map[string]bool{"192.0.2.1": true})
	envID, origKey := bindEnvToServer(t, a, "192.0.2.1", true)
	// 已用过的环境节点死了：不擅自换，只试原节点一次，报错带一键按钮 code。
	code, out := post(t, h, "/api/envs/open", map[string]any{"id": envID})
	if code != 400 || out["code"] != "node_dead_used_env" {
		t.Fatalf("used env dead node: %d %v", code, out)
	}
	if *calls != 1 {
		t.Fatalf("used env must only try its own node, calls=%d", *calls)
	}
	a.st.mu.Lock()
	if a.st.data.Envs[0].NodeKey != origKey {
		t.Fatal("used env node must not change silently")
	}
	a.st.mu.Unlock()
	// 用户点一键自动换：自动试到通为止并改绑。
	code, out = post(t, h, "/api/envs/open", map[string]any{"id": envID, "autoSwap": true})
	if code != 200 || out["swapped"] != true {
		t.Fatalf("autoSwap open: %d %v", code, out)
	}
	a.st.mu.Lock()
	env := a.st.data.Envs[0]
	a.st.mu.Unlock()
	if env.NodeKey == origKey {
		t.Fatal("autoSwap should rebind to a working node")
	}
	// 已用过的环境语言时区不擅自改（仍是韩国）。
	if env.Fingerprint.Timezone != "Asia/Seoul" {
		t.Fatalf("used env locale must stay: %+v", env.Fingerprint)
	}
}

func TestSortNodesForAssignPriorityAndShuffle(t *testing.T) {
	now := time.Now()
	mk := func(key string) nodeEntry { return nodeEntry{Key: key} }
	nodes := []nodeEntry{mk("untested1"), mk("dead-recent"), mk("ok-slow"), mk("untested2"), mk("delay-failed"), mk("ok-fast")}
	delays := map[string]DelayInfo{
		"ok-fast":      {State: "ok", MS: 120},
		"ok-slow":      {State: "ok", MS: 900},
		"delay-failed": {State: "failed"},
	}
	failed := map[string]time.Time{"dead-recent": now}
	sortNodesForAssignAt(nodes, delays, failed, now)
	if nodes[0].Key != "ok-fast" || nodes[1].Key != "ok-slow" {
		t.Fatalf("delay-ok nodes first: %v", nodes)
	}
	if nodes[len(nodes)-1].Key != "dead-recent" {
		t.Fatalf("recently failed node last: %v", nodes)
	}
	if nodes[len(nodes)-2].Key != "delay-failed" {
		t.Fatalf("delay-failed before recent-failed: %v", nodes)
	}
	// 未测节点打散：多次排序不应总是列表原顺序（避免扎堆死节点）。
	orig := "a,b,c,d,e,f,g,h"
	changed := false
	for i := 0; i < 30; i++ {
		var list []nodeEntry
		for _, k := range strings.Split(orig, ",") {
			list = append(list, mk(k))
		}
		sortNodesForAssignAt(list, nil, nil, now)
		var keys []string
		for _, n := range list {
			keys = append(keys, n.Key)
		}
		if strings.Join(keys, ",") != orig {
			changed = true
		}
		if len(keys) != 8 {
			t.Fatal("shuffle lost nodes")
		}
	}
	if !changed {
		t.Fatal("untested nodes never shuffled")
	}
	// 冷却过期后失败节点恢复候选（不再排最后一名之后）。
	old := map[string]time.Time{"dead-recent": now.Add(-time.Hour)}
	list := []nodeEntry{mk("delay-failed"), mk("dead-recent")}
	sortNodesForAssignAt(list, delays, old, now)
	if list[0].Key != "dead-recent" {
		t.Fatalf("cooldown expired node should rank as untested: %v", list)
	}
}

func TestFriendlyErrorText(t *testing.T) {
	cases := map[string]string{
		"读取订阅内容失败：context canceled":         "读取超时",
		"context deadline exceeded":         "读取超时",
		"dial tcp: connection refused":      "拒绝连接",
		"dial tcp: lookup x: no such host":  "找不到服务器",
		"read: connection reset by peer":    "断开",
		"tls: failed to verify certificate": "证书",
		"订阅内容解析失败：无法识别这份内容":                 "无法识别",
	}
	for in, want := range cases {
		got := friendlyErrorText(in)
		if !strings.Contains(got, want) {
			t.Errorf("friendlyErrorText(%q)=%q want contains %q", in, got, want)
		}
		if strings.Contains(got, "context") {
			t.Errorf("english raw error leaked: %q", got)
		}
	}
}

func TestImportDuplicateSubscription(t *testing.T) {
	_, h := testApp(t)
	body := base64.StdEncoding.EncodeToString([]byte(fakeNodes))
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	subURL := srv.URL + "/sub?token=fake-token"
	code, out := post(t, h, "/api/import", map[string]any{"content": subURL})
	if code != 200 || out["refreshed"] != false {
		t.Fatalf("first import: %d %v", code, out)
	}
	// 重复导入成功 = 刷新，不新增一条。
	code, out = post(t, h, "/api/import", map[string]any{"content": subURL})
	if code != 200 || out["refreshed"] != true {
		t.Fatalf("second import should be refresh: %d %v", code, out)
	}
	req := httptest.NewRequest("GET", "/api/state", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Count(rec.Body.String(), `"kind":"subscription"`) != 1 {
		t.Fatalf("duplicate subscription added twice: %s", rec.Body.String())
	}
	// 重复导入失败：明确说已导入过、旧节点还在，不甩英文错误。
	fail = true
	code, out = post(t, h, "/api/import", map[string]any{"content": subURL})
	if code != 400 || out["code"] != "already_imported" {
		t.Fatalf("duplicate import fail: %d %v", code, out)
	}
	msg := out["error"].(string)
	if !strings.Contains(msg, "已经导入过") || strings.Contains(msg, "context") || strings.Contains(msg, "fake-token") {
		t.Fatalf("duplicate message wrong: %s", msg)
	}
}

func TestDecideInstanceActionAndQuit(t *testing.T) {
	if decideInstanceAction("", "0.1.2", false) != actionStartNew {
		t.Fatal("not running should start new")
	}
	if decideInstanceAction("0.1.2", "0.1.2", true) != actionOpenPanel {
		t.Fatal("same version should open panel")
	}
	if decideInstanceAction("0.1.1", "0.1.2", true) != actionPromptReplace {
		t.Fatal("old version should prompt replace")
	}
	quit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/quit" {
			quit = true
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		if quit {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"app":"linkgo-browser","version":"0.1.1"}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	if ver, ok := pingInstance(port); !ok || ver != "0.1.1" {
		t.Fatalf("ping old instance: %q %v", ver, ok)
	}
	if !quitInstance(port, 3*time.Second) {
		t.Fatal("quitInstance should succeed after old exits")
	}
}

func TestStartPageAndBrowserArgs(t *testing.T) {
	env := Env{Name: "环境 <1>", NodeName: "韩国-01"}
	page := startPageHTML(env, "203.0.113.9", "HK")
	for _, want := range []string{"203.0.113.9", "香港（HK）", "环境 &lt;1&gt;", "cloudflare.com/cdn-cgi/trace"} {
		if !strings.Contains(page, want) {
			t.Errorf("start page missing %q", want)
		}
	}
	args := browserArgs(env, "/tmp/p", "/tmp/e", 19001, "file:///tmp/p/start.html")
	if args[len(args)-1] != "file:///tmp/p/start.html" {
		t.Fatalf("browser should open start page, args=%v", args)
	}
	if got := fileURL(`C:\Users\a\start.html`); got != "file:///C:/Users/a/start.html" {
		t.Fatalf("windows fileURL wrong: %s", got)
	}
	direct := startPageHTML(Env{Name: "环境 2", Direct: true}, "", "")
	if !strings.Contains(direct, "直连环境") {
		t.Fatal("direct start page should warn")
	}
}

func TestDelaySkipsUDP(t *testing.T) {
	_, h := testApp(t)
	content := fakeNodes + "\nhy2://fake-password@hy2.example.com:8443?sni=hy2.example.com#假HY2"
	post(t, h, "/api/import", map[string]any{"content": content})
	code, out := post(t, h, "/api/delay", map[string]any{})
	if code != 200 || out["tested"].(float64) != 3 || out["udpSkipped"].(float64) != 1 {
		t.Fatalf("delay should skip UDP: %d %v", code, out)
	}
}

func TestPanelCollapseScrollAndButtons(t *testing.T) {
	html := string(panelHTML)
	for _, want := range []string{
		"expandedSources", "data-toggle-src", "默认收起",
		"window.scrollTo(0, y)", "busyOpen", "bannerAction",
		"auto-swap-env", "envSection", "scrollIntoView",
		"btn.disabled = true", "node_dead_used_env",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("panel missing %q", want)
		}
	}
	if strings.Contains(html, "scrollTo({top:0") {
		t.Error("banner must not scroll page to top")
	}
	// 导入后收起、刷新保持展开状态：靠 expandedSources 变量而非重渲染重置。
	if !strings.Contains(html, "expandedSources = {}") {
		t.Error("import should collapse sources")
	}
}

func TestImportAutoDelayBackground(t *testing.T) {
	a, h := testApp(t)
	a.autoDelayOff = false
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	content := fmt.Sprintf("ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@127.0.0.1:%d#本地假节点", port)
	code, out := post(t, h, "/api/import", map[string]any{"content": content})
	if code != 200 || out["autoDelay"] != true {
		t.Fatalf("import should start auto delay: %d %v", code, out)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		a.st.mu.Lock()
		n := len(a.st.data.Delays)
		a.st.mu.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("auto delay results not stored")
}

func TestPanelOrderCreateOnTop(t *testing.T) {
	html := string(panelHTML)
	iCreate := strings.Index(html, "<h2>建环境</h2>")
	iEnvs := strings.Index(html, "<h2>环境列表</h2>")
	iImport := strings.Index(html, "<h2>导入节点</h2>")
	if iCreate < 0 || iEnvs < 0 || iImport < 0 || !(iCreate < iEnvs && iEnvs < iImport) {
		t.Fatalf("panel order wrong: create=%d envs=%d import=%d", iCreate, iEnvs, iImport)
	}
	for _, bad := range []string{"第一步", "第二步", "第三步"} {
		if strings.Contains(html, bad) {
			t.Errorf("panel still has step numbering %q", bad)
		}
	}
	for _, want := range []string{"noNodeHint", "goImportBtn", "去导入节点", "importSection", "createSection", "@media (max-width:760px)", "table-wrap"} {
		if !strings.Contains(html, want) {
			t.Errorf("panel missing %q", want)
		}
	}
}

func TestOpenedOnceMigrationFromProfile(t *testing.T) {
	dir := t.TempDir()
	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.data.Envs = []Env{{ID: "env-old", Name: "环境 2"}, {ID: "env-new", Name: "环境 3"}}
	if err := st.saveLocked(); err != nil {
		t.Fatal(err)
	}
	// 旧版打开过的环境目录里有浏览器文件。
	prof := dir + "/profiles/env-old"
	if err := mkdirAllWrite(prof + "/Default/Preferences"); err != nil {
		t.Fatal(err)
	}
	st2, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !st2.data.Envs[0].OpenedOnce {
		t.Fatal("env with profile files should be marked openedOnce")
	}
	if st2.data.Envs[1].OpenedOnce {
		t.Fatal("env without profile must stay never-opened")
	}
}

func mkdirAllWrite(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte("{}"), 0o600)
}
