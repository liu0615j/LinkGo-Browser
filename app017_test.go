package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 0.1.7 加「更新节点」一键按钮：订阅链接只存本机 data 文件，
// 点一下重新拉取替换节点；旧版导入的订阅先重新导入一次补上
// 链接；失败保留旧节点；链接不进状态接口/日志/备份。

const fakeSubToken = "fake-token-017"

func fakeSubNodes(servers ...string) string {
	var lines []string
	for i, srv := range servers {
		lines = append(lines, "ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@"+srv+":8388#NODE-0"+string(rune('1'+i)))
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
}

type fakeSubServer struct {
	srv  *httptest.Server
	body string
	fail bool
}

func newFakeSubServer(t *testing.T, body string) *fakeSubServer {
	t.Helper()
	f := &fakeSubServer{body: body}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(f.body))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSubServer) url() string { return f.srv.URL + "/sub?token=" + fakeSubToken }

func sourceID(t *testing.T, a *app, idx int) string {
	t.Helper()
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	if idx >= len(a.st.data.Sources) {
		t.Fatalf("source %d missing, have %d", idx, len(a.st.data.Sources))
	}
	return a.st.data.Sources[idx].ID
}

func stateRaw(t *testing.T, h http.Handler) (string, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/state", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("state json: %v", err)
	}
	return rec.Body.String(), out
}

func TestUpdateSourceSuccessReplacesNodes(t *testing.T) {
	a, h := testApp(t)
	sub := newFakeSubServer(t, fakeSubNodes("192.0.2.1", "192.0.2.2", "192.0.2.3"))
	code, out := post(t, h, "/api/import", map[string]any{"content": sub.url()})
	if code != 200 || out["nodeCount"].(float64) != 3 {
		t.Fatalf("import: %d %v", code, out)
	}
	id := sourceID(t, a, 0)
	// 建一个环境绑旧节点，验更新不删环境、旧节点没了标 NodeMissing。
	post(t, h, "/api/envs/create", map[string]any{"count": 1})

	// 订阅内容换成 2 个全新节点后一键更新。
	sub.body = fakeSubNodes("198.51.100.1", "198.51.100.2")
	code, out = post(t, h, "/api/sources/update", map[string]any{"id": id})
	if code != 200 || out["updated"] != true || out["nodeCount"].(float64) != 2 ||
		out["supportedCount"].(float64) != 2 || out["totalSupported"].(float64) != 2 {
		t.Fatalf("update: %d %v", code, out)
	}
	a.st.mu.Lock()
	if len(a.st.data.Sources) != 1 || a.st.data.Sources[0].ID != id {
		t.Fatalf("update must keep one source with same id: %+v", a.st.data.Sources)
	}
	if len(a.st.data.Sources[0].Profile.Nodes) != 2 ||
		a.st.data.Sources[0].Profile.Nodes[0].Server != "198.51.100.1" {
		t.Fatalf("nodes not replaced: %+v", a.st.data.Sources[0].Profile.Nodes)
	}
	if a.st.data.Sources[0].SubscriptionURL != sub.url() {
		t.Fatal("subscription url should stay saved locally for next update")
	}
	envCount := len(a.st.data.Envs)
	a.st.mu.Unlock()
	if envCount != 1 {
		t.Fatal("update must not delete envs")
	}
	raw, state := stateRaw(t, h)
	if strings.Contains(raw, fakeSubToken) || strings.Contains(raw, "/sub?token=") {
		t.Fatalf("state leaks subscription url: %s", raw)
	}
	srcs := state["sources"].([]any)
	if len(srcs) != 1 || srcs[0].(map[string]any)["canUpdate"] != true {
		t.Fatalf("state canUpdate wrong: %v", srcs)
	}
	envs := state["envs"].([]any)
	// 0.1.9 起更新后旧节点没了的环境会自动补分新节点，
	// 不再停在 nodeMissing，也绝不变成直连。
	if len(envs) != 1 || envs[0].(map[string]any)["nodeMissing"] == true ||
		envs[0].(map[string]any)["direct"] == true || envs[0].(map[string]any)["nodeName"] == "" {
		t.Fatalf("env whose node vanished should be auto-assigned a new node, not direct/missing: %v", envs)
	}
	if out["assignedEnvs"].(float64) != 1 {
		t.Fatalf("update should report 1 auto-assigned env: %v", out)
	}
	// 日志不许带链接；data.json 里有链接是预期（只存本机）。
	if logRaw, err := os.ReadFile(filepath.Join(a.st.dir, "run.log")); err == nil &&
		strings.Contains(string(logRaw), fakeSubToken) {
		t.Fatal("log leaks subscription token")
	}
	dataRaw, err := os.ReadFile(filepath.Join(a.st.dir, "data.json"))
	if err != nil || !strings.Contains(string(dataRaw), "subscriptionUrl") {
		t.Fatalf("data.json should store subscriptionUrl locally: %v", err)
	}
}

func TestUpdateSourceFailureKeepsOldNodes(t *testing.T) {
	a, h := testApp(t)
	sub := newFakeSubServer(t, fakeSubNodes("192.0.2.1", "192.0.2.2"))
	post(t, h, "/api/import", map[string]any{"content": sub.url()})
	id := sourceID(t, a, 0)

	sub.fail = true
	code, out := post(t, h, "/api/sources/update", map[string]any{"id": id})
	if code != 400 || out["code"] != "update_failed" {
		t.Fatalf("failed update: %d %v", code, out)
	}
	msg := out["error"].(string)
	if !strings.Contains(msg, "旧节点还在") || strings.Contains(msg, fakeSubToken) {
		t.Fatalf("failure message wrong: %s", msg)
	}
	a.st.mu.Lock()
	nodes := a.st.data.Sources[0].Profile.Nodes
	a.st.mu.Unlock()
	if len(nodes) != 2 || nodes[0].Server != "192.0.2.1" {
		t.Fatalf("old nodes must stay on failure: %+v", nodes)
	}
	// 解析不了的内容同样保留旧节点。
	sub.fail = false
	sub.body = "这不是节点内容"
	code, out = post(t, h, "/api/sources/update", map[string]any{"id": id})
	if code != 400 || out["code"] != "update_failed" {
		t.Fatalf("unparseable update: %d %v", code, out)
	}
	a.st.mu.Lock()
	nodes = a.st.data.Sources[0].Profile.Nodes
	a.st.mu.Unlock()
	if len(nodes) != 2 {
		t.Fatalf("old nodes must stay on parse failure: %+v", nodes)
	}
}

func TestUpdateSourceOldImportNeedsReimport(t *testing.T) {
	a, h := testApp(t)
	sub := newFakeSubServer(t, fakeSubNodes("192.0.2.1"))
	post(t, h, "/api/import", map[string]any{"content": sub.url()})
	id := sourceID(t, a, 0)
	// 模拟旧版导入：本机没存订阅链接。
	a.st.mu.Lock()
	a.st.data.Sources[0].SubscriptionURL = ""
	if err := a.st.saveLocked(); err != nil {
		t.Fatal(err)
	}
	a.st.mu.Unlock()

	_, state := stateRaw(t, h)
	if state["sources"].([]any)[0].(map[string]any)["canUpdate"] != false {
		t.Fatal("old source without saved url must report canUpdate=false")
	}
	code, out := post(t, h, "/api/sources/update", map[string]any{"id": id})
	if code != 400 || out["code"] != "need_reimport" {
		t.Fatalf("old source update: %d %v", code, out)
	}
	msg := out["error"].(string)
	for _, want := range []string{"导入框", "再导入一次", "以后就能", "旧节点还在"} {
		if !strings.Contains(msg, want) {
			t.Errorf("need_reimport message missing %q: %s", want, msg)
		}
	}
	// 把同一条链接在导入框再导入一次：算刷新、补上链接、按钮可用。
	sub.body = fakeSubNodes("192.0.2.1", "192.0.2.2")
	code, out = post(t, h, "/api/import", map[string]any{"content": sub.url()})
	if code != 200 || out["refreshed"] != true {
		t.Fatalf("reimport: %d %v", code, out)
	}
	if sourceID(t, a, 0) != id {
		t.Fatal("reimport must keep source id")
	}
	_, state = stateRaw(t, h)
	if state["sources"].([]any)[0].(map[string]any)["canUpdate"] != true {
		t.Fatal("after reimport canUpdate must be true")
	}
	sub.body = fakeSubNodes("198.51.100.9")
	code, out = post(t, h, "/api/sources/update", map[string]any{"id": id})
	if code != 200 || out["nodeCount"].(float64) != 1 {
		t.Fatalf("update after reimport: %d %v", code, out)
	}
}

func TestUpdateSourceManualCannotUpdate(t *testing.T) {
	a, h := testApp(t)
	post(t, h, "/api/import", map[string]any{"content": fakeNodes})
	id := sourceID(t, a, 0)
	_, state := stateRaw(t, h)
	src := state["sources"].([]any)[0].(map[string]any)
	if src["kind"] != "manual" || src["canUpdate"] != false {
		t.Fatalf("manual source state wrong: %v", src)
	}
	code, out := post(t, h, "/api/sources/update", map[string]any{"id": id})
	if code != 400 || out["code"] != "manual_source" ||
		!strings.Contains(out["error"].(string), "手动粘贴") {
		t.Fatalf("manual update: %d %v", code, out)
	}
}

func TestSubscriptionURLNotInBackupAndDeletedWithSource(t *testing.T) {
	a, h := testApp(t)
	sub := newFakeSubServer(t, fakeSubNodes("192.0.2.1", "192.0.2.2"))
	post(t, h, "/api/import", map[string]any{"content": sub.url()})
	post(t, h, "/api/envs/create", map[string]any{"count": 1})
	id := sourceID(t, a, 0)

	req := httptest.NewRequest("GET", "/api/backup/export", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("backup export: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), fakeSubToken) ||
		strings.Contains(rec.Body.String(), "subscriptionUrl") {
		t.Fatal("backup must not contain subscription url")
	}
	// 删订阅后链接一并消失（data.json 里也找不到）。
	code, _ := post(t, h, "/api/sources/delete", map[string]any{"id": id})
	if code != 200 {
		t.Fatalf("delete source: %d", code)
	}
	dataRaw, err := os.ReadFile(filepath.Join(a.st.dir, "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(dataRaw), fakeSubToken) {
		t.Fatal("deleted source url still in data.json")
	}
	a.st.mu.Lock()
	left := len(a.st.data.Sources)
	a.st.mu.Unlock()
	if left != 0 {
		t.Fatal("source not deleted")
	}
	// 删掉后再点更新：明确说已经不在了，不复活。
	code, out := post(t, h, "/api/sources/update", map[string]any{"id": id})
	if code != 400 || !strings.Contains(out["error"].(string), "已经不在了") {
		t.Fatalf("update deleted source: %d %v", code, out)
	}
}

func TestPanelUpdateButtonAndVersion017(t *testing.T) {
	if AppVersion != "0.1.13" {
		t.Fatalf("version not bumped: %s", AppVersion)
	}
	if decideInstanceAction("0.1.7", AppVersion, true) != actionPromptReplace {
		t.Fatal("0.1.7 running + 0.1.8 double-click should prompt replace")
	}
	html := string(panelHTML)
	for _, want := range []string{
		"更新节点", "update-src", "updatingSources", "更新中…",
		"只存在这台电脑上", "不会上传", "备份文件不含订阅链接",
		"need_reimport", "main { width:100%; margin:18px 0 0; padding:0 18px 60px; }",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("panel missing %q", want)
		}
	}
	// 手动来源不加更新按钮：按钮只在 subscription 分支里生成。
	if !strings.Contains(html, `src.kind === "subscription"`) {
		t.Error("update button must only render for subscription sources")
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"「更新节点」按钮", "只存在这台", "备份文件不含", "删掉一条订阅"} {
		if !strings.Contains(string(readme), want) {
			t.Errorf("README missing %q", want)
		}
	}
	// README 下载区指向当前发布的 v0.1.13。
	if !strings.Contains(string(readme), "releases/tag/v0.1.13") ||
		strings.Contains(string(readme), "releases/tag/v0.1.12") {
		t.Error("README download must point to published v0.1.13")
	}
	// 隐私说法不能再和新行为矛盾。
	for _, bad := range []string{"token 不进硬盘", "链接不会保存"} {
		if strings.Contains(html, bad) || strings.Contains(string(readme), bad) {
			t.Errorf("stale privacy claim %q", bad)
		}
	}
}
