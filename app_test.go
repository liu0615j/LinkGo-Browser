package main

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func testApp(t *testing.T) (*app, http.Handler) {
	t.Helper()
	st, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &app{st: st, autoDelayOff: true}
	return a, a.routes()
}

func post(t *testing.T, h http.Handler, path string, body any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", path, bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// 假节点（不存在的服务器，仅测解析/分配逻辑）。
const fakeNodes = "ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@192.0.2.1:8388#%E9%A6%99%E6%B8%AF-01\n" +
	"ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@192.0.2.2:8388#%E6%97%A5%E6%9C%AC-01\n" +
	"ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@192.0.2.3:8388#%E7%BE%8E%E5%9B%BD-01"

func TestImportCreateAssignFlow(t *testing.T) {
	_, h := testApp(t)
	code, out := post(t, h, "/api/import", map[string]any{"content": fakeNodes})
	if code != 200 || out["nodeCount"].(float64) != 3 {
		t.Fatalf("import: %d %v", code, out)
	}
	// 节点不够：建 5 个应被拦下并说明只有 3 个。
	code, out = post(t, h, "/api/envs/create", map[string]any{"count": 5})
	if code != 400 || !strings.Contains(out["error"].(string), "只有 3 个") {
		t.Fatalf("insufficient nodes not blocked: %d %v", code, out)
	}
	// 建 3 个成功，每个分到不同节点。
	code, out = post(t, h, "/api/envs/create", map[string]any{"count": 3, "group": "工作"})
	if code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	// 再建 1 个：节点全被占用，应拦下。
	code, _ = post(t, h, "/api/envs/create", map[string]any{"count": 1})
	if code != 400 {
		t.Fatalf("create beyond nodes should fail, got %d", code)
	}
	// 直连环境不受节点数量限制，批量上限 200。
	code, _ = post(t, h, "/api/envs/create", map[string]any{"count": 201, "direct": true})
	if code != 400 {
		t.Fatalf("count>200 should fail, got %d", code)
	}
	code, _ = post(t, h, "/api/envs/create", map[string]any{"count": 200, "direct": true})
	if code != 200 {
		t.Fatalf("direct 200 should succeed, got %d", code)
	}
	// 状态接口不许出现节点凭据/完整服务器地址。
	req := httptest.NewRequest("GET", "/api/state", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, secret := range []string{"fakepassword", "ZmFrZXBhc3N3b3Jk", "192.0.2.1"} {
		if strings.Contains(body, secret) {
			t.Fatalf("state leaks %q", secret)
		}
	}
	var state map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &state)
	if len(state["envs"].([]any)) != 203 {
		t.Fatalf("env count = %v", len(state["envs"].([]any)))
	}
	// 每个带节点环境节点互不相同，语言时区跟国家。
	seen := map[string]bool{}
	for _, e := range state["envs"].([]any) {
		env := e.(map[string]any)
		if env["direct"].(bool) {
			continue
		}
		key := env["nodeKey"].(string)
		if seen[key] {
			t.Fatal("two envs share a node")
		}
		seen[key] = true
		fp := env["fingerprint"].(map[string]any)
		switch env["country"] {
		case "香港":
			if fp["timezone"] != "Asia/Hong_Kong" || fp["language"] != "zh-HK" {
				t.Fatalf("HK locale wrong: %v", fp)
			}
		case "日本":
			if fp["timezone"] != "Asia/Tokyo" {
				t.Fatalf("JP locale wrong: %v", fp)
			}
		case "美国":
			if fp["timezone"] != "America/New_York" {
				t.Fatalf("US locale wrong: %v", fp)
			}
		default:
			t.Fatalf("unexpected country %v", env["country"])
		}
	}
}

func TestAssignConflictAndDelete(t *testing.T) {
	_, h := testApp(t)
	post(t, h, "/api/import", map[string]any{"content": fakeNodes})
	post(t, h, "/api/envs/create", map[string]any{"count": 2})
	req := httptest.NewRequest("GET", "/api/state", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var state map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &state)
	envs := state["envs"].([]any)
	env1 := envs[0].(map[string]any)
	env2 := envs[1].(map[string]any)
	// 把 env2 换成 env1 的节点：应拒绝。
	code, out := post(t, h, "/api/envs/assign", map[string]any{"id": env2["id"], "nodeKey": env1["nodeKey"]})
	if code != 400 || !strings.Contains(out["error"].(string), "已经被别的环境用了") {
		t.Fatalf("assign conflict: %d %v", code, out)
	}
	// 删除 env1 后节点释放，可再建 2 个（共 3 节点，env2 占 1）。
	code, _ = post(t, h, "/api/envs/delete", map[string]any{"id": env1["id"]})
	if code != 200 {
		t.Fatalf("delete env: %d", code)
	}
	code, _ = post(t, h, "/api/envs/create", map[string]any{"count": 2})
	if code != 200 {
		t.Fatalf("create after delete: %d", code)
	}
	// 删除订阅后环境标记节点丢失，打开被拦（不裸奔）。
	srcID := state["sources"].([]any)[0].(map[string]any)["id"]
	post(t, h, "/api/sources/delete", map[string]any{"id": srcID})
	code, out = post(t, h, "/api/envs/open", map[string]any{"id": env2["id"]})
	if code != 400 || !strings.Contains(out["error"].(string), "重新分配") {
		t.Fatalf("open with missing node: %d %v", code, out)
	}
}

func TestBackupRoundtrip(t *testing.T) {
	_, h := testApp(t)
	post(t, h, "/api/import", map[string]any{"content": fakeNodes})
	post(t, h, "/api/envs/create", map[string]any{"count": 2})
	req := httptest.NewRequest("GET", "/api/backup/export", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("export: %d %s", rec.Code, rec.Body.String())
	}
	zipBytes := rec.Body.Bytes()
	if bytes.Contains(zipBytes, []byte("fakepassword")) {
		t.Fatal("backup contains node credential")
	}
	// 恢复到新实例（无节点）：环境回来，但要重新分配节点。
	_, h2 := testApp(t)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "backup.zip")
	_, _ = fw.Write(zipBytes)
	mw.Close()
	req2 := httptest.NewRequest("POST", "/api/backup/import", &buf)
	req2.Header.Set("Content-Type", mw.FormDataContentType())
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, req2)
	var out map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &out)
	if rec2.Code != 200 || out["restored"].(float64) != 2 || out["needAssign"].(float64) != 2 {
		t.Fatalf("import backup: %d %v", rec2.Code, out)
	}
}

func TestGuessCountryAndSubscriptionURL(t *testing.T) {
	cases := map[string]string{
		"🇭🇰 香港 01": "香港", "JP Tokyo 2": "日本", "美国洛杉矶": "美国",
		"新加坡-高速": "新加坡", "随便一个节点": "", "bus-01": "",
	}
	for name, want := range cases {
		if got := guessCountry(name); got != want {
			t.Errorf("guessCountry(%q)=%q want %q", name, got, want)
		}
	}
	if !isSubscriptionURL("https://example.com/sub?token=abc") {
		t.Error("subscription url not detected")
	}
	if isSubscriptionURL("http://user:pass@192.0.2.1:8080#proxy") {
		t.Error("http proxy node misdetected as subscription")
	}
	if maskServer("192.0.2.1") != "192.*.*.*" {
		t.Error("mask ipv4 wrong")
	}
	if maskServer("node.example.com") != "***.example.com" {
		t.Error("mask host wrong")
	}
}

func TestExtensionContent(t *testing.T) {
	dir := t.TempDir()
	fp := newFingerprint("日本")
	if err := writeFingerprintExtension(dir, fp); err != nil {
		t.Fatal(err)
	}
	raw, err := readFileString(dir + "/content.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Asia/Tokyo", "ja-JP", "hardwareConcurrency", "37446", "getTimezoneOffset"} {
		if !strings.Contains(raw, want) {
			t.Errorf("content.js missing %s", want)
		}
	}
	if strings.Contains(raw, "__FP_JSON__") {
		t.Error("placeholder not replaced")
	}
}

func readFileString(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}

func TestSanitizeProfileForStore(t *testing.T) {
	_, h := testApp(t)
	// 手动导入的节点原始 URI 不落盘，状态与数据文件都不含密码原文。
	post(t, h, "/api/import", map[string]any{"content": fakeNodes})
	masked := maskedSourceURL("https://sub.example.com/path?token=SECRETTOKEN")
	if strings.Contains(masked, "SECRETTOKEN") || !strings.Contains(masked, "sub.example.com") {
		t.Fatalf("masked url wrong: %s", masked)
	}
	if masked != maskedSourceURL("https://sub.example.com/path?token=SECRETTOKEN") {
		t.Fatal("masked url not stable for dedupe")
	}
}

func TestSanitizeKeepsExplanationHidesRealLinks(t *testing.T) {
	explain := "无法识别这份内容。支持的格式：Clash YAML 配置、base64 节点列表、多行节点链接（每行一个）、单个节点链接（ss://、vmess://、vless://）"
	if got := sanitize(explain); got != explain {
		t.Errorf("说明文字不应被误判为链接隐藏: %s", got)
	}
	leak := "出错 https://example.com/sub?token=fake-secret 结束"
	got := sanitize(leak)
	if strings.Contains(got, "fake-secret") || !strings.Contains(got, "[链接已隐藏]") {
		t.Errorf("真链接应被隐藏: %s", got)
	}
}
