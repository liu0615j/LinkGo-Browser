package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"linkgobrowser/internal/configimport"
)

// exitTestApp 建打开环境测试：exits 按服务器指定实测出口 IP，
// 没指定的服务器出口为 203.0.113.<服务器末段>。记录试过的入口。
type exitRecorder struct {
	mu        sync.Mutex
	tried     []string // server:port
	dupCmd    *exec.Cmd
	dupCfg    string
	dupServer string
	delay     time.Duration
}

func (r *exitRecorder) triedList() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.tried...)
}

func exitTestApp(t *testing.T, content string, envCount int, exits map[string]string, rec *exitRecorder) (*app, http.Handler) {
	t.Helper()
	a, h := testApp(t)
	post(t, h, "/api/import", map[string]any{"content": content})
	post(t, h, "/api/envs/create", map[string]any{"count": envCount})
	a.findBrowserFn = func() (string, string) { return "/fake/chrome", "Chrome" }
	a.launchBrowserFn = func(path string, args []string) (*exec.Cmd, error) {
		cmd := exec.Command("sleep", "30")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return cmd, nil
	}
	a.startProxyFn = func(node configimport.Node, timeout time.Duration) (*exec.Cmd, int, string, string, string, error) {
		if rec.delay > 0 {
			time.Sleep(rec.delay)
		}
		rec.mu.Lock()
		rec.tried = append(rec.tried, fmt.Sprintf("%s:%d", node.Server, node.Port))
		rec.mu.Unlock()
		exitIP, ok := exits[node.Server]
		if !ok {
			parts := strings.Split(node.Server, ".")
			exitIP = "203.0.113." + parts[len(parts)-1]
		}
		if rec.dupServer != "" && node.Server == rec.dupServer {
			cmd := exec.Command("sleep", "30")
			if err := cmd.Start(); err != nil {
				return nil, 0, "", "", "", err
			}
			cfg := filepath.Join(t.TempDir(), "proxy-dup.json")
			_ = os.WriteFile(cfg, []byte("{}"), 0o600)
			rec.mu.Lock()
			rec.dupCmd, rec.dupCfg = cmd, cfg
			rec.mu.Unlock()
			return cmd, 19002, cfg, exitIP, "HK", nil
		}
		return nil, 19001, "", exitIP, "HK", nil
	}
	t.Cleanup(func() {
		a.st.mu.Lock()
		for _, run := range a.st.running {
			killTree(run.Browser)
		}
		a.st.mu.Unlock()
	})
	return a, h
}

func bindEnvIndex(t *testing.T, a *app, idx int, server string, openedOnce bool) (string, string) {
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
	env := &a.st.data.Envs[idx]
	env.NodeKey, env.NodeName, env.Country = key, name, country
	env.OpenedOnce = openedOnce
	env.Fingerprint = newFingerprint(country)
	return env.ID, key
}

func seedRunning(a *app, envID, exitIP string) {
	a.st.mu.Lock()
	a.st.running[envID] = &runningEnv{EnvID: envID, ExitIP: exitIP, ExitLoc: "HK", StartedAt: time.Now()}
	a.st.mu.Unlock()
}

func TestOpenDuplicateExitAutoSwapAndProxyKilled(t *testing.T) {
	rec := &exitRecorder{dupServer: "192.0.2.1"}
	a, h := exitTestApp(t, fakeSixNodes(), 2, map[string]string{"192.0.2.1": "203.0.113.50"}, rec)
	otherID, _ := bindEnvIndex(t, a, 0, "192.0.2.6", true)
	seedRunning(a, otherID, "203.0.113.50")
	envID, dupKey := bindEnvIndex(t, a, 1, "192.0.2.1", false)

	code, out := post(t, h, "/api/envs/open", map[string]any{"id": envID})
	if code != 200 || out["swapped"] != true {
		t.Fatalf("duplicate exit should auto-swap and open: %d %v", code, out)
	}
	if out["exitIp"] == "203.0.113.50" {
		t.Fatalf("opened with duplicate exit IP: %v", out)
	}
	notice := out["notice"].(string)
	if !strings.Contains(notice, "出口 IP 和已打开的环境一样") || !strings.Contains(notice, "已自动换") {
		t.Fatalf("notice should explain duplicate-exit swap: %s", notice)
	}
	a.st.mu.Lock()
	env := a.st.data.Envs[1]
	cached := a.st.data.NodeExits[dupKey]
	a.st.mu.Unlock()
	if env.NodeKey == dupKey || env.LastExitIP != out["exitIp"] {
		t.Fatalf("env not rebound / LastExitIP not saved: %+v", env)
	}
	if cached.IP != "203.0.113.50" {
		t.Fatalf("measured duplicate exit should be cached locally: %+v", cached)
	}
	// 被拒的重复出口代理必须杀干净、临时配置删掉。
	rec.mu.Lock()
	dupCmd, dupCfg := rec.dupCmd, rec.dupCfg
	rec.mu.Unlock()
	if dupCmd == nil || dupCmd.ProcessState == nil {
		t.Fatal("duplicate-exit proxy process was not killed and waited")
	}
	if _, err := os.Stat(dupCfg); !os.IsNotExist(err) {
		t.Fatalf("duplicate-exit proxy config not removed: %v", err)
	}
}

func TestOpenUsedEnvDuplicateExitNoSilentSwap(t *testing.T) {
	rec := &exitRecorder{}
	a, h := exitTestApp(t, fakeSixNodes(), 2, map[string]string{"192.0.2.1": "203.0.113.50"}, rec)
	otherID, _ := bindEnvIndex(t, a, 0, "192.0.2.6", true)
	seedRunning(a, otherID, "203.0.113.50")
	envID, origKey := bindEnvIndex(t, a, 1, "192.0.2.1", true)

	code, out := post(t, h, "/api/envs/open", map[string]any{"id": envID})
	if code != 400 || out["code"] != "exit_ip_duplicate_used_env" {
		t.Fatalf("used env duplicate exit: %d %v", code, out)
	}
	if !strings.Contains(out["error"].(string), "出口 IP") || !strings.Contains(out["error"].(string), "自动换一个可用节点") {
		t.Fatalf("error should be plain Chinese with one-click hint: %v", out)
	}
	if len(rec.triedList()) != 1 {
		t.Fatalf("used env must only try its own node, tried=%v", rec.triedList())
	}
	a.st.mu.Lock()
	_, running := a.st.running[envID]
	nodeKey := a.st.data.Envs[1].NodeKey
	a.st.mu.Unlock()
	if running || nodeKey != origKey {
		t.Fatal("used env must not open or silently rebind on duplicate exit")
	}
	// 用户点一键自动换：换到出口不同的节点打开。
	code, out = post(t, h, "/api/envs/open", map[string]any{"id": envID, "autoSwap": true})
	if code != 200 || out["swapped"] != true || out["exitIp"] == "203.0.113.50" {
		t.Fatalf("autoSwap after duplicate exit: %d %v", code, out)
	}
}

func TestOpenSameEndpointAndSameServerDedup(t *testing.T) {
	content := strings.Join([]string{
		"ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@198.51.100.1:8388#%E7%94%B2",
		"ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@198.51.100.1:8389#%E4%B9%99",
		"ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@198.51.100.1:8388#%E4%B8%99",
		"ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@198.51.100.2:8388#%E4%B8%81",
	}, "\n")
	rec := &exitRecorder{}
	a, h := exitTestApp(t, content, 2, map[string]string{
		"198.51.100.1": "203.0.113.50",
		"198.51.100.2": "203.0.113.60",
	}, rec)
	otherID, _ := bindEnvIndex(t, a, 0, "198.51.100.2", true)
	// 另一个环境已运行但出口是 .50（与 .1 入口实测相同）。
	seedRunning(a, otherID, "203.0.113.50")
	envID, _ := bindEnvIndex(t, a, 1, "198.51.100.1", false)
	// 环境 1 绑的是同入口两个节点之一；把另一个同入口节点也算 free，
	// 打开时同入口只试一个、同 server 不同 port 在测出重复后跳过，
	// 应直接试到不同 server 的节点成功。
	// 但 .2 节点已被环境 0 占用不能共用，所以先释放占用：
	a.st.mu.Lock()
	a.st.data.Envs[0].NodeKey = ""
	a.st.mu.Unlock()

	code, out := post(t, h, "/api/envs/open", map[string]any{"id": envID})
	if code != 200 || out["exitIp"] != "203.0.113.60" {
		t.Fatalf("should open via different server: %d %v tried=%v", code, out, rec.triedList())
	}
	tried := rec.triedList()
	if len(tried) != 2 || tried[1] != "198.51.100.2:8388" {
		t.Fatalf("same endpoint/server candidates must be skipped, tried=%v", tried)
	}
}

func seedNodeExits(a *app, byServer map[string]string, at time.Time) {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	if a.st.data.NodeExits == nil {
		a.st.data.NodeExits = map[string]NodeExitInfo{}
	}
	for _, n := range a.st.allNodesLocked() {
		if ip, ok := byServer[n.Node.Server]; ok {
			a.st.data.NodeExits[n.Key] = NodeExitInfo{IP: ip, Loc: "HK", At: at.Format(time.RFC3339)}
		}
	}
}

func TestKnownExitCacheAvoidanceAndRelax(t *testing.T) {
	// 避让：已知出口都与已运行环境相同的节点不试，只试已知不同的。
	rec := &exitRecorder{}
	a, h := exitTestApp(t, fakeSixNodes(), 2, map[string]string{
		"192.0.2.1": "203.0.113.50", "192.0.2.2": "203.0.113.50",
		"192.0.2.3": "203.0.113.50", "192.0.2.4": "203.0.113.50",
		"192.0.2.5": "203.0.113.50", "192.0.2.6": "203.0.113.60",
	}, rec)
	otherID, _ := bindEnvIndex(t, a, 0, "192.0.2.5", true)
	seedRunning(a, otherID, "203.0.113.50")
	envID, _ := bindEnvIndex(t, a, 1, "192.0.2.1", false)
	seedNodeExits(a, map[string]string{
		"192.0.2.1": "203.0.113.50", "192.0.2.2": "203.0.113.50",
		"192.0.2.3": "203.0.113.50", "192.0.2.4": "203.0.113.50",
		"192.0.2.6": "203.0.113.60",
	}, time.Now())
	// .6 被环境 0 占用的话不能用；环境 0 改绑 .5 后 .6 空闲。
	code, out := post(t, h, "/api/envs/open", map[string]any{"id": envID})
	if code != 200 || out["exitIp"] != "203.0.113.60" {
		t.Fatalf("known-exit avoidance open: %d %v tried=%v", code, out, rec.triedList())
	}
	if tried := rec.triedList(); len(tried) != 1 || tried[0] != "192.0.2.6:8388" {
		t.Fatalf("known duplicate nodes must not be tried first, tried=%v", tried)
	}
	if !strings.Contains(out["notice"].(string), "出口 IP 和已打开的环境一样") {
		t.Fatalf("notice should explain avoidance swap: %v", out["notice"])
	}

	// 放宽：全部候选已知出口都重复时仍重试（出口可能已变），
	// 实测不同就打开并更新缓存，不永久排除。
	rec2 := &exitRecorder{}
	a2, h2 := exitTestApp(t, fakeSixNodes(), 2, map[string]string{
		"192.0.2.1": "203.0.113.70", // 出口已变，不再是缓存里的 .50
	}, rec2)
	other2, _ := bindEnvIndex(t, a2, 0, "192.0.2.5", true)
	seedRunning(a2, other2, "203.0.113.50")
	env2, key2 := bindEnvIndex(t, a2, 1, "192.0.2.1", false)
	allDup := map[string]string{}
	for i := 1; i <= 6; i++ {
		allDup[fmt.Sprintf("192.0.2.%d", i)] = "203.0.113.50"
	}
	seedNodeExits(a2, allDup, time.Now())
	code, out = post(t, h2, "/api/envs/open", map[string]any{"id": env2})
	if code != 200 || out["exitIp"] != "203.0.113.70" || out["swapped"] == true {
		t.Fatalf("relaxed retry should open on changed exit: %d %v tried=%v", code, out, rec2.triedList())
	}
	a2.st.mu.Lock()
	cached := a2.st.data.NodeExits[key2]
	a2.st.mu.Unlock()
	if cached.IP != "203.0.113.70" {
		t.Fatalf("cache should update to measured exit: %+v", cached)
	}

	// 缓存过期后不再避让。
	a2.st.mu.Lock()
	expired := a2.st.knownNodeExitLocked(key2, time.Now().Add(nodeExitCacheTTL+time.Hour))
	a2.st.mu.Unlock()
	if expired != "" {
		t.Fatalf("expired cache must be ignored, got %q", expired)
	}
}

func TestCreateEnvsAvoidKnownDuplicateExits(t *testing.T) {
	a, h := testApp(t)
	post(t, h, "/api/import", map[string]any{"content": fakeSixNodes()})
	seedNodeExits(a, map[string]string{
		"192.0.2.1": "203.0.113.50", "192.0.2.2": "203.0.113.50",
		"192.0.2.3": "203.0.113.50", "192.0.2.4": "203.0.113.51",
		"192.0.2.5": "203.0.113.52", "192.0.2.6": "203.0.113.53",
	}, time.Now())
	code, out := post(t, h, "/api/envs/create", map[string]any{"count": 4})
	if code != 200 {
		t.Fatalf("create 4: %d %v", code, out)
	}
	a.st.mu.Lock()
	seen := map[string]bool{}
	for _, e := range a.st.data.Envs {
		ip := a.st.knownNodeExitLocked(e.NodeKey, time.Now())
		if ip == "" || seen[ip] {
			a.st.mu.Unlock()
			t.Fatalf("created envs must avoid known duplicate exits, env=%+v ip=%q seen=%v", e, ip, seen)
		}
		seen[ip] = true
	}
	a.st.mu.Unlock()
	if len(seen) != 4 {
		t.Fatalf("expected 4 distinct known exits, got %v", seen)
	}
}

func TestCloseReleasesExitIP(t *testing.T) {
	rec := &exitRecorder{}
	a, h := exitTestApp(t, fakeSixNodes(), 2, map[string]string{
		"192.0.2.1": "203.0.113.50", "192.0.2.2": "203.0.113.50",
	}, rec)
	env0, _ := bindEnvIndex(t, a, 0, "192.0.2.1", false)
	env1, _ := bindEnvIndex(t, a, 1, "192.0.2.2", false)
	code, out := post(t, h, "/api/envs/open", map[string]any{"id": env0})
	if code != 200 || out["exitIp"] != "203.0.113.50" {
		t.Fatalf("open env0: %d %v", code, out)
	}
	post(t, h, "/api/envs/close", map[string]any{"id": env0})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		a.st.mu.Lock()
		_, still := a.st.running[env0]
		a.st.mu.Unlock()
		if !still {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	a.st.mu.Lock()
	_, still := a.st.running[env0]
	a.st.mu.Unlock()
	if still {
		t.Fatal("closed env still running")
	}
	// 出口已释放：另一个环境用同出口节点可直接打开，不必换。
	code, out = post(t, h, "/api/envs/open", map[string]any{"id": env1})
	if code != 200 || out["exitIp"] != "203.0.113.50" || out["swapped"] == true {
		t.Fatalf("open env1 after close should reuse released exit: %d %v", code, out)
	}
}

func postRaw(h http.Handler, path string, body any) (int, map[string]any) {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", path, bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestConcurrentOpenNoSameExit(t *testing.T) {
	rec := &exitRecorder{delay: 60 * time.Millisecond}
	a, h := exitTestApp(t, fakeSixNodes(), 2, map[string]string{
		"192.0.2.1": "203.0.113.50", "192.0.2.2": "203.0.113.50",
	}, rec)
	env0, _ := bindEnvIndex(t, a, 0, "192.0.2.1", false)
	env1, _ := bindEnvIndex(t, a, 1, "192.0.2.2", false)
	type result struct {
		code int
		out  map[string]any
	}
	results := make(chan result, 2)
	for _, id := range []string{env0, env1} {
		go func(id string) {
			code, out := postRaw(h, "/api/envs/open", map[string]any{"id": id})
			results <- result{code, out}
		}(id)
	}
	r1, r2 := <-results, <-results
	if r1.code != 200 || r2.code != 200 {
		t.Fatalf("concurrent opens should both succeed: %v %v", r1, r2)
	}
	if r1.out["exitIp"] == r2.out["exitIp"] {
		t.Fatalf("concurrent opens got same exit IP: %v %v", r1.out, r2.out)
	}
	swapped := 0
	for _, r := range []result{r1, r2} {
		if r.out["swapped"] == true {
			swapped++
		}
	}
	if swapped != 1 {
		t.Fatalf("exactly one concurrent open should swap away from duplicate, swapped=%d", swapped)
	}
}

func TestStateDuplicateExitWarningAndPanel(t *testing.T) {
	rec := &exitRecorder{}
	a, h := exitTestApp(t, fakeSixNodes(), 2, nil, rec)
	env0, _ := bindEnvIndex(t, a, 0, "192.0.2.1", true)
	env1, _ := bindEnvIndex(t, a, 1, "192.0.2.2", true)
	seedRunning(a, env0, "203.0.113.50")
	seedRunning(a, env1, "203.0.113.50")
	req := httptest.NewRequest("GET", "/api/state", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var state map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	dups := 0
	for _, e := range state["envs"].([]any) {
		if e.(map[string]any)["duplicateExit"] == true {
			dups++
		}
	}
	if dups != 2 {
		t.Fatalf("both duplicate running envs should be flagged, dups=%d state=%v", dups, state["envs"])
	}
	html := string(panelHTML)
	for _, want := range []string{"duplicateExit", "exit_ip_duplicate_used_env", "出口 IP 和别的已打开环境一样"} {
		if !strings.Contains(html, want) {
			t.Errorf("panel missing %q", want)
		}
	}
	if AppVersion != "0.1.12" {
		t.Fatalf("version not bumped: %s", AppVersion)
	}
	if decideInstanceAction("0.1.6", AppVersion, true) != actionPromptReplace {
		t.Fatal("old version running + new version double-click should prompt replace")
	}
}
