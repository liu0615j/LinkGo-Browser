package main

import (
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"linkgobrowser/internal/configimport"
)

// 0.1.10 节点列表显示真出口 + 一键测全部节点出口：tai 说
// 节点不显示出口、不知道哪个是哪个。展开订阅「出口」一列
// 显示实测国家+IP / 未测 / 连不上；按钮逐个真连测出口。
// 全部假数据。

func TestVersion0110(t *testing.T) {
	if AppVersion != "0.1.10" {
		t.Fatalf("version not bumped: %s", AppVersion)
	}
	if decideInstanceAction("0.1.9", AppVersion, true) != actionPromptReplace {
		t.Fatal("0.1.9 running + 0.1.10 double-click should prompt replace")
	}
}

func seedExit(t *testing.T, a *app, server string, info NodeExitInfo) {
	t.Helper()
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	for _, n := range a.st.allNodesLocked() {
		if n.Node.Server == server {
			if info.At == "" {
				info.At = time.Now().Format(time.RFC3339)
			}
			a.st.data.NodeExits[n.Key] = info
			_ = a.st.saveLocked()
			return
		}
	}
	t.Fatalf("node %s not found", server)
}

func TestStateShowsNodeExitsAndPanel(t *testing.T) {
	a, h := testApp(t)
	nodes := strings.Join([]string{
		fakeNodeLine("192.0.2.1", "韩国-01"),
		fakeNodeLine("192.0.2.2", "日本-01"),
		fakeNodeLine("192.0.2.3", "美国-01"),
	}, "\n")
	if code, out := post(t, h, "/api/import", map[string]any{"content": nodes}); code != 200 {
		t.Fatalf("import: %d %v", code, out)
	}
	seedExit(t, a, "192.0.2.1", NodeExitInfo{State: "ok", IP: "203.0.113.7", Loc: "KR"})
	seedExit(t, a, "192.0.2.2", NodeExitInfo{State: "failed"})

	_, state := stateRaw(t, h)
	byName := map[string]map[string]any{}
	for _, n := range state["nodes"].([]any) {
		m := n.(map[string]any)
		byName[m["name"].(string)] = m
	}
	kr := byName["韩国-01"]
	if kr["exitState"] != "ok" || kr["exitIp"] != "203.0.113.7" ||
		kr["exitLoc"] != "KR" || kr["exitCountry"] != "韩国" {
		t.Fatalf("measured exit must show in state: %v", kr)
	}
	if byName["日本-01"]["exitState"] != "failed" {
		t.Fatalf("failed exit must be marked: %v", byName["日本-01"])
	}
	if _, ok := byName["美国-01"]["exitState"]; ok {
		t.Fatalf("untested node must have no exitState （面板显示未测）: %v", byName["美国-01"])
	}
	// 面板含出口列与测出口按钮，确切文字。
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	panel := rec.Body.String()
	for _, want := range []string{"出口（实测）", "测全部节点出口", "测出口中", "未测", "连不上"} {
		if !strings.Contains(panel, want) {
			t.Fatalf("panel missing %q", want)
		}
	}
}

func TestMeasureAllExitsStoresAndCleansUp(t *testing.T) {
	a, h := testApp(t)
	// 含 hy2（UDP）节点：测延迟跳过它，测出口必须真测它。
	nodes := strings.Join([]string{
		fakeNodeLine("192.0.2.1", "韩国-01"),
		"hysteria2://fakepassword@192.0.2.2:443?sni=example.com#日本-HY2",
		fakeNodeLine("192.0.2.3", "美国-01"),
	}, "\n")
	if code, out := post(t, h, "/api/import", map[string]any{"content": nodes}); code != 200 {
		t.Fatalf("import: %d %v", code, out)
	}
	var mu sync.Mutex
	var cfgPaths []string
	var cmds []*exec.Cmd
	a.startProxyFn = func(node configimport.Node, timeout time.Duration) (*exec.Cmd, int, string, string, string, error) {
		if node.Server == "192.0.2.3" {
			return nil, 0, "", "", "", errors.New("节点连不通")
		}
		cfg, err := os.CreateTemp(t.TempDir(), "proxy-*.json")
		if err != nil {
			return nil, 0, "", "", "", err
		}
		_ = cfg.Close()
		cmd := exec.Command("sleep", "30")
		if err := cmd.Start(); err != nil {
			return nil, 0, "", "", "", err
		}
		mu.Lock()
		cfgPaths = append(cfgPaths, cfg.Name())
		cmds = append(cmds, cmd)
		mu.Unlock()
		if node.Server == "192.0.2.2" {
			return cmd, 19002, cfg.Name(), "203.0.113.8", "JP", nil
		}
		return cmd, 19001, cfg.Name(), "203.0.113.7", "KR", nil
	}
	code, out := post(t, h, "/api/nodes/exits", map[string]any{})
	if code != 200 || out["tested"].(float64) != 3 || out["reachable"].(float64) != 2 ||
		out["failed"].(float64) != 1 || out["remaining"].(float64) != 0 {
		t.Fatalf("measure exits: %d %v", code, out)
	}
	// 临时代理进程和配置都清理了，不留残留。
	for _, p := range cfgPaths {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("temp proxy config must be removed: %s", p)
		}
	}
	for _, cmd := range cmds {
		if cmd.ProcessState == nil {
			t.Fatal("temp proxy process must be killed and waited")
		}
	}
	// 结果存进 NodeExits，状态接口能看到（含 hy2 的真出口）。
	_, state := stateRaw(t, h)
	seen := map[string]string{}
	for _, n := range state["nodes"].([]any) {
		m := n.(map[string]any)
		seen[m["name"].(string)] = m["exitState"].(string)
		if m["name"] == "日本-HY2" && (m["exitIp"] != "203.0.113.8" || m["exitCountry"] != "日本") {
			t.Fatalf("hy2 exit must be measured and shown: %v", m)
		}
	}
	if seen["韩国-01"] != "ok" || seen["美国-01"] != "failed" {
		t.Fatalf("exit states wrong: %v", seen)
	}
}

func TestMeasureExitsConcurrentGuard(t *testing.T) {
	a, h := testApp(t)
	post(t, h, "/api/import", map[string]any{"content": fakeNodeLine("192.0.2.1", "韩国-01")})
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	a.startProxyFn = func(node configimport.Node, timeout time.Duration) (*exec.Cmd, int, string, string, string, error) {
		once.Do(func() { close(entered) })
		<-release
		return nil, 19001, "", "203.0.113.7", "KR", nil
	}
	done := make(chan int, 1)
	go func() {
		code, _ := post(t, h, "/api/nodes/exits", map[string]any{})
		done <- code
	}()
	<-entered
	code, out := post(t, h, "/api/nodes/exits", map[string]any{})
	if code != 400 || out["code"] != "exit_testing" {
		t.Fatalf("second measure while running must be blocked: %d %v", code, out)
	}
	close(release)
	if code := <-done; code != 200 {
		t.Fatalf("first measure should succeed: %d", code)
	}
}

func TestMeasuredCountryBeatsNameGuessInAssign(t *testing.T) {
	// 节点名字写日本、实测出口在韩国：给韩国环境补分时应按
	// 实测韩国分到它，而不是按名字当日本节点跳过。
	a, h := testApp(t)
	nodes := strings.Join([]string{
		fakeNodeLine("192.0.2.1", "日本-01"),
		fakeNodeLine("192.0.2.2", "美国-01"),
	}, "\n")
	post(t, h, "/api/import", map[string]any{"content": nodes})
	seedExit(t, a, "192.0.2.1", NodeExitInfo{State: "ok", IP: "203.0.113.7", Loc: "KR"})
	addMissingEnv(a, "环境 1", "韩国", "ko-KR", "Asia/Seoul", true)

	code, out := post(t, h, "/api/envs/assign-missing", map[string]any{})
	if code != 200 || out["assignedEnvs"].(float64) != 1 {
		t.Fatalf("assign-missing: %d %v", code, out)
	}
	envs := envNodeKeys(t, a)
	if envs[0].NodeName != "日本-01" || envs[0].Country != "韩国" {
		t.Fatalf("measured KR exit must win over name guess: %+v", envs[0])
	}
	assigned := out["assigned"].([]any)[0].(map[string]any)
	if assigned["countryChanged"] == true {
		t.Fatalf("measured same country must not report country change: %v", assigned)
	}
}
