package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 0.1.11 环境重置 + 新建补空号：tai 问环境怎么重置，要清掉
// 登录变回刚建的样子；又指出环境号一直往后排（删了环境3
// 新建变环境7），要先补空号。全部假数据。

func TestVersion0111(t *testing.T) {
	if AppVersion != "0.1.13" {
		t.Fatalf("version not bumped: %s", AppVersion)
	}
	if decideInstanceAction("0.1.10", AppVersion, true) != actionPromptReplace {
		t.Fatal("0.1.10 running + 0.1.11 double-click should prompt replace")
	}
}

func importFakeNodes(t *testing.T, h http.Handler, count int) {
	t.Helper()
	lines := make([]string, 0, count)
	for i := 1; i <= count; i++ {
		lines = append(lines, fakeNodeLine(fmt.Sprintf("192.0.2.%d", i), fmt.Sprintf("韩国-%02d", i)))
	}
	if code, out := post(t, h, "/api/import", map[string]any{"content": strings.Join(lines, "\n")}); code != 200 {
		t.Fatalf("import: %d %v", code, out)
	}
}

func envNums(a *app) []int {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	nums := make([]int, 0, len(a.st.data.Envs))
	for _, e := range a.st.data.Envs {
		nums = append(nums, e.Num)
	}
	return nums
}

func findEnvByNum(t *testing.T, a *app, num int) Env {
	t.Helper()
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	for _, e := range a.st.data.Envs {
		if e.Num == num {
			return e
		}
	}
	t.Fatalf("env num %d not found, have %v", num, a.st.data.Envs)
	return Env{}
}

func TestResetEnvClearsLoginKeepsIdentity(t *testing.T) {
	a, h := testApp(t)
	importFakeNodes(t, h, 3)
	if code, out := post(t, h, "/api/envs/create", map[string]any{"count": 2}); code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	env := findEnvByNum(t, a, 1)
	// 备注/分组/打开过/上次出口都记上，模拟用过一段时间的环境。
	a.st.mu.Lock()
	e := a.findEnvLocked(env.ID)
	e.Note = "登的是测试账号"
	e.Group = "工作"
	e.OpenedOnce = true
	e.LastExitIP = "203.0.113.9"
	e.LastExitLoc = "KR"
	fpBefore := e.Fingerprint
	nodeKeyBefore, nodeNameBefore := e.NodeKey, e.NodeName
	_ = a.st.saveLocked()
	a.st.mu.Unlock()
	// 浏览器目录里放假登录数据。
	profileDir := filepath.Join(a.st.dir, "profiles", env.ID)
	if err := os.MkdirAll(filepath.Join(profileDir, "Default"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"Default/Cookies", "Default/History", "start.html"} {
		if err := os.WriteFile(filepath.Join(profileDir, f), []byte("fake-login"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	code, out := post(t, h, "/api/envs/reset", map[string]any{"id": env.ID})
	if code != 200 || out["ok"] != true || out["wasRunning"] != false {
		t.Fatalf("reset: %d %v", code, out)
	}
	// 登录数据全清，目录还在但是空的。
	entries, err := os.ReadDir(profileDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("profile must be empty after reset: entries=%v err=%v", entries, err)
	}
	after := findEnvByNum(t, a, 1)
	if after.ID != env.ID || after.Name != "环境 1" || after.Note != "登的是测试账号" ||
		after.Group != "工作" || after.NodeKey != nodeKeyBefore || after.NodeName != nodeNameBefore {
		t.Fatalf("reset must keep num/name/note/group/node: %+v", after)
	}
	if after.Fingerprint.CanvasSeed != fpBefore.CanvasSeed ||
		after.Fingerprint.AudioSeed != fpBefore.AudioSeed ||
		after.Fingerprint.UserAgent != fpBefore.UserAgent {
		t.Fatalf("reset must keep fingerprint: %+v vs %+v", after.Fingerprint, fpBefore)
	}
	if after.OpenedOnce || after.LastExitIP != "" || after.LastExitLoc != "" {
		t.Fatalf("reset must look newly created: %+v", after)
	}
	// 别的环境不受影响。
	other := findEnvByNum(t, a, 2)
	if other.NodeKey == "" || other.NodeKey == after.NodeKey {
		t.Fatalf("other env must keep its own node: %+v", other)
	}
}

func TestResetRunningEnvAutoCloses(t *testing.T) {
	a, h := testApp(t)
	importFakeNodes(t, h, 2)
	if code, out := post(t, h, "/api/envs/create", map[string]any{"count": 1}); code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	env := findEnvByNum(t, a, 1)
	profileDir := filepath.Join(a.st.dir, "profiles", env.ID)
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "Cookies"), []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 假装环境正开着（假浏览器进程）。
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	a.st.mu.Lock()
	a.st.running[env.ID] = &runningEnv{EnvID: env.ID, Browser: cmd}
	a.st.mu.Unlock()

	code, out := post(t, h, "/api/envs/reset", map[string]any{"id": env.ID})
	if code != 200 || out["wasRunning"] != true {
		t.Fatalf("reset running env: %d %v", code, out)
	}
	a.st.mu.Lock()
	_, stillRunning := a.st.running[env.ID]
	a.st.mu.Unlock()
	if stillRunning {
		t.Fatal("reset must close the running env")
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("browser process must be killed by reset")
	}
	entries, err := os.ReadDir(profileDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("profile must be empty after reset: entries=%v err=%v", entries, err)
	}
}

func TestResetMissingEnvErrors(t *testing.T) {
	_, h := testApp(t)
	code, out := post(t, h, "/api/envs/reset", map[string]any{"id": "no-such-env"})
	if code != 400 || !strings.Contains(out["error"].(string), "已经不在了") {
		t.Fatalf("reset missing env must error plainly: %d %v", code, out)
	}
}

func TestCreateFillsFreeNumFirst(t *testing.T) {
	a, h := testApp(t)
	importFakeNodes(t, h, 8)
	if code, out := post(t, h, "/api/envs/create", map[string]any{"count": 6}); code != 200 {
		t.Fatalf("create 6: %d %v", code, out)
	}
	env3 := findEnvByNum(t, a, 3)
	// 环境 3 目录里放假登录数据，删掉后补号的新环境不能串到。
	profileDir := filepath.Join(a.st.dir, "profiles", env3.ID)
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "Cookies"), []byte("old-login"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := post(t, h, "/api/envs/delete", map[string]any{"id": env3.ID}); code != 200 {
		t.Fatalf("delete env3: %d %v", code, out)
	}
	if code, out := post(t, h, "/api/envs/create", map[string]any{"count": 1}); code != 200 {
		t.Fatalf("create after delete: %d %v", code, out)
	}
	nums := envNums(a)
	if fmt.Sprint(nums) != "[1 2 3 4 5 6]" {
		t.Fatalf("new env must fill free num 3, not 7: %v", nums)
	}
	newEnv3 := findEnvByNum(t, a, 3)
	if newEnv3.Name != "环境 3" || newEnv3.ID == env3.ID {
		t.Fatalf("filled env must be a fresh 环境 3: %+v", newEnv3)
	}
	// 补号环境目录干净，不串旧环境登录数据。
	entries, err := os.ReadDir(filepath.Join(a.st.dir, "profiles", newEnv3.ID))
	if err == nil && len(entries) != 0 {
		t.Fatalf("filled env profile must be clean: %v", entries)
	}
}

func TestCreateBatchFillsFreeNumsThenContinues(t *testing.T) {
	a, h := testApp(t)
	importFakeNodes(t, h, 10)
	if code, out := post(t, h, "/api/envs/create", map[string]any{"count": 5}); code != 200 {
		t.Fatalf("create 5: %d %v", code, out)
	}
	for _, num := range []int{2, 4} {
		env := findEnvByNum(t, a, num)
		if code, out := post(t, h, "/api/envs/delete", map[string]any{"id": env.ID}); code != 200 {
			t.Fatalf("delete env%d: %d %v", num, code, out)
		}
	}
	// 批量建 4 个：先补 2、4，再续 6、7，不重号。
	if code, out := post(t, h, "/api/envs/create", map[string]any{"count": 4}); code != 200 {
		t.Fatalf("batch create: %d %v", code, out)
	}
	nums := envNums(a)
	if fmt.Sprint(nums) != "[1 2 3 4 5 6 7]" {
		t.Fatalf("batch must fill free nums then continue: %v", nums)
	}
	seen := map[int]bool{}
	for _, n := range nums {
		if seen[n] {
			t.Fatalf("duplicate env num: %v", nums)
		}
		seen[n] = true
	}
}

func TestBackfillEnvNumsFromOldData(t *testing.T) {
	dir := t.TempDir()
	// 旧版数据：没有 num，环境 3 被删过（NextNum=7），
	// 一个改过名，一个名字和别人重号。
	old := `{"sources":[],"delays":{},"nextNum":7,"envs":[` +
		`{"id":"aaa","name":"环境 1","direct":true,"nodeKey":"","nodeName":"","country":"","fingerprint":{},"createdAt":""},` +
		`{"id":"bbb","name":"环境 2","direct":true,"nodeKey":"","nodeName":"","country":"","fingerprint":{},"createdAt":""},` +
		`{"id":"ccc","name":"我的工作号","direct":true,"nodeKey":"","nodeName":"","country":"","fingerprint":{},"createdAt":""},` +
		`{"id":"ddd","name":"环境 2","direct":true,"nodeKey":"","nodeName":"","country":"","fingerprint":{},"createdAt":""},` +
		`{"id":"eee","name":"环境 6","direct":true,"nodeKey":"","nodeName":"","country":"","fingerprint":{},"createdAt":""}]}`
	if err := os.WriteFile(filepath.Join(dir, "data.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Env{}
	for _, e := range st.data.Envs {
		byID[e.ID] = e
	}
	if byID["aaa"].Num != 1 || byID["bbb"].Num != 2 || byID["eee"].Num != 6 {
		t.Fatalf("auto names must backfill their nums: %+v", byID)
	}
	// 改过名和重号的各分一个空号，名字不动，号码不重复。
	if byID["ccc"].Name != "我的工作号" || byID["ccc"].Num == 0 {
		t.Fatalf("renamed env keeps name, gets a num: %+v", byID["ccc"])
	}
	seen := map[int]bool{}
	for _, e := range st.data.Envs {
		if seen[e.Num] {
			t.Fatalf("duplicate num after backfill: %+v", st.data.Envs)
		}
		seen[e.Num] = true
	}
	// 下一个新建先补最小空号。
	free := st.allocateEnvNumsLocked(1)[0]
	for n := 1; ; n++ {
		if !seen[n] {
			if free != n {
				t.Fatalf("next num must be smallest free %d, got %d", n, free)
			}
			break
		}
	}
}

func TestPanelHasResetButton(t *testing.T) {
	_, h := testApp(t)
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	panel := rec.Body.String()
	for _, want := range []string{
		`data-act="reset-env"`, ">重置</button>",
		"会清掉这个环境的登录、Cookie 和浏览记录",
		"环境号、名字、备注、分组和节点都保留",
		"环境正开着会先自动关闭",
		"/api/envs/reset",
	} {
		if !strings.Contains(panel, want) {
			t.Fatalf("panel missing %q", want)
		}
	}
}
