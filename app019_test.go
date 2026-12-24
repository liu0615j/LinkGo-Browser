package main

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

// 0.1.9 给「节点没了」的环境批量自动分配节点：tai 真机导入/
// 更新都成功，但新一批节点名全变了，6 个环境仍是红字
// 「节点没了」。面板按钮点一次全分好（优先同国家），导入/
// 更新成功后也会自动补分；不打开窗口、不共用、不直连兜底。
// 全部假数据。

func fakeNodeLine(server, name string) string {
	return "ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@" + server + ":8388#" + name
}

func addMissingEnv(a *app, name, country, lang, tz string, opened bool) {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	a.st.data.Envs = append(a.st.data.Envs, Env{
		ID: newID(), Name: name, Country: country,
		NodeKey: "gone-" + name, NodeName: "旧节点-" + name,
		OpenedOnce: opened,
		Fingerprint: Fingerprint{
			Language: lang, Languages: []string{lang},
			Timezone: tz, ScreenW: 1920, ScreenH: 1080,
		},
	})
	_ = a.st.saveLocked()
}

func TestVersion019(t *testing.T) {
	if AppVersion != "0.1.13" {
		t.Fatalf("version not bumped: %s", AppVersion)
	}
	if decideInstanceAction("0.1.8", AppVersion, true) != actionPromptReplace {
		t.Fatal("0.1.8 running + 0.1.9 double-click should prompt replace")
	}
}

func TestAssignMissingSameCountryFirst(t *testing.T) {
	// tai 的情形：韩国环境 4 个、日本 1 个、香港 1 个，节点够。
	a, h := testApp(t)
	nodes := strings.Join([]string{
		fakeNodeLine("192.0.2.1", "韩国-01"), fakeNodeLine("192.0.2.2", "韩国-02"),
		fakeNodeLine("192.0.2.3", "韩国-03"), fakeNodeLine("192.0.2.4", "韩国-04"),
		fakeNodeLine("192.0.2.5", "日本-01"), fakeNodeLine("192.0.2.6", "香港-01"),
		fakeNodeLine("192.0.2.7", "美国-01"),
	}, "\n")
	if code, out := post(t, h, "/api/import", map[string]any{"content": nodes}); code != 200 {
		t.Fatalf("import: %d %v", code, out)
	}
	// 环境1/2 有 Country；环境3/6 只有指纹（旧版环境）；都打开过。
	addMissingEnv(a, "环境 1", "韩国", "ko-KR", "Asia/Seoul", true)
	addMissingEnv(a, "环境 2", "韩国", "ko-KR", "Asia/Seoul", true)
	addMissingEnv(a, "环境 3", "", "ko-KR", "Asia/Seoul", true)
	addMissingEnv(a, "环境 4", "日本", "ja-JP", "Asia/Tokyo", true)
	addMissingEnv(a, "环境 5", "香港", "zh-HK", "Asia/Hong_Kong", true)
	addMissingEnv(a, "环境 6", "", "ko-KR", "Asia/Seoul", true)

	code, out := post(t, h, "/api/envs/assign-missing", map[string]any{})
	if code != 200 || out["assignedEnvs"].(float64) != 6 || out["assignRemaining"].(float64) != 0 {
		t.Fatalf("assign-missing: %d %v", code, out)
	}
	envs := envNodeKeys(t, a)
	seen := map[string]bool{}
	wantCountry := []string{"韩国", "韩国", "韩国", "日本", "香港", "韩国"}
	for i, e := range envs {
		if e.NodeKey == "" || seen[e.NodeKey] {
			t.Fatalf("env %s must hold a distinct node: %+v", e.Name, envs)
		}
		seen[e.NodeKey] = true
		if e.Country != wantCountry[i] {
			t.Fatalf("env %s should get %s node, got country=%s node=%s", e.Name, wantCountry[i], e.Country, e.NodeName)
		}
	}
	// 打开过的环境指纹语言/时区没被改。
	if envs[3].Fingerprint.Language != "ja-JP" || envs[4].Fingerprint.Timezone != "Asia/Hong_Kong" {
		t.Fatalf("fingerprint locale must stay: %+v", envs)
	}
	_, state := stateRaw(t, h)
	for _, e := range state["envs"].([]any) {
		m := e.(map[string]any)
		if m["nodeMissing"] == true || m["nodeName"] == "" {
			t.Fatalf("no env should stay nodeMissing, node name must show: %v", m)
		}
	}
	// 再点一次：没有没节点的环境，什么都不分。
	code, out = post(t, h, "/api/envs/assign-missing", map[string]any{})
	if code != 200 || out["assignedEnvs"].(float64) != 0 || out["assignRemaining"].(float64) != 0 {
		t.Fatalf("second assign should be no-op: %d %v", code, out)
	}
}

func TestAssignMissingCrossCountryWhenSameCountryShort(t *testing.T) {
	a, h := testApp(t)
	nodes := fakeNodeLine("192.0.2.1", "韩国-01") + "\n" + fakeNodeLine("192.0.2.2", "日本-01")
	post(t, h, "/api/import", map[string]any{"content": nodes})
	addMissingEnv(a, "环境 1", "韩国", "ko-KR", "Asia/Seoul", true)
	addMissingEnv(a, "环境 2", "韩国", "ko-KR", "Asia/Seoul", true)

	code, out := post(t, h, "/api/envs/assign-missing", map[string]any{})
	if code != 200 || out["assignedEnvs"].(float64) != 2 || out["assignRemaining"].(float64) != 0 {
		t.Fatalf("assign-missing: %d %v", code, out)
	}
	changed := 0
	for _, x := range out["assigned"].([]any) {
		m := x.(map[string]any)
		if m["countryChanged"] == true {
			changed++
			if m["fromCountry"] != "韩国" || m["toCountry"] != "日本" {
				t.Fatalf("changed assignment should say 韩国->日本: %v", m)
			}
		}
	}
	if changed != 1 {
		t.Fatalf("exactly one env should change country: %v", out["assigned"])
	}
	// 换了国家的打开过环境，语言/时区保持不变。
	for _, e := range envNodeKeys(t, a) {
		if e.Fingerprint.Language != "ko-KR" || e.Fingerprint.Timezone != "Asia/Seoul" {
			t.Fatalf("opened env locale must not change: %+v", e)
		}
	}
}

func TestAssignMissingPartialWhenNodesShort(t *testing.T) {
	a, h := testApp(t)
	post(t, h, "/api/import", map[string]any{"content": fakeNodeLine("192.0.2.1", "韩国-01")})
	for i := 1; i <= 3; i++ {
		addMissingEnv(a, fmt.Sprintf("环境 %d", i), "韩国", "ko-KR", "Asia/Seoul", true)
	}
	code, out := post(t, h, "/api/envs/assign-missing", map[string]any{})
	if code != 200 || out["assignedEnvs"].(float64) != 1 || out["assignRemaining"].(float64) != 2 {
		t.Fatalf("partial assign: %d %v", code, out)
	}
	_, state := stateRaw(t, h)
	missing := 0
	for _, e := range state["envs"].([]any) {
		if e.(map[string]any)["nodeMissing"] == true {
			missing++
		}
	}
	if missing != 2 {
		t.Fatalf("2 envs should stay nodeMissing: %v", state["envs"])
	}
}

func TestAssignMissingLeavesDirectAndBoundEnvsAlone(t *testing.T) {
	a, h := testApp(t)
	nodes := strings.Join([]string{
		fakeNodeLine("192.0.2.1", "韩国-01"), fakeNodeLine("192.0.2.2", "韩国-02"),
		fakeNodeLine("192.0.2.3", "韩国-03"),
	}, "\n")
	post(t, h, "/api/import", map[string]any{"content": nodes})
	post(t, h, "/api/envs/create", map[string]any{"count": 1})
	post(t, h, "/api/envs/create", map[string]any{"count": 1, "direct": true})
	before := envNodeKeys(t, a)
	addMissingEnv(a, "环境 9", "韩国", "ko-KR", "Asia/Seoul", true)

	code, out := post(t, h, "/api/envs/assign-missing", map[string]any{})
	if code != 200 || out["assignedEnvs"].(float64) != 1 {
		t.Fatalf("assign-missing: %d %v", code, out)
	}
	after := envNodeKeys(t, a)
	if after[0].NodeKey != before[0].NodeKey {
		t.Fatal("env with a node must not be reassigned")
	}
	if !after[1].Direct || after[1].NodeKey != "" {
		t.Fatalf("direct env must stay direct: %+v", after[1])
	}
	if after[2].NodeKey == "" || after[2].NodeKey == after[0].NodeKey {
		t.Fatalf("missing env should get its own node: %+v", after)
	}
}

func TestAssignMissingPrefersAliveNodeOverDeadSameCountry(t *testing.T) {
	a, h := testApp(t)
	nodes := strings.Join([]string{
		fakeNodeLine("192.0.2.1", "韩国-死"), fakeNodeLine("192.0.2.2", "韩国-活"),
		fakeNodeLine("192.0.2.3", "日本-活"),
	}, "\n")
	post(t, h, "/api/import", map[string]any{"content": nodes})
	// 标延迟：韩国-死测不通，韩国-活测通。
	a.st.mu.Lock()
	for _, n := range a.st.allNodesLocked() {
		switch n.Node.Name {
		case "韩国-死":
			a.st.data.Delays[n.Key] = DelayInfo{State: "timeout"}
		case "韩国-活":
			a.st.data.Delays[n.Key] = DelayInfo{State: "ok", MS: 120}
		}
	}
	a.st.mu.Unlock()
	addMissingEnv(a, "环境 1", "韩国", "ko-KR", "Asia/Seoul", true)

	code, out := post(t, h, "/api/envs/assign-missing", map[string]any{})
	if code != 200 || out["assignedEnvs"].(float64) != 1 {
		t.Fatalf("assign-missing: %d %v", code, out)
	}
	if got := envNodeKeys(t, a)[0].NodeName; got != "韩国-活" {
		t.Fatalf("should prefer alive same-country node, got %s", got)
	}
}

func TestImportAutoAssignsMissingEnvs(t *testing.T) {
	// 导入成功后自动补分，不用再点按钮（按钮是给节点已导入
	// 好、只差分配的情形）。
	a, h := testApp(t)
	addMissingEnv(a, "环境 1", "韩国", "ko-KR", "Asia/Seoul", true)
	code, out := post(t, h, "/api/import", map[string]any{
		"content": fakeNodeLine("192.0.2.1", "韩国-新01") + "\n" + fakeNodeLine("192.0.2.2", "日本-新01"),
	})
	if code != 200 || out["assignedEnvs"].(float64) != 1 || out["assignRemaining"].(float64) != 0 {
		t.Fatalf("import should auto-assign missing env: %d %v", code, out)
	}
	if got := envNodeKeys(t, a)[0]; got.NodeName != "韩国-新01" {
		t.Fatalf("auto-assign should prefer same country, got %+v", got)
	}
}

func TestPanelHasAssignMissingButton(t *testing.T) {
	_, h := testApp(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	body := rec.Body.String()
	for _, want := range []string{"给没节点的环境自动分配节点", "missingBar", "assign-missing"} {
		if !strings.Contains(body, want) {
			t.Fatalf("panel missing %q", want)
		}
	}
}
