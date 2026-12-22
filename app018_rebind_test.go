package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

// 0.1.8 恢复路径：订阅来源没了（删掉）但环境还在，重新导入
// 同一条订阅后新来源 ID 变了，环境要自动对回原来的节点，
// 不用逐个手动重新分配；两个环境不能抢同一个节点；直连不动。
// 全部假数据（假订阅服务器见 app017_test.go）。

func envNodeKeys(t *testing.T, a *app) []Env {
	t.Helper()
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	return append([]Env(nil), a.st.data.Envs...)
}

func TestReimportAfterDeleteRebindsEnvs(t *testing.T) {
	a, h := testApp(t)
	sub := newFakeSubServer(t, fakeSubNodes("192.0.2.1", "192.0.2.2", "192.0.2.3"))
	if code, out := post(t, h, "/api/import", map[string]any{"content": sub.url()}); code != 200 {
		t.Fatalf("import: %d %v", code, out)
	}
	oldID := sourceID(t, a, 0)
	if code, out := post(t, h, "/api/envs/create", map[string]any{"count": 2}); code != 200 {
		t.Fatalf("create envs: %d %v", code, out)
	}
	if code, out := post(t, h, "/api/envs/create", map[string]any{"count": 1, "direct": true}); code != 200 {
		t.Fatalf("create direct env: %d %v", code, out)
	}
	before := envNodeKeys(t, a)
	if len(before) != 3 || before[0].NodeKey == "" || before[0].NodeKey == before[1].NodeKey {
		t.Fatalf("envs should hold distinct nodes: %+v", before)
	}
	if before[0].NodeProtocol == "" || before[0].NodeServer == "" || before[0].NodePort == 0 {
		t.Fatalf("env should record node identity: %+v", before[0])
	}

	// 删掉订阅来源：环境保留，节点没了（NodeMissing），直连不动。
	if code, out := post(t, h, "/api/sources/delete", map[string]any{"id": oldID}); code != 200 {
		t.Fatalf("delete source: %d %v", code, out)
	}
	_, state := stateRaw(t, h)
	envs := state["envs"].([]any)
	if len(envs) != 3 {
		t.Fatalf("envs must survive source delete: %v", envs)
	}
	if envs[0].(map[string]any)["nodeMissing"] != true || envs[1].(map[string]any)["nodeMissing"] != true {
		t.Fatalf("envs should be nodeMissing after delete: %v", envs)
	}
	if envs[2].(map[string]any)["nodeMissing"] == true {
		t.Fatalf("direct env must not be nodeMissing: %v", envs[2])
	}

	// 重新导入同一条订阅：来源 ID 变了，两个环境自动对回原节点。
	code, out := post(t, h, "/api/import", map[string]any{"content": sub.url()})
	if code != 200 || out["reboundEnvs"].(float64) != 2 {
		t.Fatalf("reimport should rebound 2 envs: %d %v", code, out)
	}
	if sourceID(t, a, 0) == oldID {
		t.Fatal("reimport should create a new source id (test premise)")
	}
	after := envNodeKeys(t, a)
	if after[0].NodeName != before[0].NodeName || after[1].NodeName != before[1].NodeName ||
		after[0].NodeServer != before[0].NodeServer || after[1].NodeServer != before[1].NodeServer {
		t.Fatalf("envs should rebound to same nodes: before=%+v after=%+v", before, after)
	}
	if after[0].NodeKey == "" || after[0].NodeKey == after[1].NodeKey {
		t.Fatalf("rebound envs must not share a node: %+v", after)
	}
	if !after[2].Direct || after[2].NodeKey != "" {
		t.Fatalf("direct env must stay direct: %+v", after[2])
	}
	_, state = stateRaw(t, h)
	for _, e := range state["envs"].([]any) {
		if e.(map[string]any)["nodeMissing"] == true {
			t.Fatalf("no env should be nodeMissing after rebound: %v", state["envs"])
		}
	}
}

func TestRebindLegacyEnvByNameOnly(t *testing.T) {
	// tai 的旧环境只有节点名、没有协议/服务器/端口：按名字对回。
	a, h := testApp(t)
	sub := newFakeSubServer(t, fakeSubNodes("192.0.2.1", "192.0.2.2"))
	post(t, h, "/api/import", map[string]any{"content": sub.url()})
	oldID := sourceID(t, a, 0)
	post(t, h, "/api/envs/create", map[string]any{"count": 2})
	// 抹掉身份字段，模拟旧版环境。
	a.st.mu.Lock()
	for i := range a.st.data.Envs {
		a.st.data.Envs[i].NodeProtocol = ""
		a.st.data.Envs[i].NodeServer = ""
		a.st.data.Envs[i].NodePort = 0
	}
	a.st.mu.Unlock()
	post(t, h, "/api/sources/delete", map[string]any{"id": oldID})
	code, out := post(t, h, "/api/import", map[string]any{"content": sub.url()})
	if code != 200 || out["reboundEnvs"].(float64) != 2 {
		t.Fatalf("legacy envs should rebound by name: %d %v", code, out)
	}
	after := envNodeKeys(t, a)
	if after[0].NodeKey == "" || after[0].NodeKey == after[1].NodeKey {
		t.Fatalf("legacy rebound envs must hold distinct nodes: %+v", after)
	}
	if after[0].NodeServer == "" {
		t.Fatal("rebound should backfill node identity")
	}
}

func TestRebindDoesNotStealOccupiedNode(t *testing.T) {
	// 两个同名节点、两个环境：删来源后只重新导入一个同名节点，
	// 只能对上一个环境，另一个保留 NodeMissing，不能抢同一个。
	a, h := testApp(t)
	plain := "ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@192.0.2.1:8388#同名节点\n" +
		"ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@192.0.2.2:8388#同名节点"
	sub := newFakeSubServer(t, base64.StdEncoding.EncodeToString([]byte(plain)))
	post(t, h, "/api/import", map[string]any{"content": sub.url()})
	oldID := sourceID(t, a, 0)
	post(t, h, "/api/envs/create", map[string]any{"count": 2})
	before := envNodeKeys(t, a)
	if before[0].NodeKey == before[1].NodeKey {
		t.Fatalf("envs must start on distinct nodes: %+v", before)
	}
	post(t, h, "/api/sources/delete", map[string]any{"id": oldID})
	// 只剩一个同名节点（服务器与环境1原来的相同）。
	sub.body = base64.StdEncoding.EncodeToString([]byte(
		"ss://YWVzLTI1Ni1nY206ZmFrZXBhc3N3b3Jk@192.0.2.1:8388#同名节点"))
	code, out := post(t, h, "/api/import", map[string]any{"content": sub.url()})
	if code != 200 || out["reboundEnvs"].(float64) != 1 {
		t.Fatalf("only one env can rebound to the single node: %d %v", code, out)
	}
	after := envNodeKeys(t, a)
	_, state := stateRaw(t, h)
	missing := 0
	for _, e := range state["envs"].([]any) {
		if e.(map[string]any)["nodeMissing"] == true {
			missing++
		}
	}
	if missing != 1 {
		t.Fatalf("exactly one env should stay nodeMissing: %v", state["envs"])
	}
	if after[0].NodeKey != "" && after[0].NodeKey == after[1].NodeKey {
		t.Fatalf("two envs must never share a node: %+v", after)
	}
	if !strings.Contains(after[0].NodeName+after[1].NodeName, "同名节点") {
		t.Fatalf("env node names should be kept for hint: %+v", after)
	}
}
