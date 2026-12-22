package configimport

import (
	"encoding/json"
	"strings"
	"testing"
)

// 本文件覆盖 Clash 嵌套字段展开（块式与 flow 两种写法）与导入
// 跳过明示。全部假数据（example.com、假 UUID/密码）。

func parseClashOne(t *testing.T, content string) Node {
	t.Helper()
	profile, err := ParseContent("假配置", []byte(content))
	if err != nil {
		t.Fatalf("ParseContent 出错: %v", err)
	}
	if len(profile.Nodes) != 1 {
		t.Fatalf("应有 1 个节点, 得到 %d: %+v", len(profile.Nodes), profile.Nodes)
	}
	return profile.Nodes[0]
}

func wantParams(t *testing.T, node Node, want map[string]string) {
	t.Helper()
	for key, value := range want {
		if got := node.Params[key]; got != value {
			t.Errorf("Params[%q] = %q, 期望 %q（全部参数 %v）", key, got, value, node.Params)
		}
	}
}

func wantHeaders(t *testing.T, node Node, want map[string]string) {
	t.Helper()
	var headers map[string]string
	if err := json.Unmarshal([]byte(node.Params["headers"]), &headers); err != nil {
		t.Fatalf("headers 应为 JSON 对象串, 得到 %q: %v", node.Params["headers"], err)
	}
	if len(headers) != len(want) {
		t.Fatalf("headers = %v, 期望 %v", headers, want)
	}
	for key, value := range want {
		if headers[key] != value {
			t.Errorf("headers[%q] = %q, 期望 %q", key, headers[key], value)
		}
	}
}

func TestClashBlockWSOptsAndALPN(t *testing.T) {
	node := parseClashOne(t, `proxies:
  - name: 假WS节点
    type: vmess
    server: vmess.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    network: ws
    tls: true
    servername: vmess.example.com
    alpn:
      - h2
      - http/1.1
    smux:
      enabled: true
      protocol: smux
    ws-opts:
      path: /fake-ws
      headers:
        Host: cdn.example.com
        X-Fake-Header: fake-value
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
`)
	wantParams(t, node, map[string]string{
		"path":                   "/fake-ws",
		"host":                   "cdn.example.com",
		"max-early-data":         "2048",
		"early-data-header-name": "Sec-WebSocket-Protocol",
		"alpn":                   "h2,http/1.1",
	})
	wantHeaders(t, node, map[string]string{
		"Host":          "cdn.example.com",
		"X-Fake-Header": "fake-value",
	})
	if _, ok := node.Params["smux"]; ok {
		t.Errorf("未知嵌套 smux 应忽略: %v", node.Params)
	}
}

func TestClashFlowWSOptsAndALPN(t *testing.T) {
	node := parseClashOne(t, `proxies:
  - {name: 假FlowWS, type: vless, server: vless.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: ws, tls: true, alpn: [h2, http/1.1], ws-opts: {path: /fake-flow, headers: {Host: cdn.example.com, X-Fake: "1"}, max-early-data: 1024}}
`)
	wantParams(t, node, map[string]string{
		"path":           "/fake-flow",
		"host":           "cdn.example.com",
		"max-early-data": "1024",
		"alpn":           "h2,http/1.1",
	})
	wantHeaders(t, node, map[string]string{"Host": "cdn.example.com", "X-Fake": "1"})
}

func TestClashBlockFieldFlowValue(t *testing.T) {
	// 块式字段的值写成 flow（可跨行）也要展开。
	node := parseClashOne(t, `proxies:
  - name: 假块中Flow
    type: vless
    server: vless.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: ws
    tls: true
    alpn: [h2,
      http/1.1]
    ws-opts: {path: /fake-block-flow,
      headers: {host: cdn.example.com}}
`)
	wantParams(t, node, map[string]string{
		"path": "/fake-block-flow",
		"host": "cdn.example.com",
		"alpn": "h2,http/1.1",
	})
	wantHeaders(t, node, map[string]string{"Host": "cdn.example.com"})
}

func TestClashInlineFlowProxiesNested(t *testing.T) {
	// proxies: [{...}] 单行写法里的嵌套也要展开。
	node := parseClashOne(t, `proxies: [{name: 假单行, type: trojan, server: trojan.example.com, port: 443, password: fake-password, network: grpc, grpc-opts: {grpc-service-name: fake-service}}]
`)
	wantParams(t, node, map[string]string{"grpc-service-name": "fake-service"})
}

func TestClashRealityOptsBlockAndFlow(t *testing.T) {
	block := parseClashOne(t, `proxies:
  - name: 假Reality
    type: vless
    server: vless.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: tcp
    tls: true
    flow: xtls-rprx-vision
    servername: www.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: fake-public-key
      short-id: ab12
`)
	wantParams(t, block, map[string]string{
		"security":   "reality",
		"public-key": "fake-public-key",
		"short-id":   "ab12",
	})

	flow := parseClashOne(t, `proxies:
  - {name: 假RealityFlow, type: vless, server: vless.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, flow: xtls-rprx-vision, reality-opts: {public-key: fake-public-key, short-id: cd34}}
`)
	wantParams(t, flow, map[string]string{
		"security":   "reality",
		"public-key": "fake-public-key",
		"short-id":   "cd34",
	})
}

func TestClashGRPCOptsBlock(t *testing.T) {
	node := parseClashOne(t, `proxies:
  - name: 假gRPC
    type: vless
    server: grpc.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: grpc
    tls: true
    grpc-opts:
      grpc-service-name: fake-service
`)
	wantParams(t, node, map[string]string{"grpc-service-name": "fake-service"})
}

func TestClashH2OptsHostList(t *testing.T) {
	block := parseClashOne(t, `proxies:
  - name: 假H2
    type: vless
    server: h2.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: h2
    tls: true
    h2-opts:
      path: /fake-h2
      host:
        - cdn1.example.com
        - cdn2.example.com
`)
	wantParams(t, block, map[string]string{
		"path": "/fake-h2",
		"host": "cdn1.example.com,cdn2.example.com",
	})

	flow := parseClashOne(t, `proxies:
  - {name: 假H2Flow, type: vless, server: h2.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: h2, tls: true, h2-opts: {path: /fake-h2, host: [cdn1.example.com, cdn2.example.com]}}
`)
	wantParams(t, flow, map[string]string{
		"path": "/fake-h2",
		"host": "cdn1.example.com,cdn2.example.com",
	})
}

func TestClashHTTPAndHTTPUpgradeOpts(t *testing.T) {
	httpNode := parseClashOne(t, `proxies:
  - name: 假HTTP
    type: vmess
    server: http.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: http
    tls: true
    http-opts:
      method: GET
      path:
        - /fake-http
      host:
        - cdn.example.com
      headers:
        User-Agent:
          - FakeAgent/1.0
`)
	wantParams(t, httpNode, map[string]string{
		"path": "/fake-http",
		"host": "cdn.example.com",
	})
	wantHeaders(t, httpNode, map[string]string{"User-Agent": "FakeAgent/1.0"})

	upgrade := parseClashOne(t, `proxies:
  - name: 假HTTPUpgrade
    type: vless
    server: upgrade.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: httpupgrade
    tls: true
    httpupgrade-opts:
      path: /fake-upgrade
      host: cdn.example.com
      headers:
        X-Fake: fake-value
`)
	wantParams(t, upgrade, map[string]string{
		"path": "/fake-upgrade",
		"host": "cdn.example.com",
	})
	wantHeaders(t, upgrade, map[string]string{"X-Fake": "fake-value"})
}

func TestClashPluginOpts(t *testing.T) {
	obfs := parseClashOne(t, `proxies:
  - name: 假SSObfs
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: fake-password
    plugin: obfs
    plugin-opts:
      mode: http
      host: cdn.example.com
`)
	// obfs 的 mode/host 按 obfs-local 的 SIP003 写法转换。
	wantParams(t, obfs, map[string]string{
		"plugin":      "obfs",
		"plugin_opts": "obfs=http;obfs-host=cdn.example.com",
	})

	v2ray := parseClashOne(t, `proxies:
  - {name: 假SSV2Ray, type: ss, server: ss.example.com, port: 8388, cipher: aes-256-gcm, password: fake-password, plugin: v2ray-plugin, plugin-opts: {mode: websocket, host: cdn.example.com, path: /fake, tls: true, mux: 1}}
`)
	// 布尔 tls 写成单独 flag。
	wantParams(t, v2ray, map[string]string{
		"plugin":      "v2ray-plugin",
		"plugin_opts": "mode=websocket;host=cdn.example.com;path=/fake;tls;mux=1",
	})
}

func TestClashSkipWarningsWithNested(t *testing.T) {
	// 跳过节点（缺服务器/端口不对）即使带嵌套字段，也要有中文
	// warning 明示；好节点照常导入且嵌套展开。
	profile, err := ParseContent("假配置", []byte(`proxies:
  - name: 假缺服务器
    type: vless
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: ws
    ws-opts:
      path: /fake
      headers:
        Host: cdn.example.com
  - name: 假端口不对
    type: trojan
    server: trojan.example.com
    port: 99999
    password: fake-password
    grpc-opts:
      grpc-service-name: fake-service
  - name: 假好节点
    type: vless
    server: ok.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: ws
    tls: true
    ws-opts:
      path: /fake-ok
      headers:
        Host: cdn.example.com
`))
	if err != nil {
		t.Fatalf("ParseContent 出错: %v", err)
	}
	if len(profile.Nodes) != 1 || profile.Nodes[0].Name != "假好节点" {
		t.Fatalf("应只导入好节点: %+v", profile.Nodes)
	}
	wantParams(t, profile.Nodes[0], map[string]string{
		"path": "/fake-ok",
		"host": "cdn.example.com",
	})
	if len(profile.Warnings) != 2 {
		t.Fatalf("两个坏节点应各记一条警告: %v", profile.Warnings)
	}
	joined := strings.Join(profile.Warnings, "\n")
	if !strings.Contains(joined, "缺少协议/服务器/端口，已跳过") {
		t.Errorf("缺字段跳过应中文明示: %v", profile.Warnings)
	}
	if strings.Count(joined, "已跳过") != 2 {
		t.Errorf("每条跳过警告都应明示已跳过: %v", profile.Warnings)
	}
}
