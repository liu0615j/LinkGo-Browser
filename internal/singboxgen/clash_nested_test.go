package singboxgen

import (
	"strings"
	"testing"

	"linkgobrowser/internal/configimport"
)

// 本文件覆盖 Clash 嵌套字段展开后的端到端生成：导入层展开
// ws-opts/grpc-opts/h2-opts/httpupgrade-opts/reality-opts/
// plugin-opts/alpn，本包生成对应传输/TLS/插件参数，且参数齐全
// 时不再发降级警告。全部假数据。

func generateFromClash(t *testing.T, yaml string) (Result, map[string]map[string]any) {
	t.Helper()
	profile, err := configimport.ParseContent("假Clash配置", []byte(yaml))
	if err != nil {
		t.Fatalf("ParseContent 出错: %v", err)
	}
	res, err := Generate(profile.Nodes, Options{})
	if err != nil {
		t.Fatalf("Generate 出错: %v (skipped=%v)", err, res.Skipped)
	}
	return res, outboundsByTag(t, decode(t, res.Config))
}

func wantNoDegradeWarnings(t *testing.T, res Result) {
	t.Helper()
	joined := strings.Join(res.Warnings, "\n")
	if strings.Contains(joined, "尚未展开") || strings.Contains(joined, "已按默认") ||
		strings.Contains(joined, "没有插件参数") {
		t.Errorf("参数齐全不应有降级警告: %v", res.Warnings)
	}
}

func TestClashNestedWSHeaders(t *testing.T) {
	res, obs := generateFromClash(t, `proxies:
  - name: 假WS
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
    ws-opts:
      path: /fake-ws
      headers:
        Host: cdn.example.com
        X-Fake-Header: fake-value
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
`)
	wantNoDegradeWarnings(t, res)
	tr := obs["假WS"]["transport"].(map[string]any)
	if tr["type"] != "ws" || tr["path"] != "/fake-ws" ||
		tr["max_early_data"] != float64(2048) ||
		tr["early_data_header_name"] != "Sec-WebSocket-Protocol" {
		t.Errorf("ws 传输不符: %v", tr)
	}
	headers := tr["headers"].(map[string]any)
	if headers["Host"] != "cdn.example.com" || headers["X-Fake-Header"] != "fake-value" {
		t.Errorf("ws headers 应透传 Host 与任意头: %v", headers)
	}
	alpn := obs["假WS"]["tls"].(map[string]any)["alpn"].([]any)
	if len(alpn) != 2 || alpn[0] != "h2" || alpn[1] != "http/1.1" {
		t.Errorf("alpn 列表不符: %v", alpn)
	}
}

func TestClashNestedFlowWS(t *testing.T) {
	res, obs := generateFromClash(t, `proxies:
  - {name: 假FlowWS, type: vless, server: vless.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: ws, tls: true, servername: vless.example.com, alpn: [h2, http/1.1], ws-opts: {path: /fake-flow, headers: {Host: cdn.example.com}}}
`)
	wantNoDegradeWarnings(t, res)
	tr := obs["假FlowWS"]["transport"].(map[string]any)
	if tr["path"] != "/fake-flow" ||
		tr["headers"].(map[string]any)["Host"] != "cdn.example.com" {
		t.Errorf("flow ws 传输不符: %v", tr)
	}
}

func TestClashNestedReality(t *testing.T) {
	res, obs := generateFromClash(t, `proxies:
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
	wantNoDegradeWarnings(t, res)
	tls := obs["假Reality"]["tls"].(map[string]any)
	reality := tls["reality"].(map[string]any)
	if reality["enabled"] != true || reality["public_key"] != "fake-public-key" ||
		reality["short_id"] != "ab12" {
		t.Errorf("reality TLS 不符: %v", reality)
	}
	if tls["server_name"] != "www.example.com" ||
		tls["utls"].(map[string]any)["fingerprint"] != "chrome" {
		t.Errorf("reality tls/utls 不符: %v", tls)
	}
}

func TestClashNestedGRPCAndH2(t *testing.T) {
	res, obs := generateFromClash(t, `proxies:
  - name: 假gRPC
    type: vless
    server: grpc.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: grpc
    tls: true
    servername: grpc.example.com
    grpc-opts:
      grpc-service-name: fake-service
  - name: 假H2
    type: vless
    server: h2.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: h2
    tls: true
    servername: h2.example.com
    h2-opts:
      path: /fake-h2
      host:
        - cdn1.example.com
        - cdn2.example.com
`)
	wantNoDegradeWarnings(t, res)
	if tr := obs["假gRPC"]["transport"].(map[string]any); tr["type"] != "grpc" ||
		tr["service_name"] != "fake-service" {
		t.Errorf("grpc 传输不符: %v", tr)
	}
	tr := obs["假H2"]["transport"].(map[string]any)
	hosts := tr["host"].([]any)
	if tr["type"] != "http" || tr["path"] != "/fake-h2" ||
		len(hosts) != 2 || hosts[0] != "cdn1.example.com" || hosts[1] != "cdn2.example.com" {
		t.Errorf("h2 传输不符: %v", tr)
	}
}

func TestClashNestedHTTPUpgradeHeaders(t *testing.T) {
	res, obs := generateFromClash(t, `proxies:
  - name: 假HTTPUpgrade
    type: vless
    server: upgrade.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: httpupgrade
    tls: true
    servername: upgrade.example.com
    httpupgrade-opts:
      path: /fake-upgrade
      host: cdn.example.com
      headers:
        X-Fake: fake-value
`)
	wantNoDegradeWarnings(t, res)
	tr := obs["假HTTPUpgrade"]["transport"].(map[string]any)
	headers := tr["headers"].(map[string]any)
	if tr["type"] != "httpupgrade" || tr["path"] != "/fake-upgrade" ||
		tr["host"] != "cdn.example.com" || headers["X-Fake"] != "fake-value" ||
		headers["Host"] != "cdn.example.com" {
		t.Errorf("httpupgrade 传输不符: %v", tr)
	}
}

func TestClashNestedPluginOpts(t *testing.T) {
	res, obs := generateFromClash(t, `proxies:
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
  - {name: 假SSV2Ray, type: ss, server: ss2.example.com, port: 8388, cipher: aes-256-gcm, password: fake-password, plugin: v2ray-plugin, plugin-opts: {mode: websocket, host: cdn.example.com, path: /fake, tls: true, mux: 1}}
`)
	wantNoDegradeWarnings(t, res)
	if obs["假SSObfs"]["plugin"] != "obfs-local" ||
		obs["假SSObfs"]["plugin_opts"] != "obfs=http;obfs-host=cdn.example.com" {
		t.Errorf("obfs 插件不符: %v", obs["假SSObfs"])
	}
	if obs["假SSV2Ray"]["plugin"] != "v2ray-plugin" ||
		obs["假SSV2Ray"]["plugin_opts"] != "mode=websocket;host=cdn.example.com;path=/fake;tls;mux=1" {
		t.Errorf("v2ray-plugin 插件不符: %v", obs["假SSV2Ray"])
	}
}

func TestClashNestedMissingParamsStillWarned(t *testing.T) {
	// 真缺参数仍明示：ws 无 ws-opts 警告降级；reality-opts 缺
	// 公钥整节点跳过并说明原因。
	res, _ := generateFromClash(t, `proxies:
  - name: 假WS缺参数
    type: vmess
    server: vmess.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    cipher: auto
    network: ws
    tls: true
    servername: vmess.example.com
  - name: 假Reality缺公钥
    type: vless
    server: vless.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    flow: xtls-rprx-vision
    servername: www.example.com
    reality-opts:
      short-id: ab12
`)
	if len(res.Generated) != 1 || len(res.Skipped) != 1 {
		t.Fatalf("应生成 1、跳过 1: generated=%v skipped=%v", res.Generated, res.Skipped)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "没有 WebSocket 路径/Host 参数") {
		t.Errorf("ws 缺参数应警告明示: %v", res.Warnings)
	}
	if res.Skipped[0].Category != SkipMissingParam ||
		!strings.Contains(res.Skipped[0].Reason, "缺少公钥") ||
		!strings.Contains(res.Skipped[0].Reason, "已跳过") {
		t.Errorf("reality 缺公钥应明示跳过: %+v", res.Skipped[0])
	}
}
