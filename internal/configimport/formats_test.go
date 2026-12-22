package configimport

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const fakeSingBoxJSON = `{
  "outbounds": [
    {"type":"selector","tag":"自动选择","outbounds":["假节点A"]},
    {"type":"direct","tag":"direct"},
    {"type":"shadowsocks","tag":"假节点A","server":"a.example.com","server_port":8388,"method":"aes-128-gcm","password":"fake-pass"},
    {"type":"vless","tag":"假节点B","server":"b.example.com","server_port":443,"uuid":"` + fakeUUID + `","flow":"xtls-rprx-vision",
     "tls":{"enabled":true,"server_name":"b.example.com","utls":{"enabled":true,"fingerprint":"chrome"},
            "reality":{"enabled":true,"public_key":"fake-pubkey","short_id":"abcd"}}},
    {"type":"hysteria2","tag":"假节点C","server":"c.example.com","server_port":443,"password":"fake-pass",
     "tls":{"enabled":true,"server_name":"c.example.com","insecure":true}}
  ]
}`

func TestParseSingBoxJSON(t *testing.T) {
	profile, err := ParseContent("x", []byte(fakeSingBoxJSON))
	if err != nil {
		t.Fatalf("sing-box JSON 应解析成功: %v", err)
	}
	if profile.DetectedFormat != SourceSingBoxJSON || len(profile.Nodes) != 3 {
		t.Fatalf("应有 3 个节点且跳过 selector/direct: %+v", profile)
	}
	ss := profile.Nodes[0]
	if ss.Protocol != "ss" || ss.Server != "a.example.com" || ss.Port != 8388 || ss.Params["method"] != "aes-128-gcm" {
		t.Errorf("ss 节点不对: %+v", ss)
	}
	vless := profile.Nodes[1]
	if vless.Params["security"] != "reality" || vless.Params["public-key"] != "fake-pubkey" || vless.Params["flow"] != "xtls-rprx-vision" {
		t.Errorf("vless reality 参数不对: %+v", vless.Params)
	}
	hy2 := profile.Nodes[2]
	if hy2.Protocol != "hysteria2" || hy2.Params["insecure"] != "true" || hy2.Params["sni"] != "c.example.com" {
		t.Errorf("hy2 节点不对: %+v", hy2)
	}
}

func TestParseClashJSON(t *testing.T) {
	content := `{"proxies":[{"name":"假节点","type":"trojan","server":"a.example.com","port":443,"password":"fake-pass","sni":"a.example.com"}]}`
	profile, err := ParseContent("x", []byte(content))
	if err != nil || len(profile.Nodes) != 1 || profile.Nodes[0].Protocol != "trojan" {
		t.Fatalf("Clash JSON 应解析出 1 个 trojan 节点: %+v, %v", profile, err)
	}
}

const fakeSurgeList = `[General]
loglevel = notify

[Proxy]
假SS = ss, a.example.com, 8388, encrypt-method=aes-128-gcm, password=fake-pass, obfs=http, obfs-host=cdn.example.com
假VMess = vmess, b.example.com, 443, username=` + fakeUUID + `, ws=true, ws-path=/fake, ws-headers=Host:b.example.com, tls=true, sni=b.example.com
假Trojan = trojan, c.example.com, 443, password=fake-pass, sni=c.example.com, skip-cert-verify=true
假HY2 = hysteria2, d.example.com, 443, password=fake-pass, sni=d.example.com, download-bandwidth=100
坏行 = 不认识的东西

[Proxy Group]
自动 = select, 假SS, 假VMess
`

func TestParseSurgeList(t *testing.T) {
	profile, err := ParseContent("x", []byte(fakeSurgeList))
	if err != nil {
		t.Fatalf("Surge 列表应解析成功: %v", err)
	}
	if profile.DetectedFormat != SourceSurgeList || len(profile.Nodes) != 4 {
		t.Fatalf("应有 4 个节点（分组段不算）: %+v", profile)
	}
	if profile.Nodes[0].Params["plugin"] != "obfs-local" || !strings.Contains(profile.Nodes[0].Params["plugin_opts"], "obfs=http") {
		t.Errorf("ss obfs 应转 SIP003 插件: %+v", profile.Nodes[0].Params)
	}
	vmess := profile.Nodes[1]
	if vmess.Params["uuid"] != fakeUUID || vmess.Params["type"] != "ws" || vmess.Params["host"] != "b.example.com" {
		t.Errorf("vmess 参数不对: %+v", vmess.Params)
	}
	if profile.Nodes[2].Params["insecure"] != "true" {
		t.Errorf("trojan skip-cert-verify 应转 insecure: %+v", profile.Nodes[2].Params)
	}
	if len(profile.Warnings) == 0 {
		t.Error("坏行应计入 warnings")
	}
}

func TestParseQuantumultXAndLoon(t *testing.T) {
	qx := "shadowsocks=a.example.com:8388, method=aes-128-gcm, password=fake-pass, obfs=http, obfs-host=cdn.example.com, tag=假QX\n" +
		"vmess=b.example.com:443, method=none, password=" + fakeUUID + ", obfs=wss, obfs-host=b.example.com, obfs-uri=/fake, tls-verification=false, tag=假QX2\n"
	profile, err := ParseContent("x", []byte(qx))
	if err != nil || len(profile.Nodes) != 2 {
		t.Fatalf("QX 列表应解析出 2 个节点: %+v, %v", profile, err)
	}
	if profile.Nodes[0].Name != "假QX" || profile.Nodes[1].Params["uuid"] != fakeUUID || profile.Nodes[1].Params["insecure"] != "true" {
		t.Errorf("QX 节点不对: %+v", profile.Nodes)
	}

	loon := "假Loon = Shadowsocks,a.example.com,8388,aes-128-gcm,fake-pass\n" +
		"假Loon2 = Trojan,c.example.com,443,fake-pass,tls-name=c.example.com\n"
	profile, err = ParseContent("x", []byte(loon))
	if err != nil || len(profile.Nodes) != 2 {
		t.Fatalf("Loon 列表应解析出 2 个节点: %+v, %v", profile, err)
	}
	if profile.Nodes[0].Params["method"] != "aes-128-gcm" || profile.Nodes[0].Params["password"] != "fake-pass" {
		t.Errorf("Loon ss 位置参数不对: %+v", profile.Nodes[0].Params)
	}
	if profile.Nodes[1].Params["sni"] != "c.example.com" {
		t.Errorf("Loon trojan 参数不对: %+v", profile.Nodes[1].Params)
	}
}

func TestParseHTMLExplicitError(t *testing.T) {
	_, err := ParseContent("x", []byte("<!DOCTYPE html><html><head><title>登录</title></head><body>请登录</body></html>"))
	if err == nil || !strings.Contains(err.Error(), "返回的是网页不是节点内容") {
		t.Errorf("HTML 应明确报错, 得到 %v", err)
	}
	if got := ContentKind([]byte("<html><body>x</body></html>")); got != "HTML" {
		t.Errorf("ContentKind HTML 判断不对: %s", got)
	}
	if got := ContentKind([]byte(fakeSingBoxJSON)); got != "JSON" {
		t.Errorf("ContentKind JSON 判断不对: %s", got)
	}
}

func TestParseClashVariants(t *testing.T) {
	// proxies 内联 flow 跨多行 + 引号键。
	multi := "\"proxies\": [\n  {name: 假A, type: ss, server: a.example.com, port: 8388, cipher: aes-128-gcm, password: fake-pass},\n  {name: 假B, type: trojan, server: b.example.com, port: 443, password: fake-pass}\n]\n"
	profile, err := ParseContent("x", []byte(multi))
	if err != nil || len(profile.Nodes) != 2 {
		t.Fatalf("多行内联 proxies 应解析出 2 个节点: %+v, %v", profile, err)
	}
	// 整份文档统一缩进。
	indented := "  proxies:\n    - name: 假A\n      type: ss\n      server: a.example.com\n      port: 8388\n      cipher: aes-128-gcm\n      password: fake-pass\n"
	profile, err = ParseContent("x", []byte(indented))
	if err != nil || len(profile.Nodes) != 1 {
		t.Fatalf("统一缩进的 Clash YAML 应解析出 1 个节点: %+v, %v", profile, err)
	}
	// base64 包 sing-box JSON。
	encoded := base64.StdEncoding.EncodeToString([]byte(fakeSingBoxJSON))
	profile, err = ParseContent("x", []byte(encoded))
	if err != nil || len(profile.Nodes) != 3 || profile.Source != SourceBase64List {
		t.Fatalf("base64 包 sing-box JSON 应解析出 3 个节点: %+v, %v", profile, err)
	}
}

// 假订阅服务器按 UA 返回不同格式：未知 UA 返回 HTML 网页，
// clash UA 返回 YAML，v2rayN UA 返回 base64，sing-box UA 返回 JSON。
func uaSubscriptionServer(t *testing.T, mode string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		ua := r.Header.Get("User-Agent")
		switch {
		case mode == "clash" && strings.Contains(ua, "clash"):
			_, _ = w.Write([]byte(fakeClashYAML))
		case mode == "v2rayn" && strings.Contains(ua, "v2rayN"):
			plain := "trojan://fake-password@a.example.com:443?sni=a.example.com#假节点A\n"
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(plain))))
		case mode == "singbox" && strings.Contains(ua, "sing-box"):
			_, _ = w.Write([]byte(fakeSingBoxJSON))
		case mode == "shadowrocket" && strings.Contains(ua, "Shadowrocket"):
			plain := "trojan://fake-password@a.example.com:443?sni=a.example.com#假节点A\n"
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(plain))))
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><head><title>订阅</title></head><body>请用客户端打开</body></html>"))
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func TestFetchRetriesWithClientUserAgents(t *testing.T) {
	for _, mode := range []string{"clash", "v2rayn", "singbox", "shadowrocket"} {
		t.Run(mode, func(t *testing.T) {
			var hits atomic.Int32
			server := uaSubscriptionServer(t, mode, &hits)
			profile, err := (&Fetcher{Client: server.Client()}).FetchSubscription(
				context.Background(), server.URL+"/sub?token=fake-token")
			if err != nil {
				t.Fatalf("换 UA 重试后应成功: %v", err)
			}
			if len(profile.Nodes) == 0 {
				t.Fatalf("应解析出节点: %+v", profile)
			}
			if hits.Load() < 2 {
				t.Errorf("应至少重试一次（先 HTML 后成功）, 实际请求 %d 次", hits.Load())
			}
			if strings.Contains(profile.Name, "fake-token") {
				t.Error("名称不应带 token")
			}
		})
	}
}

func TestFetchAllHTMLExplicitErrorNoLeak(t *testing.T) {
	var hits atomic.Int32
	server := uaSubscriptionServer(t, "never", &hits)
	_, err := (&Fetcher{Client: server.Client()}).FetchSubscription(
		context.Background(), server.URL+"/sub?token=fake-secret-token")
	if err == nil || !strings.Contains(err.Error(), "返回的是网页不是节点内容") {
		t.Fatalf("全 HTML 应明确报错, 得到 %v", err)
	}
	if strings.Contains(err.Error(), "fake-secret-token") || strings.Contains(err.Error(), server.URL) {
		t.Errorf("报错不得带订阅链接/token: %v", err)
	}
}
