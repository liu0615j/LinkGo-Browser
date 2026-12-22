package configimport

import (
	"encoding/base64"
	"strings"
	"testing"
)

const fakeUUID = "11111111-2222-3333-4444-555555555555"

func TestParseURIProtocols(t *testing.T) {
	ssSIP002 := "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:fake-password")) +
		"@ss.example.com:8388#假SS节点"
	vmessJSON := `{"v":"2","ps":"假VMess节点","add":"vmess.example.com","port":"443","id":"` + fakeUUID +
		`","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/fake","tls":"tls","sni":"vmess.example.com","alpn":"h2"}`
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))

	tests := []struct {
		name         string
		uri          string
		wantProtocol string
		wantName     string
		wantServer   string
		wantPort     int
		wantParams   map[string]string
	}{
		{
			name: "ss SIP002", uri: ssSIP002,
			wantProtocol: "ss", wantName: "假SS节点", wantServer: "ss.example.com", wantPort: 8388,
			wantParams: map[string]string{"method": "aes-256-gcm", "password": "fake-password"},
		},
		{
			name: "vmess", uri: vmessURI,
			wantProtocol: "vmess", wantName: "假VMess节点", wantServer: "vmess.example.com", wantPort: 443,
			wantParams: map[string]string{"uuid": fakeUUID, "network": "ws", "security": "tls", "sni": "vmess.example.com", "path": "/fake"},
		},
		{
			name:         "vless reality",
			uri:          "vless://" + fakeUUID + "@vless.example.com:443?encryption=none&security=reality&type=tcp&sni=www.example.com&flow=xtls-rprx-vision&pbk=fake-public-key&sid=ab12&fp=chrome#假VLESS节点",
			wantProtocol: "vless", wantName: "假VLESS节点", wantServer: "vless.example.com", wantPort: 443,
			wantParams: map[string]string{"uuid": fakeUUID, "security": "reality", "flow": "xtls-rprx-vision", "sni": "www.example.com", "type": "tcp"},
		},
		{
			name:         "trojan",
			uri:          "trojan://fake-password@trojan.example.com:443?sni=trojan.example.com&alpn=h2&allowInsecure=1#假Trojan节点",
			wantProtocol: "trojan", wantName: "假Trojan节点", wantServer: "trojan.example.com", wantPort: 443,
			wantParams: map[string]string{"password": "fake-password", "sni": "trojan.example.com", "alpn": "h2", "insecure": "1"},
		},
		{
			name:         "hysteria2",
			uri:          "hysteria2://fake-password@hy2.example.com:443?sni=hy2.example.com&insecure=0&alpn=h3&obfs=salamander&obfs-password=fake-obfs#假HY2节点",
			wantProtocol: "hysteria2", wantName: "假HY2节点", wantServer: "hy2.example.com", wantPort: 443,
			wantParams: map[string]string{"password": "fake-password", "sni": "hy2.example.com", "obfs": "salamander"},
		},
		{
			name:         "hy2别名",
			uri:          "hy2://fake-password@hy2.example.com:8443?sni=hy2.example.com#假HY2别名",
			wantProtocol: "hysteria2", wantName: "假HY2别名", wantServer: "hy2.example.com", wantPort: 8443,
			wantParams: map[string]string{"password": "fake-password"},
		},
		{
			name:         "tuic",
			uri:          "tuic://" + fakeUUID + ":fake-password@tuic.example.com:443?sni=tuic.example.com&alpn=h3&congestion_control=bbr&udp_relay_mode=native#假TUIC节点",
			wantProtocol: "tuic", wantName: "假TUIC节点", wantServer: "tuic.example.com", wantPort: 443,
			wantParams: map[string]string{"uuid": fakeUUID, "password": "fake-password", "congestion_control": "bbr"},
		},
		{
			name:         "anytls",
			uri:          "anytls://fake-password@anytls.example.com:443?sni=anytls.example.com&insecure=1#假AnyTLS节点",
			wantProtocol: "anytls", wantName: "假AnyTLS节点", wantServer: "anytls.example.com", wantPort: 443,
			wantParams: map[string]string{"password": "fake-password", "sni": "anytls.example.com", "insecure": "1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node, err := ParseURI(tt.uri)
			if err != nil {
				t.Fatalf("ParseURI 出错: %v", err)
			}
			if node.Protocol != tt.wantProtocol || node.Name != tt.wantName ||
				node.Server != tt.wantServer || node.Port != tt.wantPort {
				t.Errorf("节点不符: %+v", node)
			}
			if node.RawURI != tt.uri {
				t.Errorf("RawURI 应保留原文, 得到 %q", node.RawURI)
			}
			for key, want := range tt.wantParams {
				if got := node.Params[key]; got != want {
					t.Errorf("Params[%q] = %q, 期望 %q", key, got, want)
				}
			}
		})
	}
}

func TestParseSSVariants(t *testing.T) {
	t.Run("旧式base64", func(t *testing.T) {
		uri := "ss://" + base64.StdEncoding.EncodeToString(
			[]byte("chacha20-ietf-poly1305:fake-password@old.example.com:8388")) + "#假旧式SS"
		node, err := ParseURI(uri)
		if err != nil {
			t.Fatalf("ParseURI 出错: %v", err)
		}
		if node.Server != "old.example.com" || node.Port != 8388 ||
			node.Params["method"] != "chacha20-ietf-poly1305" || node.Name != "假旧式SS" {
			t.Errorf("节点不符: %+v", node)
		}
	})
	t.Run("明文userinfo带plugin", func(t *testing.T) {
		node, err := ParseURI("ss://aes-128-gcm:fake-password@plain.example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp#假明文SS")
		if err != nil {
			t.Fatalf("ParseURI 出错: %v", err)
		}
		if node.Params["method"] != "aes-128-gcm" || node.Params["plugin"] != "obfs-local;obfs=http" {
			t.Errorf("参数不符: %+v", node.Params)
		}
	})
	t.Run("无名称给默认名", func(t *testing.T) {
		node, err := ParseURI("trojan://fake-password@noname.example.com:443?sni=noname.example.com")
		if err != nil {
			t.Fatalf("ParseURI 出错: %v", err)
		}
		if node.Name == "" {
			t.Error("无名称时应生成默认名称")
		}
	})
}

func TestParseURIErrors(t *testing.T) {
	tests := []struct {
		name    string
		uri     string
		wantErr string
	}{
		{"空链接", "", "空"},
		{"无协议头", "example.com:443", "协议头"},
		{"不支持的协议", "ssr://fake@example.com:1080#x", "不支持的协议"},
		{"vless缺UUID", "vless://@vless.example.com:443#x", "UUID"},
		{"vless缺端口", "vless://" + fakeUUID + "@vless.example.com#x", "端口"},
		{"trojan缺密码", "trojan://@trojan.example.com:443#x", "密码"},
		{"tuic缺密码", "tuic://" + fakeUUID + "@tuic.example.com:443#x", "密码"},
		{"端口超范围", "trojan://fake-password@trojan.example.com:99999#x", "端口"},
		{"ss坏base64", "ss://!!!not-base64!!!@ss.example.com:8388#x", "base64"},
		{"vmess坏JSON", "vmess://" + base64.StdEncoding.EncodeToString([]byte("not json")), "JSON"},
		{"vmess缺地址", "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"ps":"x","port":443,"id":"`+fakeUUID+`"}`)), "服务器地址"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseURI(tt.uri)
			if err == nil {
				t.Fatalf("期望报错, 却成功了")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("错误信息 %q 应包含 %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestParseContentURIListAndSingle(t *testing.T) {
	list := "trojan://fake-password@a.example.com:443?sni=a.example.com#假节点A\n" +
		"# 这是注释行\n\n" +
		"vless://" + fakeUUID + "@b.example.com:443?security=tls&sni=b.example.com#假节点B\n" +
		"坏掉的一行\n"
	profile, err := ParseContent("假列表", []byte(list))
	if err != nil {
		t.Fatalf("ParseContent 出错: %v", err)
	}
	if profile.Source != SourceURIList || len(profile.Nodes) != 2 {
		t.Errorf("应识别为 uri-list 且有 2 个节点: %+v", profile)
	}
	if len(profile.Warnings) != 1 {
		t.Errorf("坏行应记一条警告: %v", profile.Warnings)
	}

	single, err := ParseContent("", []byte("trojan://fake-password@a.example.com:443#假单节点"))
	if err != nil {
		t.Fatalf("ParseContent 出错: %v", err)
	}
	if single.Source != SourceSingleURI || len(single.Nodes) != 1 || single.Name == "" {
		t.Errorf("应识别为 single-uri: %+v", single)
	}
}

func TestParseContentBase64List(t *testing.T) {
	plain := "trojan://fake-password@a.example.com:443?sni=a.example.com#假节点A\n" +
		"hysteria2://fake-password@b.example.com:443?sni=b.example.com#假节点B\n"

	t.Run("标准base64", func(t *testing.T) {
		profile, err := ParseContent("假订阅", []byte(base64.StdEncoding.EncodeToString([]byte(plain))))
		if err != nil {
			t.Fatalf("ParseContent 出错: %v", err)
		}
		if profile.Source != SourceBase64List || len(profile.Nodes) != 2 {
			t.Errorf("应识别为 base64-list 且有 2 个节点: %+v", profile)
		}
	})
	t.Run("urlsafe无填充含换行", func(t *testing.T) {
		encoded := base64.RawURLEncoding.EncodeToString([]byte(plain))
		// 每 20 个字符插一个换行，模拟带换行的订阅内容。
		var withBreaks strings.Builder
		for i := 0; i < len(encoded); i += 20 {
			end := i + 20
			if end > len(encoded) {
				end = len(encoded)
			}
			withBreaks.WriteString(encoded[i:end] + "\n")
		}
		profile, err := ParseContent("假订阅", []byte(withBreaks.String()))
		if err != nil {
			t.Fatalf("ParseContent 出错: %v", err)
		}
		if profile.Source != SourceBase64List || len(profile.Nodes) != 2 {
			t.Errorf("应识别为 base64-list 且有 2 个节点: %+v", profile)
		}
	})
}

const fakeClashYAML = `mixed-port: 7890
mode: rule
proxies:
  - name: 假SS节点
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: fake-password
  - {name: "假VLESS节点", type: vless, server: vless.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: ws, tls: true, ws-opts: {path: /fake}}
  - name: 假Trojan节点
    type: trojan
    server: trojan.example.com
    port: "443"
    password: fake-password
    sni: trojan.example.com
proxy-groups:
  - name: 假分组
    type: select
    proxies:
      - 假SS节点
      - 假VLESS节点
  - name: 自动选择
    type: url-test
    proxies:
      - 假Trojan节点
rules:
  - DOMAIN-SUFFIX,example.com,假分组
  - GEOIP,CN,DIRECT
  - MATCH,假分组
`

func TestParseContentClashYAML(t *testing.T) {
	profile, err := ParseContent("假Clash配置", []byte(fakeClashYAML))
	if err != nil {
		t.Fatalf("ParseContent 出错: %v", err)
	}
	if profile.Source != SourceClashYAML || profile.DetectedFormat != SourceClashYAML {
		t.Errorf("来源应为 clash-yaml: %+v", profile)
	}
	if profile.RawClashYAML != fakeClashYAML {
		t.Error("Clash YAML 原文应透传保存")
	}
	if len(profile.Nodes) != 3 {
		t.Fatalf("应有 3 个节点, 得到 %d: %+v", len(profile.Nodes), profile.Nodes)
	}
	want := []struct {
		name, protocol, server string
		port                   int
	}{
		{"假SS节点", "ss", "ss.example.com", 8388},
		{"假VLESS节点", "vless", "vless.example.com", 443},
		{"假Trojan节点", "trojan", "trojan.example.com", 443},
	}
	for i, w := range want {
		node := profile.Nodes[i]
		if node.Name != w.name || node.Protocol != w.protocol || node.Server != w.server || node.Port != w.port {
			t.Errorf("第 %d 个节点不符: %+v", i, node)
		}
		if node.RawURI != "" {
			t.Errorf("Clash 节点不应有 RawURI: %+v", node)
		}
	}
	if profile.Nodes[0].Params["cipher"] != "aes-256-gcm" {
		t.Errorf("块式节点参数应保留: %+v", profile.Nodes[0].Params)
	}
	if profile.Nodes[1].Params["uuid"] != fakeUUID {
		t.Errorf("flow 节点参数应保留: %+v", profile.Nodes[1].Params)
	}
	if profile.GroupCount != 2 {
		t.Errorf("分组数应为 2, 得到 %d", profile.GroupCount)
	}
	if profile.RuleCount != 3 {
		t.Errorf("规则数应为 3, 得到 %d", profile.RuleCount)
	}
}

func TestParseClashYAMLErrors(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{"缺少proxies", "mixed-port: 7890\nmode: rule\n", "proxies"},
		{"proxies为空", "proxies: []\nrules:\n  - MATCH,DIRECT\n", "没有可用的节点"},
		{"制表符缩进", "proxies:\n\t- name: 假节点\n", "制表符"},
		{"flow花括号未闭合", "proxies:\n  - {name: 假节点, type: ss, server: ss.example.com, port: 8388\n", "不完整"},
		{"节点全缺字段", "proxies:\n  - name: 只有名字\n", "没有可用的节点"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseClashYAML("假配置", []byte(tt.content))
			if err == nil {
				t.Fatal("期望报错, 却成功了")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("错误信息 %q 应包含 %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestParseContentErrors(t *testing.T) {
	if _, err := ParseContent("x", []byte("   \n")); err == nil || !strings.Contains(err.Error(), "空") {
		t.Errorf("空内容应报错, 得到 %v", err)
	}
	_, err := ParseContent("x", []byte("这是一段看不懂的文字, 不是任何配置"))
	if err == nil || !strings.Contains(err.Error(), "无法识别") {
		t.Errorf("无法识别的内容应给中文说明, 得到 %v", err)
	}
}
