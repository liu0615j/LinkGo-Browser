package singboxgen

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"linkgobrowser/internal/configimport"
)

const fakeUUID = "11111111-2222-3333-4444-555555555555"

// fakeNodes 覆盖七个协议的假节点（example.com、假 UUID/密码）。
func fakeNodes() []configimport.Node {
	return []configimport.Node{
		{Name: "假SS", Protocol: "ss", Server: "ss.example.com", Port: 8388,
			Params: map[string]string{"method": "aes-256-gcm", "password": "fake-password"}},
		{Name: "假VMess", Protocol: "vmess", Server: "vmess.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "cipher": "auto", "network": "ws",
				"type": "none", "host": "cdn.example.com", "path": "/fake",
				"security": "tls", "sni": "vmess.example.com", "alpn": "h2"}},
		{Name: "假VLESS", Protocol: "vless", Server: "vless.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "encryption": "none", "security": "reality",
				"type": "tcp", "sni": "www.example.com", "flow": "xtls-rprx-vision",
				"pbk": "fake-public-key", "sid": "ab12", "fp": "chrome"}},
		{Name: "假Trojan", Protocol: "trojan", Server: "trojan.example.com", Port: 443,
			Params: map[string]string{"password": "fake-password", "sni": "trojan.example.com",
				"alpn": "h2", "insecure": "1"}},
		{Name: "假HY2", Protocol: "hysteria2", Server: "hy2.example.com", Port: 443,
			Params: map[string]string{"password": "fake-password", "sni": "hy2.example.com",
				"insecure": "0", "alpn": "h3", "obfs": "salamander", "obfs-password": "fake-obfs",
				"up": "50 Mbps", "down": "100"}},
		{Name: "假TUIC", Protocol: "tuic", Server: "tuic.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "password": "fake-password",
				"sni": "tuic.example.com", "alpn": "h3",
				"congestion_control": "bbr", "udp_relay_mode": "native"}},
		{Name: "假AnyTLS", Protocol: "anytls", Server: "anytls.example.com", Port: 443,
			Params: map[string]string{"password": "fake-password", "sni": "anytls.example.com",
				"insecure": "1"}},
	}
}

// decode 把生成的 JSON 解成通用结构并校验合法性。
func decode(t *testing.T, data []byte) map[string]any {
	t.Helper()
	if !json.Valid(data) {
		t.Fatalf("生成的不是合法 JSON:\n%s", data)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("JSON 解析失败: %v", err)
	}
	return m
}

func outboundsByTag(t *testing.T, cfg map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, raw := range cfg["outbounds"].([]any) {
		ob := raw.(map[string]any)
		out[ob["tag"].(string)] = ob
	}
	return out
}

func TestGenerateAllProtocols(t *testing.T) {
	res, err := Generate(fakeNodes(), Options{})
	if err != nil {
		t.Fatalf("Generate 出错: %v", err)
	}
	if len(res.Generated) != 7 || len(res.Skipped) != 0 {
		t.Fatalf("应生成 7 个、无跳过: generated=%v skipped=%v", res.Generated, res.Skipped)
	}
	cfg := decode(t, res.Config)
	obs := outboundsByTag(t, cfg)

	// 分组与直连/阻断出站。
	if obs[TagProxy]["type"] != "selector" || obs[TagProxy]["default"] != "假SS" {
		t.Errorf("selector 应默认第一个节点: %v", obs[TagProxy])
	}
	if obs[TagAuto]["type"] != "urltest" || obs[TagAuto]["url"] != DefaultURLTestURL {
		t.Errorf("urltest 不符: %v", obs[TagAuto])
	}
	if obs[TagDirect]["type"] != "direct" || obs[TagBlock]["type"] != "block" {
		t.Errorf("应有 direct/block 出站: %v %v", obs[TagDirect], obs[TagBlock])
	}

	checks := []struct {
		tag, typ string
		fields   map[string]any
	}{
		{"假SS", "shadowsocks", map[string]any{"method": "aes-256-gcm", "password": "fake-password", "server": "ss.example.com"}},
		{"假VMess", "vmess", map[string]any{"uuid": fakeUUID, "security": "auto"}},
		{"假VLESS", "vless", map[string]any{"uuid": fakeUUID, "flow": "xtls-rprx-vision"}},
		{"假Trojan", "trojan", map[string]any{"password": "fake-password"}},
		{"假HY2", "hysteria2", map[string]any{"password": "fake-password", "up_mbps": float64(50), "down_mbps": float64(100)}},
		{"假TUIC", "tuic", map[string]any{"uuid": fakeUUID, "congestion_control": "bbr", "udp_relay_mode": "native"}},
		{"假AnyTLS", "anytls", map[string]any{"password": "fake-password"}},
	}
	for _, c := range checks {
		ob := obs[c.tag]
		if ob == nil || ob["type"] != c.typ {
			t.Errorf("%s 类型应为 %s: %v", c.tag, c.typ, ob)
			continue
		}
		for k, want := range c.fields {
			if ob[k] != want {
				t.Errorf("%s[%s] = %v, 期望 %v", c.tag, k, ob[k], want)
			}
		}
	}

	// VMess WS 传输 + TLS。
	vmess := obs["假VMess"]
	tr := vmess["transport"].(map[string]any)
	if tr["type"] != "ws" || tr["path"] != "/fake" ||
		tr["headers"].(map[string]any)["Host"] != "cdn.example.com" {
		t.Errorf("vmess ws 传输不符: %v", tr)
	}
	if tls := vmess["tls"].(map[string]any); tls["server_name"] != "vmess.example.com" {
		t.Errorf("vmess tls 不符: %v", tls)
	}

	// VLESS Reality + uTLS。
	vlessTLS := obs["假VLESS"]["tls"].(map[string]any)
	reality := vlessTLS["reality"].(map[string]any)
	if reality["enabled"] != true || reality["public_key"] != "fake-public-key" || reality["short_id"] != "ab12" {
		t.Errorf("reality 不符: %v", reality)
	}
	if vlessTLS["server_name"] != "www.example.com" ||
		vlessTLS["utls"].(map[string]any)["fingerprint"] != "chrome" {
		t.Errorf("vless tls/utls 不符: %v", vlessTLS)
	}

	// Trojan insecure、HY2 obfs。
	if obs["假Trojan"]["tls"].(map[string]any)["insecure"] != true {
		t.Errorf("trojan insecure 应为 true: %v", obs["假Trojan"]["tls"])
	}
	obfs := obs["假HY2"]["obfs"].(map[string]any)
	if obfs["type"] != "salamander" || obfs["password"] != "fake-obfs" {
		t.Errorf("hy2 obfs 不符: %v", obfs)
	}
}

func TestGenerateFromParsedURIs(t *testing.T) {
	// 与导入层联调：URI 解析出的 Params 键名能被本包正确消费。
	ssURI := "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:fake-password")) +
		"@ss.example.com:8388#假SS节点"
	uris := []string{
		ssURI,
		"vless://" + fakeUUID + "@vless.example.com:443?encryption=none&security=reality&type=tcp&sni=www.example.com&flow=xtls-rprx-vision&pbk=fake-public-key&sid=ab12&fp=chrome#假VLESS节点",
		"trojan://fake-password@trojan.example.com:443?sni=trojan.example.com&allowInsecure=1#假Trojan节点",
		"hysteria2://fake-password@hy2.example.com:443?sni=hy2.example.com&obfs=salamander&obfs-password=fake-obfs#假HY2节点",
		"tuic://" + fakeUUID + ":fake-password@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr&udp_relay_mode=native#假TUIC节点",
		"anytls://fake-password@anytls.example.com:443?sni=anytls.example.com&insecure=1#假AnyTLS节点",
	}
	var nodes []configimport.Node
	for _, uri := range uris {
		node, err := configimport.ParseURI(uri)
		if err != nil {
			t.Fatalf("ParseURI 出错: %v", err)
		}
		nodes = append(nodes, node)
	}
	res, err := Generate(nodes, Options{})
	if err != nil {
		t.Fatalf("Generate 出错: %v (skipped=%v)", err, res.Skipped)
	}
	if len(res.Generated) != len(uris) {
		t.Fatalf("应全部生成: %v", res.Skipped)
	}
	decode(t, res.Config)
}

func TestClashStyleParams(t *testing.T) {
	// Clash 导入键名：ss 用 cipher、vmess 用 cipher+tls+alterId、
	// trojan 用 sni+skip-cert-verify、tuic 用 congestion-controller。
	nodes := []configimport.Node{
		{Name: "假ClashSS", Protocol: "ss", Server: "ss.example.com", Port: 8388,
			Params: map[string]string{"cipher": "chacha20-ietf-poly1305", "password": "fake-password", "udp": "true"}},
		{Name: "假ClashVMess", Protocol: "vmess", Server: "vmess.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "alterId": "0", "cipher": "auto",
				"network": "ws", "tls": "true", "servername": "vmess.example.com"}},
		{Name: "假ClashTrojan", Protocol: "trojan", Server: "trojan.example.com", Port: 443,
			Params: map[string]string{"password": "fake-password", "sni": "trojan.example.com",
				"skip-cert-verify": "true", "network": "grpc"}},
		{Name: "假ClashTUIC", Protocol: "tuic", Server: "tuic.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "password": "fake-password",
				"sni": "tuic.example.com", "congestion-controller": "bbr", "reduce-rtt": "true"}},
	}
	res, err := Generate(nodes, Options{})
	if err != nil {
		t.Fatalf("Generate 出错: %v", err)
	}
	obs := outboundsByTag(t, decode(t, res.Config))
	if obs["假ClashSS"]["method"] != "chacha20-ietf-poly1305" {
		t.Errorf("clash ss cipher 应映射为 method: %v", obs["假ClashSS"])
	}
	if obs["假ClashVMess"]["security"] != "auto" ||
		obs["假ClashVMess"]["tls"].(map[string]any)["server_name"] != "vmess.example.com" {
		t.Errorf("clash vmess 不符: %v", obs["假ClashVMess"])
	}
	if obs["假ClashTrojan"]["tls"].(map[string]any)["insecure"] != true {
		t.Errorf("clash trojan skip-cert-verify 应映射 insecure: %v", obs["假ClashTrojan"])
	}
	if obs["假ClashTUIC"]["congestion_control"] != "bbr" || obs["假ClashTUIC"]["zero_rtt_handshake"] != true {
		t.Errorf("clash tuic 不符: %v", obs["假ClashTUIC"])
	}
	// ws/grpc 真缺路径/服务名参数 → 降级警告明示，不假装参数齐全。
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "没有 WebSocket 路径/Host 参数") ||
		!strings.Contains(joined, "没有 gRPC 服务名参数") {
		t.Errorf("应有 ws/grpc 缺参数的降级警告: %v", res.Warnings)
	}
	if strings.Contains(joined, "尚未展开") {
		t.Errorf("嵌套字段已展开，不应再有未展开警告: %v", res.Warnings)
	}
}

func TestTransports(t *testing.T) {
	nodes := []configimport.Node{
		{Name: "假gRPC", Protocol: "vless", Server: "a.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "security": "tls", "type": "grpc",
				"sni": "a.example.com", "serviceName": "fake-service"}},
		{Name: "假H2", Protocol: "vless", Server: "b.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "security": "tls", "type": "h2",
				"sni": "b.example.com", "host": "cdn.example.com", "path": "/fake"}},
		{Name: "假HTTPUpgrade", Protocol: "vless", Server: "c.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "security": "tls", "type": "httpupgrade",
				"sni": "c.example.com", "host": "cdn.example.com", "path": "/fake"}},
		{Name: "假WS早期数据", Protocol: "vless", Server: "d.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "security": "tls", "type": "ws",
				"sni": "d.example.com", "host": "cdn.example.com", "path": "/fake?ed=2048"}},
	}
	res, err := Generate(nodes, Options{})
	if err != nil {
		t.Fatalf("Generate 出错: %v", err)
	}
	obs := outboundsByTag(t, decode(t, res.Config))
	if tr := obs["假gRPC"]["transport"].(map[string]any); tr["type"] != "grpc" || tr["service_name"] != "fake-service" {
		t.Errorf("grpc 传输不符: %v", tr)
	}
	if tr := obs["假H2"]["transport"].(map[string]any); tr["type"] != "http" ||
		tr["host"].([]any)[0] != "cdn.example.com" || tr["path"] != "/fake" {
		t.Errorf("h2 传输不符: %v", tr)
	}
	if tr := obs["假HTTPUpgrade"]["transport"].(map[string]any); tr["type"] != "httpupgrade" ||
		tr["host"] != "cdn.example.com" {
		t.Errorf("httpupgrade 传输不符: %v", tr)
	}
	if tr := obs["假WS早期数据"]["transport"].(map[string]any); tr["path"] != "/fake" ||
		tr["max_early_data"] != float64(2048) {
		t.Errorf("ws 早期数据不符: %v", tr)
	}
}

func TestModes(t *testing.T) {
	nodes := fakeNodes()[:2]

	t.Run("规则模式", func(t *testing.T) {
		res, err := Generate(nodes, Options{Mode: ModeRule})
		if err != nil {
			t.Fatal(err)
		}
		cfg := decode(t, res.Config)
		route := cfg["route"].(map[string]any)
		if route["final"] != TagProxy {
			t.Errorf("规则模式 final 应为 proxy: %v", route["final"])
		}
		ruleSets := route["rule_set"].([]any)
		if len(ruleSets) != 2 {
			t.Fatalf("应有 geosite-cn/geoip-cn 两个规则集: %v", ruleSets)
		}
		urls := map[string]string{}
		for _, raw := range ruleSets {
			rs := raw.(map[string]any)
			urls[rs["tag"].(string)] = rs["url"].(string)
			if rs["type"] != "remote" || rs["format"] != "binary" {
				t.Errorf("规则集应为 remote binary: %v", rs)
			}
		}
		if urls["geosite-cn"] != DefaultGeositeCNURL || urls["geoip-cn"] != DefaultGeoIPCNURL {
			t.Errorf("规则集默认 URL 不符: %v", urls)
		}
		if !strings.Contains(string(res.Config), `"ip_is_private": true`) ||
			!strings.Contains(string(res.Config), `"rule_set": [`) {
			t.Error("规则模式应有私有网段直连与规则集直连规则")
		}
		dns := cfg["dns"].(map[string]any)
		if dns["final"] != "dns-remote" {
			t.Errorf("规则模式 DNS final 应为 dns-remote: %v", dns["final"])
		}
	})

	t.Run("规则模式关规则集", func(t *testing.T) {
		res, err := Generate(nodes, Options{Mode: ModeRule, DisableRuleSets: true})
		if err != nil {
			t.Fatal(err)
		}
		route := decode(t, res.Config)["route"].(map[string]any)
		if _, ok := route["rule_set"]; ok {
			t.Errorf("关规则集后不应有 rule_set: %v", route)
		}
		if route["final"] != TagProxy {
			t.Errorf("final 仍应为 proxy: %v", route["final"])
		}
	})

	t.Run("全局模式", func(t *testing.T) {
		res, err := Generate(nodes, Options{Mode: ModeGlobal})
		if err != nil {
			t.Fatal(err)
		}
		cfg := decode(t, res.Config)
		route := cfg["route"].(map[string]any)
		if route["final"] != TagProxy {
			t.Errorf("全局模式 final 应为 proxy: %v", route["final"])
		}
		if _, ok := route["rule_set"]; ok {
			t.Errorf("全局模式不应下载规则集: %v", route)
		}
		if strings.Contains(string(res.Config), "geosite-cn") {
			t.Error("全局模式不应引用 geosite-cn")
		}
	})

	t.Run("直连模式", func(t *testing.T) {
		res, err := Generate(nodes, Options{Mode: ModeDirect, EnableFakeIP: true})
		if err != nil {
			t.Fatal(err)
		}
		cfg := decode(t, res.Config)
		if cfg["route"].(map[string]any)["final"] != TagDirect {
			t.Errorf("直连模式 final 应为 direct: %v", cfg["route"])
		}
		dns := cfg["dns"].(map[string]any)
		if dns["final"] != "dns-direct" {
			t.Errorf("直连模式 DNS final 应为 dns-direct: %v", dns["final"])
		}
		if strings.Contains(string(res.Config), "fakeip") {
			t.Error("直连模式不应生成 FakeIP")
		}
		if len(res.Warnings) == 0 {
			t.Error("直连模式忽略 FakeIP 应给警告")
		}
	})
}

func TestLANShare(t *testing.T) {
	nodes := fakeNodes()[:1]

	res, err := Generate(nodes, Options{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res.Config)
	inbounds := cfg["inbounds"].([]any)
	if len(inbounds) != 1 {
		t.Fatalf("默认只应有本地入站: %v", inbounds)
	}
	local := inbounds[0].(map[string]any)
	if local["listen"] != "127.0.0.1" || local["listen_port"] != float64(DefaultMixedPort) {
		t.Errorf("本地入站不符: %v", local)
	}
	if strings.Contains(string(res.Config), "lan-in") {
		t.Error("共享关时不应出现 lan-in")
	}

	res, err = Generate(nodes, Options{LANShare: true})
	if err != nil {
		t.Fatal(err)
	}
	cfg = decode(t, res.Config)
	inbounds = cfg["inbounds"].([]any)
	if len(inbounds) != 2 {
		t.Fatalf("共享开应有两个入站: %v", inbounds)
	}
	lan := inbounds[1].(map[string]any)
	if lan["listen"] != "0.0.0.0" || lan["listen_port"] != float64(DefaultLANSharePort) {
		t.Errorf("共享入站不符: %v", lan)
	}
	// 第一条路由规则：共享入站 + 来源非私有 → reject。
	rules := cfg["route"].(map[string]any)["rules"].([]any)
	first := rules[0].(map[string]any)
	if first["type"] != "logical" || first["action"] != "reject" {
		t.Errorf("共享来源限制规则不符: %v", first)
	}
	if !strings.Contains(string(res.Config), `"source_ip_is_private": true`) {
		t.Error("应限制共享来源为私有网段")
	}

	if _, err := Generate(nodes, Options{LANShare: true, MixedPort: 18080, LANSharePort: 18080}); err == nil {
		t.Error("共享端口与本地端口相同应报错")
	}
}

func TestSkipCounting(t *testing.T) {
	nodes := append(fakeNodes()[:1],
		configimport.Node{Name: "假XHTTP", Protocol: "vless", Server: "x.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "security": "tls", "type": "xhttp", "sni": "x.example.com"}},
		configimport.Node{Name: "假SSR", Protocol: "ssr", Server: "ssr.example.com", Port: 8388,
			Params: map[string]string{"password": "fake-password"}},
		configimport.Node{Name: "假未知", Protocol: "wireguard", Server: "wg.example.com", Port: 51820,
			Params: map[string]string{}},
		configimport.Node{Name: "假缺UUID", Protocol: "vmess", Server: "vmess.example.com", Port: 443,
			Params: map[string]string{"network": "ws"}},
		configimport.Node{Name: "假缺密码", Protocol: "ss", Server: "ss.example.com", Port: 8388,
			Params: map[string]string{"method": "aes-256-gcm"}},
		configimport.Node{Name: "假Reality缺公钥", Protocol: "vless", Server: "r.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "security": "reality", "sni": "www.example.com"}},
	)
	res, err := Generate(nodes, Options{})
	if err != nil {
		t.Fatalf("有可用节点时不应报错: %v", err)
	}
	if len(res.Generated) != 1 || len(res.Skipped) != 6 {
		t.Fatalf("应生成 1、跳过 6: generated=%v skipped=%v", res.Generated, res.Skipped)
	}
	wantCounts := map[SkipCategory]int{
		SkipXHTTP: 1, SkipSSR: 1, SkipUnsupportedProtocol: 1, SkipMissingParam: 3,
	}
	for cat, want := range wantCounts {
		if res.Counts[cat] != want {
			t.Errorf("Counts[%s] = %d, 期望 %d（全部计数 %v）", cat, res.Counts[cat], want, res.Counts)
		}
	}
	for _, s := range res.Skipped {
		if s.Reason == "" || !strings.Contains(s.Reason, "已跳过") {
			t.Errorf("跳过原因应为中文说明: %+v", s)
		}
	}
	decode(t, res.Config)
}

func TestAllSkippedIsError(t *testing.T) {
	nodes := []configimport.Node{
		{Name: "假XHTTP", Protocol: "vless", Server: "x.example.com", Port: 443,
			Params: map[string]string{"uuid": fakeUUID, "type": "xhttp"}},
		{Name: "假SSR", Protocol: "ssr", Server: "ssr.example.com", Port: 8388,
			Params: map[string]string{"password": "fake-password"}},
	}
	res, err := Generate(nodes, Options{})
	if err == nil {
		t.Fatal("全部跳过应报错，不能生成空配置冒充成功")
	}
	if len(res.Config) != 0 {
		t.Error("全部跳过时 Config 应为空")
	}
	if res.Counts[SkipXHTTP] != 1 || res.Counts[SkipSSR] != 1 {
		t.Errorf("出错时仍应有分类计数: %v", res.Counts)
	}
	if !strings.Contains(err.Error(), "没有可用节点") {
		t.Errorf("错误信息应说明没有可用节点: %v", err)
	}

	if _, err := Generate(nil, Options{}); err == nil {
		t.Error("空节点列表应报错")
	}
}

func TestDeterministic(t *testing.T) {
	nodes := fakeNodes()
	// 重名节点 tag 后缀也应确定。
	nodes = append(nodes, nodes[0], nodes[0])
	opts := Options{LANShare: true, EnableFakeIP: true, CacheFilePath: "/tmp/fake-cache.db"}
	first, err := Generate(nodes, opts)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		again, err := Generate(nodes, opts)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first.Config, again.Config) {
			t.Fatalf("第 %d 次生成与第一次字节不一致", i)
		}
	}
	obs := outboundsByTag(t, decode(t, first.Config))
	if obs["假SS (2)"] == nil || obs["假SS (3)"] == nil {
		t.Errorf("重名节点应加后缀: %v", first.Generated)
	}
}

func TestDNSAndFakeIP(t *testing.T) {
	res, err := Generate(fakeNodes()[:1], Options{EnableFakeIP: true})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res.Config)
	dns := cfg["dns"].(map[string]any)
	servers := map[string]map[string]any{}
	for _, raw := range dns["servers"].([]any) {
		s := raw.(map[string]any)
		servers[s["tag"].(string)] = s
	}
	if servers["dns-direct"]["type"] != "https" || servers["dns-direct"]["server"] != "223.5.5.5" {
		t.Errorf("直连 DNS 默认不符: %v", servers["dns-direct"])
	}
	if servers["dns-remote"]["server"] != "1.1.1.1" || servers["dns-remote"]["detour"] != TagProxy {
		t.Errorf("远程 DNS 应经代理: %v", servers["dns-remote"])
	}
	if servers["dns-fakeip"]["type"] != "fakeip" || servers["dns-fakeip"]["inet4_range"] != "198.18.0.0/15" {
		t.Errorf("fakeip 服务器不符: %v", servers["dns-fakeip"])
	}
	if cfg["route"].(map[string]any)["default_domain_resolver"] != "dns-direct" {
		t.Error("节点域名应由直连 DNS 解析")
	}

	// 自定义 DNS 写法。
	res, err = Generate(fakeNodes()[:1], Options{
		DirectDNS: "local", RemoteDNS: "tls://8.8.8.8:853",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Config), `"type": "local"`) ||
		!strings.Contains(string(res.Config), `"server_port": 853`) {
		t.Errorf("自定义 DNS 不符:\n%s", res.Config)
	}
	if _, err := Generate(fakeNodes()[:1], Options{DirectDNS: "gopher://example.com"}); err == nil {
		t.Error("不支持的 DNS 方式应报错")
	}
}

func TestOptionValidation(t *testing.T) {
	nodes := fakeNodes()[:1]
	bad := []Options{
		{Mode: "turbo"},
		{MixedPort: 70000},
		{URLTestURL: "ftp://example.com"},
		{URLTestInterval: "一会儿"},
		{DNSStrategy: "ipv9"},
		{LogLevel: "loud"},
		{SelectedTag: "不存在的节点"},
	}
	for i, opts := range bad {
		if _, err := Generate(nodes, opts); err == nil {
			t.Errorf("第 %d 组坏选项应报错: %+v", i, opts)
		}
	}
	// 选中 auto 合法。
	res, err := Generate(nodes, Options{SelectedTag: TagAuto})
	if err != nil {
		t.Fatal(err)
	}
	obs := outboundsByTag(t, decode(t, res.Config))
	if obs[TagProxy]["default"] != TagAuto {
		t.Errorf("selector 默认应为 auto: %v", obs[TagProxy])
	}
}

func TestLocalRuleSets(t *testing.T) {
	nodes := fakeNodes()[:2]
	res, err := Generate(nodes, Options{
		Mode:          ModeRule,
		GeositeCNPath: `C:\Users\fake\AppData\Local\LinkGo\rulesets\geosite-cn.srs`,
		GeoIPCNPath:   `C:\Users\fake\AppData\Local\LinkGo\rulesets\geoip-cn.srs`,
		// 本地路径已给时远程 URL 即使写错也不该拦生成（不会联网下载）。
		GeositeCNURL: "不是地址",
		GeoIPCNURL:   "也不是地址",
	})
	if err != nil {
		t.Fatalf("本地规则集 Generate 出错: %v", err)
	}
	route := decode(t, res.Config)["route"].(map[string]any)
	ruleSets := route["rule_set"].([]any)
	if len(ruleSets) != 2 {
		t.Fatalf("应有 2 个本地规则集: %v", ruleSets)
	}
	wantPaths := map[string]string{
		"geosite-cn": `C:\Users\fake\AppData\Local\LinkGo\rulesets\geosite-cn.srs`,
		"geoip-cn":   `C:\Users\fake\AppData\Local\LinkGo\rulesets\geoip-cn.srs`,
	}
	for _, raw := range ruleSets {
		rs := raw.(map[string]any)
		tag := rs["tag"].(string)
		if rs["type"] != "local" || rs["format"] != "binary" || rs["path"] != wantPaths[tag] {
			t.Errorf("规则集 %s 应为 local binary + 本地路径: %v", tag, rs)
		}
		if _, ok := rs["url"]; ok {
			t.Errorf("本地规则集 %s 不应带 url（首次连接不联网下载）: %v", tag, rs)
		}
		if _, ok := rs["update_interval"]; ok {
			t.Errorf("本地规则集 %s 不应带 update_interval: %v", tag, rs)
		}
	}
	if strings.Contains(string(res.Config), "raw.githubusercontent.com") {
		t.Error("本地规则集配置不应再引用远程 raw 地址")
	}
}

func TestMixedLocalAndRemoteRuleSets(t *testing.T) {
	res, err := Generate(fakeNodes()[:1], Options{
		Mode: ModeRule, GeositeCNPath: "/tmp/fake/geosite-cn.srs",
	})
	if err != nil {
		t.Fatalf("Generate 出错: %v", err)
	}
	route := decode(t, res.Config)["route"].(map[string]any)
	byTag := map[string]map[string]any{}
	for _, raw := range route["rule_set"].([]any) {
		rs := raw.(map[string]any)
		byTag[rs["tag"].(string)] = rs
	}
	if byTag["geosite-cn"]["type"] != "local" {
		t.Errorf("geosite-cn 应为 local: %v", byTag["geosite-cn"])
	}
	if byTag["geoip-cn"]["type"] != "remote" || byTag["geoip-cn"]["url"] != DefaultGeoIPCNURL {
		t.Errorf("geoip-cn 未给本地路径应仍为 remote: %v", byTag["geoip-cn"])
	}
}

// TestHysteriaSocksHTTP 覆盖 0.1.10 新增协议：hysteria（v1）、
// socks5、http/https，以及 ss 加密方式简写别名。字段名按
// sing-box 官方 outbound 文档（hysteria 的 obfs 是字符串、
// auth_str；socks 的 version 是字符串 "5"）。
func TestHysteriaSocksHTTP(t *testing.T) {
	nodes := []configimport.Node{
		{Name: "假HY1", Protocol: "hysteria", Server: "hy1.example.com", Port: 443,
			Params: map[string]string{"auth-str": "fake-auth", "up": "50", "down": "100",
				"obfs": "fake-obfs", "sni": "hy1.example.com", "skip-cert-verify": "true"}},
		{Name: "假SOCKS", Protocol: "socks5", Server: "socks.example.com", Port: 1080,
			Params: map[string]string{"username": "fake-user", "password": "fake-password"}},
		{Name: "假HTTP", Protocol: "http", Server: "http.example.com", Port: 8080,
			Params: map[string]string{"username": "fake-user", "password": "fake-password"}},
		{Name: "假HTTPS", Protocol: "https", Server: "https.example.com", Port: 8443,
			Params: map[string]string{"username": "fake-user", "password": "fake-password",
				"sni": "https.example.com"}},
		{Name: "假SS别名", Protocol: "ss", Server: "ss.example.com", Port: 8388,
			Params: map[string]string{"cipher": "chacha20-poly1305", "password": "fake-password"}},
	}
	res, err := Generate(nodes, Options{})
	if err != nil {
		t.Fatalf("Generate 出错: %v (skipped=%v)", err, res.Skipped)
	}
	if len(res.Generated) != len(nodes) || len(res.Skipped) != 0 {
		t.Fatalf("应全部生成: generated=%v skipped=%v", res.Generated, res.Skipped)
	}
	obs := outboundsByTag(t, decode(t, res.Config))
	hy1 := obs["假HY1"]
	if hy1["type"] != "hysteria" || hy1["auth_str"] != "fake-auth" ||
		hy1["obfs"] != "fake-obfs" || hy1["up_mbps"] != float64(50) ||
		hy1["down_mbps"] != float64(100) {
		t.Errorf("hysteria 出站不符: %v", hy1)
	}
	if tls, ok := hy1["tls"].(map[string]any); !ok || tls["server_name"] != "hy1.example.com" || tls["insecure"] != true {
		t.Errorf("hysteria tls 不符: %v", hy1["tls"])
	}
	socks := obs["假SOCKS"]
	if socks["type"] != "socks" || socks["version"] != "5" ||
		socks["username"] != "fake-user" || socks["password"] != "fake-password" {
		t.Errorf("socks 出站不符: %v", socks)
	}
	if _, hasTLS := socks["tls"]; hasTLS {
		t.Errorf("socks 出站不应带 tls: %v", socks)
	}
	if obs["假HTTP"]["type"] != "http" || obs["假HTTP"]["username"] != "fake-user" {
		t.Errorf("http 出站不符: %v", obs["假HTTP"])
	}
	if _, hasTLS := obs["假HTTP"]["tls"]; hasTLS {
		t.Errorf("普通 http 代理不应带 tls: %v", obs["假HTTP"])
	}
	https := obs["假HTTPS"]
	if https["type"] != "http" {
		t.Errorf("https 应生成 http 出站: %v", https)
	}
	if tls, ok := https["tls"].(map[string]any); !ok || tls["server_name"] != "https.example.com" {
		t.Errorf("https tls 不符: %v", https["tls"])
	}
	if obs["假SS别名"]["method"] != "chacha20-ietf-poly1305" {
		t.Errorf("ss 加密别名应归一: %v", obs["假SS别名"])
	}

	// URI 导入联调：四种新链接都能解析并生成。
	uris := []string{
		"hysteria://fake-auth@hy1.example.com:443?upmbps=50&downmbps=100&sni=hy1.example.com#假HY1链接",
		"socks5://fake-user:fake-password@socks.example.com:1080#假SOCKS链接",
		"http://fake-user:fake-password@http.example.com:8080#假HTTP链接",
		"https://fake-user:fake-password@https.example.com:8443?sni=https.example.com#假HTTPS链接",
	}
	var uriNodes []configimport.Node
	for _, uri := range uris {
		node, err := configimport.ParseURI(uri)
		if err != nil {
			t.Fatalf("ParseURI(%s) 出错: %v", uri, err)
		}
		uriNodes = append(uriNodes, node)
	}
	res2, err := Generate(uriNodes, Options{})
	if err != nil || len(res2.Generated) != len(uris) {
		t.Fatalf("URI 节点应全部生成: err=%v skipped=%v", err, res2.Skipped)
	}
	decode(t, res2.Config)
}
