package configimport

import (
	"fmt"
	"strconv"
	"strings"
)

// Surge / Quantumult X / Loon 风格节点行解析（尽力而为）：
//
//	Surge:  名字 = ss, 服务器, 端口, encrypt-method=..., password=...
//	        名字 = vmess, 服务器, 端口, username=UUID, ws=true, ws-path=/, tls=true
//	        名字 = trojan/hysteria2/tuic/socks5/http/https, 服务器, 端口, password=...
//	Loon:   名字 = Shadowsocks,服务器,端口,加密方式,密码,...
//	        名字 = VMess,服务器,端口,加密方式,UUID,transport=ws,...
//	QX:     shadowsocks=服务器:端口, method=..., password=..., tag=名字
//	        vmess=服务器:端口, password=UUID, obfs=wss, obfs-host=..., tag=名字
//
// 配置文件形态带 [Proxy] 段时只解析该段；无段头时逐行尝试。
// 解析不了的行计入 warnings，不整份失败。

var surgeProtocols = map[string]string{
	"ss": "ss", "shadowsocks": "ss", "ssr": "ssr",
	"vmess": "vmess", "vless": "vless", "trojan": "trojan",
	"hysteria": "hysteria", "hysteria2": "hysteria2", "hy2": "hysteria2",
	"tuic": "tuic", "anytls": "anytls",
	"socks": "socks5", "socks5": "socks5", "socks5-tls": "socks5",
	"http": "http", "https": "https",
}

// looksLikeSurgeList 粗判内容里有没有 Surge/QX/Loon 节点行。
func looksLikeSurgeList(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if _, ok := surgeLineProtocol(line); ok {
			return true
		}
	}
	return false
}

// surgeLineProtocol 若该行像节点行，返回归一化协议。
func surgeLineProtocol(line string) (string, bool) {
	// QX: shadowsocks=host:port, ...
	if eq := strings.Index(line, "="); eq > 0 {
		head := strings.ToLower(strings.TrimSpace(line[:eq]))
		if proto, ok := surgeProtocols[head]; ok {
			rest := strings.TrimSpace(line[eq+1:])
			// QX 形态等号后直接是 host:port（不含空格开头段）。
			if rest != "" && !strings.HasPrefix(rest, ",") {
				return proto, true
			}
		}
	}
	// Surge/Loon: 名字 = 协议, ...
	if eq := strings.Index(line, "="); eq > 0 {
		rest := strings.TrimSpace(line[eq+1:])
		first := strings.ToLower(strings.TrimSpace(strings.SplitN(rest, ",", 2)[0]))
		if proto, ok := surgeProtocols[first]; ok && strings.Contains(rest, ",") {
			return proto, true
		}
	}
	return "", false
}

func parseSurgeList(name string, text string) (*Profile, error) {
	var nodes []Node
	var warnings []string
	section := ""
	sawSection := false
	for i, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			sawSection = true
			continue
		}
		if sawSection && section != "proxy" && section != "proxies" && section != "server" && section != "servers" {
			continue
		}
		node, err := parseSurgeLine(line)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("第 %d 行跳过：%v", i+1, err))
			continue
		}
		nodes = append(nodes, node)
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("没有解析出任何可用节点（Surge/Quantumult X/Loon 风格节点行）")
	}
	return &Profile{
		Name: name, Source: SourceSurgeList, DetectedFormat: SourceSurgeList,
		Nodes: nodes, Warnings: warnings,
	}, nil
}

func parseSurgeLine(line string) (Node, error) {
	eq := strings.Index(line, "=")
	if eq <= 0 {
		return Node{}, fmt.Errorf("不是节点行")
	}
	head := strings.TrimSpace(line[:eq])
	rest := strings.TrimSpace(line[eq+1:])

	// QX 形态：协议=host:port, k=v, ..., tag=名字
	if proto, ok := surgeProtocols[strings.ToLower(head)]; ok {
		parts := splitSurgeParts(rest)
		if len(parts) == 0 {
			return Node{}, fmt.Errorf("节点行缺少服务器")
		}
		server, port, err := splitHostPort(strings.TrimSpace(parts[0]))
		if err != nil {
			return Node{}, err
		}
		kv := surgeKV(parts[1:])
		nodeName := kv["tag"]
		if nodeName == "" {
			nodeName = defaultNodeName(proto, server, port)
		}
		return surgeNode(proto, nodeName, server, port, kv, nil), nil
	}

	// Surge/Loon 形态：名字 = 协议, 服务器, 端口, ...
	parts := splitSurgeParts(rest)
	if len(parts) < 3 {
		return Node{}, fmt.Errorf("节点行字段太少")
	}
	proto, ok := surgeProtocols[strings.ToLower(strings.TrimSpace(parts[0]))]
	if !ok {
		return Node{}, fmt.Errorf("不支持的协议「%s」", strings.TrimSpace(parts[0]))
	}
	server := strings.TrimSpace(parts[1])
	port, err := parsePort(strings.TrimSpace(parts[2]))
	if err != nil {
		return Node{}, err
	}
	if server == "" {
		return Node{}, fmt.Errorf("节点缺少服务器地址")
	}
	// Loon 位置参数：协议后依次是加密方式/密码等无键字段。
	var positional []string
	var kvParts []string
	for _, part := range parts[3:] {
		if strings.Contains(part, "=") {
			kvParts = append(kvParts, part)
		} else if strings.TrimSpace(part) != "" {
			positional = append(positional, strings.TrimSpace(part))
		}
	}
	kv := surgeKV(kvParts)
	nodeName := head
	if nodeName == "" {
		nodeName = defaultNodeName(proto, server, port)
	}
	return surgeNode(proto, nodeName, server, port, kv, positional), nil
}

// splitSurgeParts 按逗号切分，忽略引号内的逗号。
func splitSurgeParts(s string) []string {
	var parts []string
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				b.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case ',':
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	parts = append(parts, b.String())
	return parts
}

func surgeKV(parts []string) map[string]string {
	kv := map[string]string{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if eq := strings.Index(part, "="); eq > 0 {
			key := strings.ToLower(strings.TrimSpace(part[:eq]))
			kv[key] = strings.Trim(strings.TrimSpace(part[eq+1:]), `"'`)
		}
	}
	return kv
}

func surgeNode(proto, name, server string, port int, kv map[string]string, positional []string) Node {
	params := map[string]string{}
	set := func(key, value string) {
		if strings.TrimSpace(value) != "" {
			if _, exists := params[key]; !exists {
				params[key] = value
			}
		}
	}
	truthy := func(keys ...string) bool {
		for _, k := range keys {
			v := strings.ToLower(kv[k])
			if v == "true" || v == "1" || v == "yes" {
				return true
			}
		}
		return false
	}

	// 位置参数（Loon）：ss=加密方式,密码；vmess=加密方式,UUID；
	// trojan/hy2=密码。
	switch proto {
	case "ss":
		if len(positional) > 0 {
			set("method", positional[0])
		}
		if len(positional) > 1 {
			set("password", positional[1])
		}
	case "vmess":
		if len(positional) > 0 {
			set("cipher", positional[0])
		}
		if len(positional) > 1 {
			set("uuid", positional[1])
		}
	default:
		if len(positional) > 0 {
			set("password", positional[0])
		}
	}

	set("method", firstKV(kv, "encrypt-method", "method", "cipher"))
	set("cipher", firstKV(kv, "cipher", "encrypt-method", "method"))
	set("password", kv["password"])
	set("username", kv["username"])
	set("uuid", firstKV(kv, "uuid", "id"))
	if proto == "vmess" || proto == "vless" {
		// Surge vmess 用 username 装 UUID；QX vmess 用 password 装。
		if params["uuid"] == "" {
			set("uuid", kv["username"])
		}
		if params["uuid"] == "" {
			set("uuid", kv["password"])
		}
	}
	if proto == "tuic" {
		set("uuid", kv["uuid"])
		set("password", firstKV(kv, "password", "token"))
		set("congestion_control", firstKV(kv, "congestion-control", "congestion_control"))
	}
	set("sni", firstKV(kv, "sni", "tls-host", "tls-name", "servername", "peer"))
	set("alpn", kv["alpn"])
	set("flow", kv["flow"])
	set("plugin", kv["plugin"])
	set("obfs", firstKV(kv, "obfs", "obfs-name"))
	set("obfs-host", kv["obfs-host"])
	set("obfs-password", kv["obfs-password"])
	set("up", firstKV(kv, "upload-bandwidth", "up"))
	set("down", firstKV(kv, "download-bandwidth", "down"))
	if truthy("skip-cert-verify", "tls-verification-false") || strings.EqualFold(kv["tls-verification"], "false") {
		set("insecure", "true")
	}
	// TLS 开关。
	if truthy("tls", "over-tls", "tls-enabled") || proto == "trojan" || proto == "hysteria2" || proto == "tuic" || proto == "https" {
		set("tls", "true")
		set("security", "tls")
	}
	// 传输：ws / wss / transport=ws / obfs=ws|wss（QX vmess）。
	transport := strings.ToLower(firstKV(kv, "transport", "network", "type"))
	obfs := strings.ToLower(kv["obfs"])
	if truthy("ws") || transport == "ws" || transport == "websocket" || obfs == "ws" || obfs == "wss" {
		set("type", "ws")
		set("network", "ws")
		if obfs == "wss" {
			set("tls", "true")
			set("security", "tls")
		}
	} else if transport != "" && transport != "tcp" {
		set("type", transport)
		set("network", transport)
	}
	set("path", firstKV(kv, "ws-path", "path", "obfs-uri", "uri"))
	set("host", firstKV(kv, "ws-host", "host", "obfs-host"))
	// ws-headers=Host:example.com;X-Key:value 或 Host:example.com
	if headers := firstKV(kv, "ws-headers", "headers"); headers != "" {
		flat := map[string]string{}
		for _, pair := range strings.FieldsFunc(headers, func(r rune) bool { return r == ';' || r == '|' }) {
			if colon := strings.Index(pair, ":"); colon > 0 {
				flat[strings.TrimSpace(pair[:colon])] = strings.TrimSpace(pair[colon+1:])
			}
		}
		if len(flat) > 0 {
			var sb strings.Builder
			sb.WriteString("{")
			first := true
			for k, v := range flat {
				if !first {
					sb.WriteString(",")
				}
				first = false
				sb.WriteString(strconv.Quote(k) + ":" + strconv.Quote(v))
				if strings.EqualFold(k, "host") {
					set("host", v)
				}
			}
			sb.WriteString("}")
			set("headers", sb.String())
		}
	}
	set("grpc-service-name", firstKV(kv, "grpc-service-name", "service-name"))
	set("public-key", firstKV(kv, "public-key", "pbk"))
	set("short-id", firstKV(kv, "short-id", "sid"))
	if params["public-key"] != "" {
		params["security"] = "reality"
	}
	// ss obfs 插件形态：obfs=http/tls + obfs-host → SIP003 obfs-local。
	if proto == "ss" && (obfs == "http" || obfs == "tls") {
		set("plugin", "obfs-local")
		opts := "obfs=" + obfs
		if kv["obfs-host"] != "" {
			opts += ";obfs-host=" + kv["obfs-host"]
		}
		set("plugin_opts", opts)
		delete(params, "obfs")
		delete(params, "obfs-host")
	}
	return Node{Name: name, Protocol: proto, Server: server, Port: port, Params: params}
}

func firstKV(kv map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(kv[k]); v != "" {
			return v
		}
	}
	return ""
}
