package configimport

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// supportedSchemes 是 ParseURI 支持的协议 scheme（小写）。
var supportedSchemes = map[string]bool{
	"ss":        true,
	"vmess":     true,
	"vless":     true,
	"trojan":    true,
	"hysteria2": true,
	"hy2":       true,
	"hysteria":  true,
	"tuic":      true,
	"anytls":    true,
	"socks5":    true,
	"socks":     true,
	"http":      true,
	"https":     true,
}

// IsSupportedScheme 判断 scheme 是否为支持的节点协议。
func IsSupportedScheme(scheme string) bool {
	return supportedSchemes[strings.ToLower(scheme)]
}

// ParseURI 解析单个节点 URI。
//
// 支持 ss（SIP002 与旧式 base64）、vmess（base64 JSON）、vless、
// trojan、hysteria、hysteria2（含 hy2 别名）、tuic、anytls、socks5、http/https。
func ParseURI(raw string) (Node, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Node{}, fmt.Errorf("节点链接是空的")
	}
	idx := strings.Index(raw, "://")
	if idx <= 0 {
		return Node{}, fmt.Errorf("节点链接格式不对，缺少协议头（如 ss://、vless://）：%s", truncate(raw))
	}
	scheme := strings.ToLower(raw[:idx])
	if !supportedSchemes[scheme] {
		return Node{}, fmt.Errorf("不支持的协议「%s」，目前支持 ss、vmess、vless、trojan、hysteria、hysteria2、tuic、anytls、socks5、http", scheme)
	}
	switch scheme {
	case "ss":
		return parseSS(raw)
	case "vmess":
		return parseVMess(raw)
	default:
		return parseStandardURI(raw, scheme)
	}
}

// parseStandardURI 解析形如 scheme://认证信息@主机:端口?参数#名称 的 URI，
// 覆盖 vless / trojan / hysteria / hysteria2 / tuic / anytls / socks5 / http。
func parseStandardURI(raw, scheme string) (Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Node{}, fmt.Errorf("节点链接解析失败：%v", err)
	}
	server := u.Hostname()
	if server == "" {
		return Node{}, fmt.Errorf("%s 节点缺少服务器地址", scheme)
	}
	port, err := parsePort(u.Port())
	if err != nil {
		return Node{}, fmt.Errorf("%s 节点%s", scheme, err)
	}

	protocol := scheme
	if scheme == "hy2" {
		protocol = "hysteria2"
	}
	node := Node{
		Protocol: protocol,
		Server:   server,
		Port:     port,
		RawURI:   raw,
		Params:   map[string]string{},
	}
	// 查询参数原样保留（sni、type、security、flow、alpn、insecure 等）。
	for key, values := range u.Query() {
		if len(values) > 0 {
			node.Params[key] = values[0]
		}
	}
	// 归一化常见别名，方便后续内核层统一读取。
	if _, ok := node.Params["insecure"]; !ok {
		if v, ok := node.Params["allowInsecure"]; ok {
			node.Params["insecure"] = v
		}
	}

	username := ""
	password := ""
	hasPassword := false
	if u.User != nil {
		username = u.User.Username()
		password, hasPassword = u.User.Password()
	}

	switch protocol {
	case "vless":
		if username == "" {
			return Node{}, fmt.Errorf("vless 节点缺少 UUID")
		}
		node.Params["uuid"] = username
		if _, ok := node.Params["encryption"]; !ok {
			node.Params["encryption"] = "none"
		}
	case "tuic":
		if username == "" {
			return Node{}, fmt.Errorf("tuic 节点缺少 UUID")
		}
		if !hasPassword || password == "" {
			return Node{}, fmt.Errorf("tuic 节点缺少密码")
		}
		node.Params["uuid"] = username
		node.Params["password"] = password
	case "trojan", "hysteria2", "anytls":
		// 这几种协议的认证信息是一个密码；写成 user:pass 时整体拼回。
		auth := username
		if hasPassword {
			auth = username + ":" + password
		}
		if auth == "" {
			return Node{}, fmt.Errorf("%s 节点缺少密码", protocol)
		}
		node.Params["password"] = auth
	case "hysteria":
		// v1 认证串可空（无认证服务器），有则存 auth-str。
		auth := username
		if hasPassword {
			auth = username + ":" + password
		}
		if auth != "" {
			node.Params["auth-str"] = auth
		}
	case "socks", "socks5", "http", "https":
		if protocol == "socks" {
			node.Protocol = "socks5"
		}
		if username != "" {
			node.Params["username"] = username
		}
		if hasPassword && password != "" {
			node.Params["password"] = password
		}
		if protocol == "https" {
			node.Params["tls"] = "true"
		}
	}

	node.Name = strings.TrimSpace(u.Fragment)
	if node.Name == "" {
		node.Name = defaultNodeName(protocol, server, port)
	}
	return node, nil
}

// parseSS 解析 Shadowsocks URI，兼容两种写法：
//
//	SIP002: ss://base64(加密方式:密码)@主机:端口/?plugin=...#名称
//	        ss://加密方式:密码@主机:端口#名称（明文 userinfo）
//	旧式:   ss://base64(加密方式:密码@主机:端口)#名称
func parseSS(raw string) (Node, error) {
	rest := raw[len("ss://"):]
	rest, name := splitFragment(rest)

	// 查询参数（plugin 等）。
	params := map[string]string{}
	if i := strings.Index(rest, "?"); i >= 0 {
		query, err := url.ParseQuery(rest[i+1:])
		if err == nil {
			for key, values := range query {
				if len(values) > 0 {
					params[key] = values[0]
				}
			}
		}
		rest = rest[:i]
	}
	rest = strings.TrimSuffix(rest, "/")

	var method, password, hostPort string
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		userinfo, host := rest[:at], rest[at+1:]
		hostPort = host
		if strings.Contains(userinfo, ":") {
			// 明文 userinfo：method:password（可能 URL 编码过）。
			parts := strings.SplitN(userinfo, ":", 2)
			method = unescape(parts[0])
			password = unescape(parts[1])
		} else {
			decoded, err := decodeBase64Loose(userinfo)
			if err != nil {
				return Node{}, fmt.Errorf("ss 节点的加密方式和密码部分不是有效的 base64")
			}
			parts := strings.SplitN(string(decoded), ":", 2)
			if len(parts) != 2 {
				return Node{}, fmt.Errorf("ss 节点缺少加密方式或密码")
			}
			method, password = parts[0], parts[1]
		}
	} else {
		// 旧式：整段 base64(method:password@host:port)。
		decoded, err := decodeBase64Loose(rest)
		if err != nil {
			return Node{}, fmt.Errorf("ss 节点格式不对，既不是 SIP002 写法也不是旧式 base64 写法")
		}
		s := string(decoded)
		at := strings.LastIndex(s, "@")
		if at < 0 {
			return Node{}, fmt.Errorf("ss 节点缺少服务器地址")
		}
		cred, host := s[:at], s[at+1:]
		parts := strings.SplitN(cred, ":", 2)
		if len(parts) != 2 {
			return Node{}, fmt.Errorf("ss 节点缺少加密方式或密码")
		}
		method, password, hostPort = parts[0], parts[1], host
	}

	if method == "" || password == "" {
		return Node{}, fmt.Errorf("ss 节点缺少加密方式或密码")
	}
	server, port, err := splitHostPort(hostPort)
	if err != nil {
		return Node{}, fmt.Errorf("ss 节点%s", err)
	}
	params["method"] = method
	params["password"] = password
	if name == "" {
		name = defaultNodeName("ss", server, port)
	}
	return Node{
		Name:     name,
		Protocol: "ss",
		Server:   server,
		Port:     port,
		RawURI:   raw,
		Params:   params,
	}, nil
}

// vmessJSON 是 vmess:// 后面 base64 里 JSON 的结构。
// port / aid 在不同生成器里可能是数字也可能是字符串，用 RawMessage 兼容。
type vmessJSON struct {
	V    string          `json:"v"`
	PS   string          `json:"ps"`
	Add  string          `json:"add"`
	Port json.RawMessage `json:"port"`
	ID   string          `json:"id"`
	Aid  json.RawMessage `json:"aid"`
	Scy  string          `json:"scy"`
	Net  string          `json:"net"`
	Type string          `json:"type"`
	Host string          `json:"host"`
	Path string          `json:"path"`
	TLS  string          `json:"tls"`
	SNI  string          `json:"sni"`
	Alpn string          `json:"alpn"`
	FP   string          `json:"fp"`
}

func parseVMess(raw string) (Node, error) {
	rest := raw[len("vmess://"):]
	rest, fragName := splitFragment(rest)
	decoded, err := decodeBase64Loose(rest)
	if err != nil {
		return Node{}, fmt.Errorf("vmess 节点内容不是有效的 base64")
	}
	var v vmessJSON
	if err := json.Unmarshal(decoded, &v); err != nil {
		return Node{}, fmt.Errorf("vmess 节点内容不是有效的 JSON：%v", err)
	}
	if strings.TrimSpace(v.Add) == "" {
		return Node{}, fmt.Errorf("vmess 节点缺少服务器地址")
	}
	if strings.TrimSpace(v.ID) == "" {
		return Node{}, fmt.Errorf("vmess 节点缺少 UUID")
	}
	port, err := parsePort(rawMessageString(v.Port))
	if err != nil {
		return Node{}, fmt.Errorf("vmess 节点%s", err)
	}

	params := map[string]string{"uuid": v.ID}
	setIfNotEmpty(params, "alterId", rawMessageString(v.Aid))
	setIfNotEmpty(params, "cipher", v.Scy)
	setIfNotEmpty(params, "network", v.Net)
	setIfNotEmpty(params, "type", v.Type)
	setIfNotEmpty(params, "host", v.Host)
	setIfNotEmpty(params, "path", v.Path)
	setIfNotEmpty(params, "sni", v.SNI)
	setIfNotEmpty(params, "alpn", v.Alpn)
	setIfNotEmpty(params, "fp", v.FP)
	if strings.EqualFold(v.TLS, "tls") {
		params["security"] = "tls"
		params["tls"] = "tls"
		if params["sni"] == "" && v.Host != "" {
			params["sni"] = v.Host
		}
	} else {
		params["security"] = "none"
	}

	name := strings.TrimSpace(v.PS)
	if name == "" {
		name = fragName
	}
	if name == "" {
		name = defaultNodeName("vmess", v.Add, port)
	}
	return Node{
		Name:     name,
		Protocol: "vmess",
		Server:   v.Add,
		Port:     port,
		RawURI:   raw,
		Params:   params,
	}, nil
}

// ---- 通用小工具 ----

func defaultNodeName(protocol, server string, port int) string {
	return fmt.Sprintf("%s-%s:%d", protocol, server, port)
}

// splitFragment 把 URI 的 #名称 部分拆出来并解码。
func splitFragment(s string) (body, name string) {
	if i := strings.Index(s, "#"); i >= 0 {
		return s[:i], strings.TrimSpace(unescape(s[i+1:]))
	}
	return s, ""
}

func unescape(s string) string {
	if decoded, err := url.PathUnescape(s); err == nil {
		return decoded
	}
	return s
}

// parsePort 校验端口字符串，返回中文错误片段（调用方拼协议名）。
func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("缺少端口")
	}
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("端口「%s」不对，应为 1-65535 的数字", s)
	}
	return port, nil
}

// splitHostPort 解析 host:port（支持 [IPv6]:port）。
func splitHostPort(hostPort string) (string, int, error) {
	hostPort = strings.TrimSpace(strings.TrimSuffix(hostPort, "/"))
	if hostPort == "" {
		return "", 0, fmt.Errorf("缺少服务器地址")
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		// 没有冒号多半是缺端口；其余情况也统一提示检查地址写法。
		if !strings.Contains(hostPort, ":") {
			return "", 0, fmt.Errorf("缺少端口")
		}
		return "", 0, fmt.Errorf("服务器地址「%s」格式不对", hostPort)
	}
	if host == "" {
		return "", 0, fmt.Errorf("缺少服务器地址")
	}
	port, err := parsePort(portStr)
	if err != nil {
		return "", 0, err
	}
	return host, port, nil
}

// decodeBase64Loose 宽容地解码 base64：忽略空白，兼容标准/urlsafe
// 字母表，有无填充都可以。
func decodeBase64Loose(s string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if cleaned == "" {
		return nil, fmt.Errorf("内容为空")
	}
	if rem := len(cleaned) % 4; rem != 0 {
		cleaned += strings.Repeat("=", 4-rem)
	}
	if decoded, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return decoded, nil
	}
	return base64.URLEncoding.DecodeString(cleaned)
}

func rawMessageString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(string(raw))
}

func setIfNotEmpty(m map[string]string, key, value string) {
	if strings.TrimSpace(value) != "" {
		m[key] = value
	}
}

func truncate(s string) string {
	const max = 60
	if len([]rune(s)) > max {
		return string([]rune(s)[:max]) + "…"
	}
	return s
}
