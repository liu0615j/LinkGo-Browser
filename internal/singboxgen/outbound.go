package singboxgen

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"linkgobrowser/internal/configimport"
)

// outbound 是 sing-box 出站的并集结构体，字段顺序固定。
// 各协议只填自己用到的字段，其余 omitempty 不输出。
// 字段名按官方文档核对（见包注释的版本说明）。
type outbound struct {
	Type        string   `json:"type"`
	Tag         string   `json:"tag"`
	Server      string   `json:"server,omitempty"`
	ServerPort  int      `json:"server_port,omitempty"`
	ServerPorts []string `json:"server_ports,omitempty"` // hysteria2 端口跳跃
	HopInterval string   `json:"hop_interval,omitempty"`

	Method   string `json:"method,omitempty"`   // shadowsocks
	Password string `json:"password,omitempty"` // ss/trojan/hy2/tuic/anytls/socks/http
	Username string `json:"username,omitempty"` // socks/http
	Version  string `json:"version,omitempty"`  // socks 版本（"5"）
	AuthStr  string `json:"auth_str,omitempty"` // hysteria（v1）
	UUID     string `json:"uuid,omitempty"`     // vmess/vless/tuic
	Flow     string `json:"flow,omitempty"`     // vless
	Security string `json:"security,omitempty"` // vmess 加密方式
	AlterID  int    `json:"alter_id,omitempty"` // vmess

	UpMbps   int             `json:"up_mbps,omitempty"`   // hysteria/hysteria2
	DownMbps int             `json:"down_mbps,omitempty"` // hysteria/hysteria2
	Obfs     json.RawMessage `json:"obfs,omitempty"`      // hysteria2 为对象，hysteria 为字符串

	Path    string            `json:"path,omitempty"`    // http 代理
	Headers map[string]string `json:"headers,omitempty"` // http 代理

	CongestionControl string `json:"congestion_control,omitempty"` // tuic
	UDPRelayMode      string `json:"udp_relay_mode,omitempty"`     // tuic
	ZeroRTTHandshake  bool   `json:"zero_rtt_handshake,omitempty"` // tuic
	Heartbeat         string `json:"heartbeat,omitempty"`          // tuic

	Plugin     string `json:"plugin,omitempty"`      // shadowsocks SIP003
	PluginOpts string `json:"plugin_opts,omitempty"` // shadowsocks SIP003

	TLS       *tlsConfig `json:"tls,omitempty"`
	Transport *transport `json:"transport,omitempty"`

	// selector / urltest
	Outbounds                 []string `json:"outbounds,omitempty"`
	Default                   string   `json:"default,omitempty"`
	URL                       string   `json:"url,omitempty"`
	Interval                  string   `json:"interval,omitempty"`
	Tolerance                 int      `json:"tolerance,omitempty"`
	InterruptExistConnections bool     `json:"interrupt_exist_connections,omitempty"`
}

type hy2Obfs struct {
	Type     string `json:"type"`
	Password string `json:"password"`
}

// tlsConfig 是出站 TLS（官方 shared/tls 的 outbound 形态）。
type tlsConfig struct {
	Enabled    bool         `json:"enabled"`
	ServerName string       `json:"server_name,omitempty"`
	Insecure   bool         `json:"insecure,omitempty"`
	ALPN       []string     `json:"alpn,omitempty"`
	UTLS       *utlsConfig  `json:"utls,omitempty"`
	Reality    *realityConf `json:"reality,omitempty"`
}

type utlsConfig struct {
	Enabled     bool   `json:"enabled"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type realityConf struct {
	Enabled   bool   `json:"enabled"`
	PublicKey string `json:"public_key"`
	ShortID   string `json:"short_id,omitempty"`
}

// transport 是 V2Ray 传输（官方 shared/v2ray-transport）。
// Host 在 http 传输是数组、httpupgrade 是字符串，用 RawMessage 承载。
type transport struct {
	Type                string            `json:"type"`
	Host                json.RawMessage   `json:"host,omitempty"`
	Path                string            `json:"path,omitempty"`
	Headers             map[string]string `json:"headers,omitempty"`
	ServiceName         string            `json:"service_name,omitempty"`
	MaxEarlyData        int               `json:"max_early_data,omitempty"`
	EarlyDataHeaderName string            `json:"early_data_header_name,omitempty"`
}

// ssMethods 是 sing-box shadowsocks 支持的加密方式（官方文档清单）。
var ssMethods = map[string]bool{
	"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true,
	"2022-blake3-chacha20-poly1305": true, "none": true,
	"aes-128-gcm": true, "aes-192-gcm": true, "aes-256-gcm": true,
	"chacha20-ietf-poly1305": true, "xchacha20-ietf-poly1305": true,
	"aes-128-ctr": true, "aes-192-ctr": true, "aes-256-ctr": true,
	"aes-128-cfb": true, "aes-192-cfb": true, "aes-256-cfb": true,
	"rc4-md5": true, "chacha20-ietf": true, "xchacha20": true,
}

// vmessCiphers 是 sing-box vmess security 支持的加密方式。
var vmessCiphers = map[string]bool{
	"auto": true, "none": true, "zero": true,
	"aes-128-gcm": true, "chacha20-poly1305": true, "aes-128-ctr": true,
}

// convertNode 把一个中立节点转成出站。跳过时返回 skip（中文原因），
// 降级生成时返回 warnings。protocol 是归一化协议名。
func convertNode(node configimport.Node) (outbound, string, *SkippedNode, []string) {
	protocol := normalizeProtocol(node.Protocol)
	skip := func(cat SkipCategory, format string, args ...any) (outbound, string, *SkippedNode, []string) {
		return outbound{}, protocol, &SkippedNode{
			Name: node.Name, Protocol: node.Protocol, Category: cat,
			Reason: fmt.Sprintf(format, args...),
		}, nil
	}

	switch protocol {
	case "ssr":
		return skip(SkipSSR, "节点「%s」是 SSR（ShadowsocksR）协议，当前内核不支持，已跳过", displayName(node))
	case "ss", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "anytls", "socks5", "http", "https":
	default:
		return skip(SkipUnsupportedProtocol, "节点「%s」的协议「%s」暂不支持，已跳过", displayName(node), node.Protocol)
	}
	if strings.TrimSpace(node.Server) == "" {
		return skip(SkipMissingParam, "节点「%s」缺少服务器地址，已跳过", displayName(node))
	}
	if node.Port < 1 || node.Port > 65535 {
		return skip(SkipInvalidParam, "节点「%s」的端口 %d 不对，已跳过", displayName(node), node.Port)
	}

	// 传输方式先判：XHTTP 是 sing-box 主线明确不支持的长尾（design §2.4）。
	transportKind, transportRaw := detectTransport(node, protocol)
	switch transportKind {
	case "xhttp":
		return skip(SkipXHTTP, "节点「%s」使用 XHTTP 传输，当前内核不支持，已跳过", displayName(node))
	case "unsupported":
		return skip(SkipUnsupportedTransport, "节点「%s」的传输方式「%s」暂不支持，已跳过", displayName(node), transportRaw)
	}
	// 只有 vmess/vless/trojan 有 V2Ray 传输；其余协议带传输参数多半是
	// 导入方言残留，忽略并警告，不整节点跳过。
	var warnings []string
	if transportKind != "" && protocol != "vmess" && protocol != "vless" && protocol != "trojan" {
		warnings = append(warnings, fmt.Sprintf("节点「%s」带了传输参数「%s」，该协议用不上，已忽略", displayName(node), transportRaw))
		transportKind = ""
	}

	ob := outbound{Server: node.Server, ServerPort: node.Port}
	switch protocol {
	case "ss":
		ob.Type = "shadowsocks"
		// URI 导入键名 method，Clash 导入键名 cipher。
		method := strings.ToLower(param(node, "method", "cipher"))
		password := param(node, "password")
		if method == "" || password == "" {
			return skip(SkipMissingParam, "节点「%s」缺少加密方式或密码，已跳过", displayName(node))
		}
		// 常见订阅把 chacha20-ietf-poly1305 简写成 chacha20-poly1305，
		// 内核只认全名，按别名归一（xchacha 同理）。
		if alias, ok := map[string]string{
			"chacha20-poly1305":  "chacha20-ietf-poly1305",
			"xchacha20-poly1305": "xchacha20-ietf-poly1305",
		}[method]; ok {
			warnings = append(warnings, fmt.Sprintf("节点「%s」的加密方式「%s」按内核写法「%s」生成", displayName(node), method, alias))
			method = alias
		}
		if !ssMethods[method] {
			return skip(SkipUnsupportedParam, "节点「%s」的加密方式「%s」当前内核不支持，已跳过", displayName(node), method)
		}
		ob.Method, ob.Password = method, password
		if plugin := param(node, "plugin"); plugin != "" {
			name, opts, _ := strings.Cut(plugin, ";")
			name = strings.TrimSpace(name)
			// Clash 里 obfs 插件写作 obfs，sing-box 里叫 obfs-local。
			if name == "obfs" {
				name = "obfs-local"
			}
			if name != "obfs-local" && name != "v2ray-plugin" {
				return skip(SkipUnsupportedParam, "节点「%s」的插件「%s」当前内核不支持，已跳过", displayName(node), name)
			}
			ob.Plugin = name
			ob.PluginOpts = param(node, "plugin_opts", "plugin-opts")
			if ob.PluginOpts == "" {
				ob.PluginOpts = opts
			}
			if ob.PluginOpts == "" && node.RawURI == "" {
				warnings = append(warnings, fmt.Sprintf("节点「%s」带了插件「%s」但没有插件参数（plugin-opts 为空），已按无插件参数生成，可能连不上", displayName(node), name))
			}
		}

	case "vmess":
		ob.Type = "vmess"
		uuid := param(node, "uuid", "id")
		if uuid == "" {
			return skip(SkipMissingParam, "节点「%s」缺少 UUID，已跳过", displayName(node))
		}
		ob.UUID = uuid
		// URI 导入：cipher=scy、security=tls/none（TLS 状态）；
		// Clash 导入：cipher=加密方式、tls=true/false。
		cipher := strings.ToLower(param(node, "cipher", "scy"))
		if cipher == "" {
			if sec := strings.ToLower(param(node, "security")); vmessCiphers[sec] {
				cipher = sec
			}
		}
		if cipher == "" {
			cipher = "auto"
		}
		if !vmessCiphers[cipher] {
			return skip(SkipUnsupportedParam, "节点「%s」的加密方式「%s」当前内核不支持，已跳过", displayName(node), cipher)
		}
		ob.Security = cipher
		if aid := param(node, "alterId", "alter-id", "alter_id", "aid"); aid != "" {
			n, err := strconv.Atoi(strings.TrimSpace(aid))
			if err != nil || n < 0 {
				return skip(SkipInvalidParam, "节点「%s」的 alterId「%s」不对，已跳过", displayName(node), aid)
			}
			ob.AlterID = n
			if n > 0 {
				warnings = append(warnings, fmt.Sprintf("节点「%s」是老式 VMess（alterId=%d），当前内核以 AEAD 为主，可能连不上", displayName(node), n))
			}
		}

	case "vless":
		ob.Type = "vless"
		uuid := param(node, "uuid", "id")
		if uuid == "" {
			return skip(SkipMissingParam, "节点「%s」缺少 UUID，已跳过", displayName(node))
		}
		ob.UUID = uuid
		if enc := strings.ToLower(param(node, "encryption")); enc != "" && enc != "none" {
			return skip(SkipUnsupportedParam, "节点「%s」用了 VLESS encryption（%s），当前内核不支持，已跳过", displayName(node), enc)
		}
		if flow := param(node, "flow"); flow != "" {
			if flow != "xtls-rprx-vision" {
				return skip(SkipUnsupportedParam, "节点「%s」的 flow「%s」当前内核不支持，已跳过", displayName(node), flow)
			}
			if transportKind != "" {
				return skip(SkipUnsupportedParam, "节点「%s」同时用了 flow 和 %s 传输，组合不成立，已跳过", displayName(node), transportKind)
			}
			ob.Flow = flow
		}

	case "trojan":
		ob.Type = "trojan"
		if ob.Password = param(node, "password"); ob.Password == "" {
			return skip(SkipMissingParam, "节点「%s」缺少密码，已跳过", displayName(node))
		}

	case "hysteria2":
		ob.Type = "hysteria2"
		if ob.Password = param(node, "password", "auth"); ob.Password == "" {
			return skip(SkipMissingParam, "节点「%s」缺少密码，已跳过", displayName(node))
		}
		if obfsType := strings.ToLower(param(node, "obfs")); obfsType != "" {
			if obfsType != "salamander" && obfsType != "gecko" {
				return skip(SkipUnsupportedParam, "节点「%s」的混淆方式「%s」当前内核不支持，已跳过", displayName(node), obfsType)
			}
			obfsPassword := param(node, "obfs-password", "obfs_password", "obfsPassword")
			if obfsPassword == "" {
				return skip(SkipMissingParam, "节点「%s」开了 %s 混淆但缺少混淆密码，已跳过", displayName(node), obfsType)
			}
			ob.Obfs, _ = json.Marshal(hy2Obfs{Type: obfsType, Password: obfsPassword})
		}
		ob.UpMbps = parseMbps(param(node, "up", "upmbps", "up-mbps", "up_mbps"))
		ob.DownMbps = parseMbps(param(node, "down", "downmbps", "down-mbps", "down_mbps"))
		// 端口跳跃：Clash ports / URI mport，形如 "20000-30000"。
		if ports := param(node, "ports", "mport", "server-ports", "server_ports"); ports != "" {
			ranges, err := parsePortRanges(ports)
			if err != nil {
				return skip(SkipInvalidParam, "节点「%s」的端口跳跃范围「%s」不对，已跳过", displayName(node), ports)
			}
			ob.ServerPorts = ranges
			ob.ServerPort = 0 // 与 server_ports 冲突，内核忽略单端口
			ob.HopInterval = param(node, "hop-interval", "hop_interval")
		}

	case "tuic":
		ob.Type = "tuic"
		uuid := param(node, "uuid", "id")
		password := param(node, "password")
		if uuid == "" || password == "" {
			return skip(SkipMissingParam, "节点「%s」缺少 UUID 或密码，已跳过", displayName(node))
		}
		ob.UUID, ob.Password = uuid, password
		if cc := strings.ToLower(param(node, "congestion_control", "congestion-controller", "congestionControl")); cc != "" {
			if cc == "cubic" || cc == "new_reno" || cc == "bbr" {
				ob.CongestionControl = cc
			} else {
				warnings = append(warnings, fmt.Sprintf("节点「%s」的拥塞控制「%s」不认识，已按内核默认生成", displayName(node), cc))
			}
		}
		if mode := strings.ToLower(param(node, "udp_relay_mode", "udp-relay-mode", "udpRelayMode")); mode != "" {
			if mode == "native" || mode == "quic" {
				ob.UDPRelayMode = mode
			} else {
				warnings = append(warnings, fmt.Sprintf("节点「%s」的 UDP 转发模式「%s」不认识，已按内核默认生成", displayName(node), mode))
			}
		}
		ob.ZeroRTTHandshake = parseBool(param(node, "zero_rtt_handshake", "zero-rtt-handshake", "reduce-rtt", "reduce_rtt"))
		ob.Heartbeat = param(node, "heartbeat", "heartbeat-interval")

	case "anytls":
		ob.Type = "anytls"
		if ob.Password = param(node, "password"); ob.Password == "" {
			return skip(SkipMissingParam, "节点「%s」缺少密码，已跳过", displayName(node))
		}

	case "hysteria":
		// Hysteria v1：Clash 字段 auth-str / protocol / up / down / obfs（字符串）。
		ob.Type = "hysteria"
		ob.AuthStr = param(node, "auth-str", "auth_str", "authStr", "auth", "password")
		if obfs := param(node, "obfs"); obfs != "" {
			ob.Obfs, _ = json.Marshal(obfs)
		}
		ob.UpMbps = parseMbps(param(node, "up", "upmbps", "up-mbps", "up_mbps"))
		ob.DownMbps = parseMbps(param(node, "down", "downmbps", "down-mbps", "down_mbps"))
		// 内核要求 up/down 必填；订阅没写时给保守默认值并明示，
		// 不整节点跳过。
		if ob.UpMbps == 0 || ob.DownMbps == 0 {
			if ob.UpMbps == 0 {
				ob.UpMbps = 50
			}
			if ob.DownMbps == 0 {
				ob.DownMbps = 100
			}
			warnings = append(warnings, fmt.Sprintf("节点「%s」没写上下行带宽，已按上行 %d / 下行 %d Mbps 生成，可能影响速度", displayName(node), ob.UpMbps, ob.DownMbps))
		}
		if ports := param(node, "ports", "mport", "server-ports", "server_ports"); ports != "" {
			ranges, err := parsePortRanges(ports)
			if err != nil {
				return skip(SkipInvalidParam, "节点「%s」的端口跳跃范围「%s」不对，已跳过", displayName(node), ports)
			}
			ob.ServerPorts = ranges
			ob.ServerPort = 0
			ob.HopInterval = param(node, "hop-interval", "hop_interval")
		}

	case "socks5":
		ob.Type = "socks"
		ob.Version = "5"
		ob.Username = param(node, "username", "user")
		ob.Password = param(node, "password")
		if parseBool(param(node, "tls")) {
			warnings = append(warnings, fmt.Sprintf("节点「%s」是带 TLS 的 SOCKS5，当前内核的 socks 出站不支持 TLS，已按普通 SOCKS5 生成，可能连不上", displayName(node)))
		}

	case "http", "https":
		ob.Type = "http"
		ob.Username = param(node, "username", "user")
		ob.Password = param(node, "password")
		ob.Path = param(node, "path")
		if headers, headersWarning := parseHeadersParam(node); headersWarning != "" {
			warnings = append(warnings, headersWarning)
		} else if len(headers) > 0 {
			ob.Headers = headers
		}
	}

	// TLS：trojan/hy2/tuic/anytls 必带；vmess/vless 看 security/tls。
	tls, tlsSkip, tlsWarnings := buildTLS(node, protocol)
	warnings = append(warnings, tlsWarnings...)
	if tlsSkip != nil {
		return outbound{}, protocol, tlsSkip, warnings
	}
	ob.TLS = tls

	if transportKind != "" {
		tr, trWarnings := buildTransport(node, transportKind)
		warnings = append(warnings, trWarnings...)
		ob.Transport = tr
	}
	return ob, protocol, nil, warnings
}

func normalizeProtocol(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "ss", "shadowsocks":
		return "ss"
	case "ssr", "shadowsocksr":
		return "ssr"
	case "hy2", "hysteria2":
		return "hysteria2"
	case "socks", "socks5":
		return "socks5"
	default:
		return strings.ToLower(strings.TrimSpace(p))
	}
}

func displayName(node configimport.Node) string {
	if strings.TrimSpace(node.Name) != "" {
		return node.Name
	}
	return fmt.Sprintf("%s-%s:%d", node.Protocol, node.Server, node.Port)
}

// detectTransport 判定传输方式，返回归一化种类与原始值。
// 种类：""（无/TCP）、ws、grpc、http、httpupgrade、quic、
// xhttp（不支持）、unsupported（其它不支持）。
//
// 键名方言：URI vless/trojan 用 type；vmess URI 导入把 net 存为
// network、type 是伪装类型；Clash 用 network。
func detectTransport(node configimport.Node, protocol string) (kind, raw string) {
	raw = param(node, "network")
	if raw == "" && protocol != "vmess" {
		raw = param(node, "type")
	}
	if raw == "" && protocol == "vmess" {
		// vmess 无 network 时 type 若是传输名才算数（none/http 是伪装）。
		if t := param(node, "type"); t != "" && !strings.EqualFold(t, "none") {
			raw = t
		}
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "tcp", "raw", "none":
		// vmess TCP + type=http 是 HTTP 伪装头，按 http 传输生成。
		if protocol == "vmess" && strings.EqualFold(param(node, "type"), "http") {
			return "http", "http"
		}
		return "", raw
	case "ws", "websocket":
		return "ws", raw
	case "grpc":
		return "grpc", raw
	case "h2", "http":
		return "http", raw
	case "httpupgrade":
		return "httpupgrade", raw
	case "quic":
		return "quic", raw
	case "xhttp", "splithttp":
		return "xhttp", raw
	default:
		return "unsupported", raw
	}
}

// buildTLS 组装出站 TLS。security=reality 但缺公钥时整节点跳过
// （关键参数缺失，明示原因）；Clash 的 reality-opts 已由导入层
// 展开为 security=reality + public-key/short-id。
func buildTLS(node configimport.Node, protocol string) (*tlsConfig, *SkippedNode, []string) {
	security := strings.ToLower(param(node, "security"))
	alwaysTLS := protocol == "trojan" || protocol == "hysteria" ||
		protocol == "hysteria2" || protocol == "tuic" ||
		protocol == "anytls" || protocol == "https"
	tlsFlag := parseBool(param(node, "tls"))
	if protocol == "socks5" {
		tlsFlag = false // socks 出站无 TLS 字段，写了内核会拒（已在转换时警告）
	}
	reality := security == "reality"
	enabled := alwaysTLS || reality || security == "tls" || tlsFlag
	if !enabled {
		return nil, nil, nil
	}

	var warnings []string
	sni := param(node, "sni", "servername", "server_name", "serverName", "peer")
	if sni == "" && reality && net.ParseIP(node.Server) == nil {
		sni = node.Server
	}
	tls := &tlsConfig{
		Enabled:    true,
		ServerName: sni,
		Insecure: parseBool(param(node,
			"insecure", "allowInsecure", "allow-insecure", "skip-cert-verify", "skip_cert_verify")),
		ALPN: splitALPN(param(node, "alpn")),
	}

	// uTLS 指纹只对 TCP TLS 有意义；hy2/tuic 是 QUIC，不写。
	fingerprint := param(node, "fp", "client-fingerprint", "client_fingerprint", "fingerprint")
	if reality {
		publicKey := param(node, "pbk", "public-key", "public_key", "publicKey")
		if publicKey == "" {
			return nil, &SkippedNode{
				Name: node.Name, Protocol: node.Protocol, Category: SkipMissingParam,
				Reason: fmt.Sprintf("节点「%s」是 Reality 节点但缺少公钥（pbk），已跳过", displayName(node)),
			}, warnings
		}
		tls.Reality = &realityConf{
			Enabled:   true,
			PublicKey: publicKey,
			ShortID:   param(node, "sid", "short-id", "short_id", "shortId"),
		}
		if fingerprint == "" {
			fingerprint = "chrome" // Reality 需 uTLS，sing-box 无指纹连不上
		}
	}
	if fingerprint != "" && protocol != "hysteria" && protocol != "hysteria2" && protocol != "tuic" {
		tls.UTLS = &utlsConfig{Enabled: true, Fingerprint: fingerprint}
	}
	return tls, nil, warnings
}

// buildTransport 组装 V2Ray 传输。Clash 节点的 ws-opts/grpc-opts/
// h2-opts/http-opts/httpupgrade-opts 已由导入层展开为 path/host/
// grpc-service-name/headers（JSON 对象串）等键；参数真缺失时按
// 默认生成并警告（降级明示），不假装参数齐全。
func buildTransport(node configimport.Node, kind string) (*transport, []string) {
	tr := &transport{Type: kind}
	var warnings []string
	clashOrigin := node.RawURI == ""
	path := param(node, "path")
	host := param(node, "host")
	headers, headersWarning := parseHeadersParam(node)
	if headersWarning != "" {
		warnings = append(warnings, headersWarning)
	}
	headerHost := headerValue(headers, "Host")

	switch kind {
	case "ws":
		// Xray 风格早期数据：path=/xxx?ed=2048
		if i := strings.Index(path, "?ed="); i >= 0 {
			if n, err := strconv.Atoi(path[i+len("?ed="):]); err == nil && n > 0 {
				tr.MaxEarlyData = n
				tr.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
			}
			path = path[:i]
		}
		// Clash ws-opts 的 max-early-data / early-data-header-name。
		if raw := param(node, "max-early-data", "max_early_data", "maxEarlyData"); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				tr.MaxEarlyData = n
			} else {
				warnings = append(warnings, fmt.Sprintf("节点「%s」的 max-early-data「%s」不对，已忽略早期数据设置", displayName(node), raw))
			}
		}
		if name := param(node, "early-data-header-name", "early_data_header_name", "earlyDataHeaderName"); name != "" {
			tr.EarlyDataHeaderName = name
		}
		if tr.MaxEarlyData > 0 && tr.EarlyDataHeaderName == "" {
			tr.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
		}
		tr.Path = path
		tr.Headers = withHostHeader(headers, host)
		if clashOrigin && path == "" && host == "" && headerHost == "" {
			warnings = append(warnings, fmt.Sprintf("节点「%s」没有 WebSocket 路径/Host 参数（ws-opts 为空或缺失），已按默认路径生成，可能连不上", displayName(node)))
		}
	case "grpc":
		service := param(node, "serviceName", "service_name", "service-name", "grpc-service-name")
		if service == "" {
			service = strings.TrimPrefix(path, "/")
		}
		tr.ServiceName = service
		if clashOrigin && service == "" {
			warnings = append(warnings, fmt.Sprintf("节点「%s」没有 gRPC 服务名参数（grpc-opts 为空或缺失），已按默认服务名生成，可能连不上", displayName(node)))
		}
	case "http":
		tr.Path = path
		if host == "" {
			host = headerHost
		}
		if host != "" {
			hosts := splitComma(host)
			raw, _ := json.Marshal(hosts)
			tr.Host = raw
		}
		if len(headers) > 0 {
			tr.Headers = headers
		}
		if clashOrigin && path == "" && host == "" {
			warnings = append(warnings, fmt.Sprintf("节点「%s」没有 HTTP/H2 路径/Host 参数（h2-opts/http-opts 为空或缺失），已按默认生成，可能连不上", displayName(node)))
		}
	case "httpupgrade":
		tr.Path = path
		if host == "" {
			host = headerHost
		}
		if host != "" {
			raw, _ := json.Marshal(host)
			tr.Host = raw
		}
		tr.Headers = withHostHeader(headers, host)
		if clashOrigin && path == "" && host == "" {
			warnings = append(warnings, fmt.Sprintf("节点「%s」没有 HTTPUpgrade 路径/Host 参数（httpupgrade-opts 为空或缺失），已按默认生成，可能连不上", displayName(node)))
		}
	case "quic":
		// 无额外字段。
	}
	return tr, warnings
}

// parseHeadersParam 解析 Params["headers"]（导入层把 Clash
// ws-opts/http-opts/httpupgrade-opts 的 headers 映射编码成的
// JSON 对象串）。格式不对时返回中文警告并忽略，不整节点跳过。
func parseHeadersParam(node configimport.Node) (map[string]string, string) {
	raw := param(node, "headers")
	if raw == "" {
		return nil, ""
	}
	var headers map[string]string
	if err := json.Unmarshal([]byte(raw), &headers); err != nil {
		return nil, fmt.Sprintf("节点「%s」的 headers 参数格式不对，已忽略自定义请求头", displayName(node))
	}
	for name, value := range headers {
		if strings.TrimSpace(value) == "" {
			delete(headers, name)
		}
	}
	if len(headers) == 0 {
		return nil, ""
	}
	return headers, ""
}

// headerValue 大小写不敏感地取请求头值。
func headerValue(headers map[string]string, name string) string {
	for existing, value := range headers {
		if strings.EqualFold(existing, name) {
			return value
		}
	}
	return ""
}

// withHostHeader 把 host 参数并入请求头（已有 Host 头时以请求头
// 为准），兼容只有 host 参数、没有 headers 的旧导入数据。
func withHostHeader(headers map[string]string, host string) map[string]string {
	if host == "" {
		if len(headers) == 0 {
			return nil
		}
		return headers
	}
	if headerValue(headers, "Host") != "" {
		return headers
	}
	merged := map[string]string{"Host": host}
	for name, value := range headers {
		merged[name] = value
	}
	return merged
}

// param 按候选键名顺序查 Params：先精确匹配，再大小写不敏感匹配。
// URI 查询参数与 Clash 字段大小写方言不一（如 allowInsecure）。
func param(node configimport.Node, keys ...string) string {
	for _, k := range keys {
		if v, ok := node.Params[k]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	for _, k := range keys {
		for _, existing := range sortedKeys(node.Params) {
			if strings.EqualFold(existing, k) && strings.TrimSpace(node.Params[existing]) != "" {
				return strings.TrimSpace(node.Params[existing])
			}
		}
	}
	return ""
}

func parseBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func splitComma(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func splitALPN(s string) []string {
	if s == "" {
		return nil
	}
	return splitComma(s)
}

// parseMbps 解析带宽：Clash 写法可能是 "100"、"100 Mbps"、"100mbps"。
func parseMbps(s string) int {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0
	}
	n, err := strconv.Atoi(s[:end])
	if err != nil {
		return 0
	}
	return n
}

// parsePortRanges 把 "20000-30000,40000-50000" 转成 sing-box 的
// server_ports 写法 ["20000:30000", ...]。
func parsePortRanges(s string) ([]string, error) {
	var out []string
	for _, part := range splitComma(s) {
		lo, hi, found := strings.Cut(part, "-")
		if !found {
			lo, hi, found = strings.Cut(part, ":")
		}
		if !found {
			return nil, fmt.Errorf("不是端口范围")
		}
		loN, err1 := strconv.Atoi(strings.TrimSpace(lo))
		hiN, err2 := strconv.Atoi(strings.TrimSpace(hi))
		if err1 != nil || err2 != nil || loN < 1 || hiN > 65535 || loN > hiN {
			return nil, fmt.Errorf("端口范围不对")
		}
		out = append(out, fmt.Sprintf("%d:%d", loN, hiN))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("端口范围为空")
	}
	return out, nil
}
