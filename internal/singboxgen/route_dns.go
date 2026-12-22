package singboxgen

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// dnsConfig / dnsServer / dnsRule：sing-box 1.12+ typed DNS 写法。
type dnsConfig struct {
	Servers  []dnsServer `json:"servers"`
	Rules    []dnsRule   `json:"rules,omitempty"`
	Final    string      `json:"final"`
	Strategy string      `json:"strategy,omitempty"`
}

type dnsServer struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server,omitempty"`
	ServerPort int    `json:"server_port,omitempty"`
	Path       string `json:"path,omitempty"`
	Detour     string `json:"detour,omitempty"`
	Inet4Range string `json:"inet4_range,omitempty"`
	Inet6Range string `json:"inet6_range,omitempty"`
}

type dnsRule struct {
	RuleSet   []string `json:"rule_set,omitempty"`
	QueryType []string `json:"query_type,omitempty"`
	Action    string   `json:"action"`
	Server    string   `json:"server"`
}

// routeConfig / routeRule / ruleSet：route 规则用 1.11+ action 写法。
type routeConfig struct {
	Rules                 []routeRule `json:"rules"`
	RuleSet               []ruleSet   `json:"rule_set,omitempty"`
	Final                 string      `json:"final"`
	AutoDetectInterface   bool        `json:"auto_detect_interface,omitempty"`
	DefaultDomainResolver string      `json:"default_domain_resolver"`
}

type routeRule struct {
	Type              string      `json:"type,omitempty"` // logical 时填
	Mode              string      `json:"mode,omitempty"` // logical: and/or
	Rules             []routeRule `json:"rules,omitempty"`
	Inbound           []string    `json:"inbound,omitempty"`
	Protocol          string      `json:"protocol,omitempty"`
	IPIsPrivate       *bool       `json:"ip_is_private,omitempty"`
	SourceIPIsPrivate *bool       `json:"source_ip_is_private,omitempty"`
	RuleSet           []string    `json:"rule_set,omitempty"`
	Invert            bool        `json:"invert,omitempty"`
	Action            string      `json:"action,omitempty"`
	Outbound          string      `json:"outbound,omitempty"`
}

// ruleSet 是 sing-box route.rule_set 一项。本地形态（1.14.9 schema）：
// {"type":"local","tag":...,"format":"binary","path":...}；
// 远程形态：{"type":"remote",...,"url":...,"update_interval":...}。
type ruleSet struct {
	Type           string `json:"type"`
	Tag            string `json:"tag"`
	Format         string `json:"format"`
	Path           string `json:"path,omitempty"`
	URL            string `json:"url,omitempty"`
	DownloadDetour string `json:"download_detour,omitempty"`
	UpdateInterval string `json:"update_interval,omitempty"`
}

// makeRuleSet 按本地路径是否已给生成本地/远程规则集一项。
func makeRuleSet(tag, localPath, remoteURL string, o Options) ruleSet {
	if p := strings.TrimSpace(localPath); p != "" {
		return ruleSet{Type: "local", Tag: tag, Format: "binary", Path: p}
	}
	return ruleSet{
		Type: "remote", Tag: tag, Format: "binary",
		URL: remoteURL, DownloadDetour: o.RuleSetDownloadDetour,
		UpdateInterval: o.RuleSetUpdateInterval,
	}
}

func boolPtr(b bool) *bool { return &b }

// buildConfig 组装完整配置：入站、分组出站、DNS 分流、路由规则。
func buildConfig(o Options, nodeTags []string, selected string, nodeOutbounds []outbound, res *Result) config {
	ruleSetsEnabled := o.Mode == ModeRule && !o.DisableRuleSets
	fakeIP := o.EnableFakeIP && o.Mode != ModeDirect
	if o.EnableFakeIP && o.Mode == ModeDirect {
		res.Warnings = append(res.Warnings, "直连模式下 FakeIP 不生效，已忽略 FakeIP 设置")
	}

	cfg := config{}
	if o.LogLevel != "off" {
		cfg.Log = &logConfig{Level: o.LogLevel, Timestamp: true}
	}
	cfg.DNS = buildDNS(o, ruleSetsEnabled, fakeIP)

	cfg.Inbounds = []inbound{{
		Type: "mixed", Tag: "mixed-in",
		Listen: "127.0.0.1", ListenPort: o.MixedPort,
	}}
	if o.LANShare {
		cfg.Inbounds = append(cfg.Inbounds, inbound{
			Type: "mixed", Tag: "lan-in",
			Listen: "0.0.0.0", ListenPort: o.LANSharePort,
		})
	}

	// 分组：selector（手动，默认第一个可用节点，可选 auto）+
	// urltest（自动选最快）+ 节点 + direct + block。
	selectorOutbounds := append([]string{TagAuto}, nodeTags...)
	cfg.Outbounds = []outbound{
		{
			Type: "selector", Tag: TagProxy,
			Outbounds: selectorOutbounds, Default: selected,
			InterruptExistConnections: true,
		},
		{
			Type: "urltest", Tag: TagAuto,
			Outbounds: nodeTags, URL: o.URLTestURL,
			Interval: o.URLTestInterval, Tolerance: 50,
			InterruptExistConnections: true,
		},
	}
	cfg.Outbounds = append(cfg.Outbounds, nodeOutbounds...)
	cfg.Outbounds = append(cfg.Outbounds,
		outbound{Type: "direct", Tag: TagDirect},
		outbound{Type: "block", Tag: TagBlock},
	)

	cfg.Route = buildRoute(o, ruleSetsEnabled)

	if o.CacheFilePath != "" {
		cfg.Experimental = &experimental{CacheFile: cacheFile{
			Enabled: true, Path: o.CacheFilePath, StoreFakeIP: fakeIP,
		}}
	}
	return cfg
}

// buildDNS：国内域名走直连 DNS，其余走远程 DNS（经代理）；
// FakeIP 开启时非国内 A/AAAA 先给假 IP。直连模式全部走直连 DNS。
func buildDNS(o Options, ruleSetsEnabled, fakeIP bool) dnsConfig {
	direct, _ := parseDNSSpec(o.DirectDNS) // 已在 normalizeOptions 校验
	direct.Tag = "dns-direct"
	remote, _ := parseDNSSpec(o.RemoteDNS)
	remote.Tag = "dns-remote"
	if o.Mode != ModeDirect {
		remote.Detour = TagProxy
	}
	servers := []dnsServer{direct, remote}
	if fakeIP {
		servers = append(servers, dnsServer{
			Type: "fakeip", Tag: "dns-fakeip",
			Inet4Range: "198.18.0.0/15", Inet6Range: "fc00::/18",
		})
	}

	dns := dnsConfig{Servers: servers, Strategy: o.DNSStrategy}
	switch o.Mode {
	case ModeDirect:
		dns.Final = "dns-direct"
	case ModeGlobal:
		if fakeIP {
			dns.Rules = append(dns.Rules, dnsRule{
				QueryType: []string{"A", "AAAA"}, Action: "route", Server: "dns-fakeip",
			})
		}
		dns.Final = "dns-remote"
	default: // ModeRule
		if ruleSetsEnabled {
			// 只用 geosite 做 DNS 分流；geoip 进 DNS 规则在 1.14
			// 需要 evaluate/match_response 写法，不在这里冒进。
			dns.Rules = append(dns.Rules, dnsRule{
				RuleSet: []string{"geosite-cn"}, Action: "route", Server: "dns-direct",
			})
		}
		if fakeIP {
			dns.Rules = append(dns.Rules, dnsRule{
				QueryType: []string{"A", "AAAA"}, Action: "route", Server: "dns-fakeip",
			})
		}
		dns.Final = "dns-remote"
	}
	return dns
}

// buildRoute：共享来源限制 → sniff → DNS 劫持 → 私有网段直连 →
// （规则模式）国内直连 → final 按模式。
func buildRoute(o Options, ruleSetsEnabled bool) routeConfig {
	var rules []routeRule
	if o.LANShare {
		// 共享入站只放行私有网段来源：logical and(入站=lan-in,
		// 来源非私有) → reject。直接写 invert 会把本地入站也误伤，
		// 所以用 logical 组合。
		rules = append(rules, routeRule{
			Type: "logical", Mode: "and",
			Rules: []routeRule{
				{Inbound: []string{"lan-in"}},
				{SourceIPIsPrivate: boolPtr(true), Invert: true},
			},
			Action: "reject",
		})
	}
	rules = append(rules,
		routeRule{Action: "sniff"},
		routeRule{Protocol: "dns", Action: "hijack-dns"},
	)

	route := routeConfig{
		AutoDetectInterface:   o.AutoDetectInterface,
		DefaultDomainResolver: "dns-direct",
	}
	switch o.Mode {
	case ModeDirect:
		route.Final = TagDirect
	case ModeGlobal:
		// 全局也保留私有网段直连，否则局域网设备/路由器后台打不开；
		// 其余全部走 selector。
		rules = append(rules, routeRule{
			IPIsPrivate: boolPtr(true), Action: "route", Outbound: TagDirect,
		})
		route.Final = TagProxy
	default: // ModeRule
		rules = append(rules, routeRule{
			IPIsPrivate: boolPtr(true), Action: "route", Outbound: TagDirect,
		})
		if ruleSetsEnabled {
			rules = append(rules, routeRule{
				RuleSet: []string{"geosite-cn", "geoip-cn"},
				Action:  "route", Outbound: TagDirect,
			})
			route.RuleSet = []ruleSet{
				makeRuleSet("geosite-cn", o.GeositeCNPath, o.GeositeCNURL, o),
				makeRuleSet("geoip-cn", o.GeoIPCNPath, o.GeoIPCNURL, o),
			}
		}
		route.Final = TagProxy
	}
	route.Rules = rules
	return route
}

// parseDNSSpec 解析 DNS 写法：
//   - "local"            → 系统 DNS
//   - "udp://223.5.5.5" / "tcp://…" / "tls://…" / "quic://…"
//   - "https://1.1.1.1/dns-query" / "h3://…"
//   - 裸主机/IP（如 "223.5.5.5"）→ udp
func parseDNSSpec(spec string) (dnsServer, error) {
	spec = strings.TrimSpace(spec)
	if strings.EqualFold(spec, "local") {
		return dnsServer{Type: "local"}, nil
	}
	if !strings.Contains(spec, "://") {
		spec = "udp://" + spec
	}
	u, err := url.Parse(spec)
	if err != nil {
		return dnsServer{}, fmt.Errorf("「%s」解析失败：%v", spec, err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "udp", "tcp", "tls", "https", "quic", "h3":
	default:
		return dnsServer{}, fmt.Errorf("「%s」的方式「%s」不支持，应为 udp/tcp/tls/https/quic/h3 或 local", spec, scheme)
	}
	host := u.Hostname()
	if host == "" {
		return dnsServer{}, fmt.Errorf("「%s」缺少 DNS 服务器地址", spec)
	}
	server := dnsServer{Type: scheme, Server: host}
	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return dnsServer{}, fmt.Errorf("「%s」的端口不对", spec)
		}
		server.ServerPort = port
	}
	if scheme == "https" || scheme == "h3" {
		server.Path = u.Path
		if server.Path == "" {
			server.Path = "/dns-query"
		}
	}
	return server, nil
}
