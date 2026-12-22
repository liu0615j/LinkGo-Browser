// Package singboxgen 把 configimport 的中立模型节点生成 sing-box JSON 配置。
//
// 这是全项目唯一与 sing-box 内核耦合的地方（见 docs/design.md §3）：
// 导入层只产出中立 Node，本包只消费中立 Node。换内核/双内核只动本包
// 与引擎控制层。
//
// # 依据的 sing-box 版本
//
// 字段名按 sing-box 官方配置文档核对（2026-12-17 查阅
// https://sing-box.sagernet.org/en/docs/configuration/ ），以
// sing-box 1.12+ 的 schema 为锁定基线（当时最新稳定版为 1.14.9）：
//
//   - DNS 服务器用 1.12+ 的 typed 写法（type/server/server_port/path），
//     不用 1.14 已移除的旧 address 写法；
//   - route 规则用 1.11+ 的 action 写法（route/sniff/hijack-dns/reject）；
//   - route.default_domain_resolver（1.12+）指定节点域名用直连 DNS 解析，
//     避免多 DNS 服务器时内核拒绝启动、也避免节点域名解析走代理回环；
//   - anytls 出站需要 sing-box 1.12+；
//   - 不使用 download_detour（1.14 已弃用、改 http_client），除非调用方
//     显式设置 Options.RuleSetDownloadDetour（在 1.12/1.13 上可用）。
//
// 升级内核版本时须回归本包的快照/结构测试（design.md §7：锁版本）。
//
// # 基础设施默认值（明示、可配、可关，见 design.md §6）
//
// 本包不内置任何节点/订阅/出口服务器。以下默认值只是基础设施地址，
// 不是代理出口，界面上应明示且可更换或关闭：
//
//   - 本地 mixed 入站 127.0.0.1:18080（避开家链 17890、Clash 系常用
//     7890、sing-box 客户端常用 2080，降低同机共存冲突；仍可能与其它
//     软件冲突，端口可配，启动失败时应提示换端口）；
//   - 局域网共享入站 0.0.0.0:18081，默认关，开启时路由规则只放行
//     私有网段来源，其余来源 reject；
//   - urltest 测速 URL https://www.gstatic.com/generate_204；
//   - 直连 DNS https://223.5.5.5/dns-query、远程 DNS
//     https://1.1.1.1/dns-query（经代理）；
//   - 规则集 geosite-cn / geoip-cn：调用方给了本地 .srs 路径
//     （Options.GeositeCNPath/GeoIPCNPath，桌面端由 internal/rulesets
//     内嵌释放）时用 type: local 本地规则集，首次连接不联网下载；
//     没给路径时用远程 .srs（SagerNet 官方 sing-geosite / sing-geoip
//     仓库 raw 地址），可换 URL、可关。
//
// # 规则集离线首启取舍
//
// 0.1.3 起桌面端把 geosite-cn/geoip-cn 两个 .srs 随程序内嵌
// （internal/rulesets，合计约 97KB），第一次打开释放到数据目录并
// 校验哈希，生成配置时经 Options.GeositeCNPath/GeoIPCNPath 传本地
// 路径，本包生成 type: local 本地规则集——首次连接不再联网下载，
// 国内直连 raw.githubusercontent.com 失败/久等不再卡连接。
//
// 没给本地路径时仍引用远程 .srs（安卓试用版目前关规则集、iOS
// 骨架在共享目录可用时传本地路径）：首次启动且本地无缓存时内核
// 需要先下载规则集才能完成初始化，下载失败会导致内核起不来。
// 远程形态默认不设 download_detour，即直连下载（避免「代理节点
// 本身不通 → 规则集下不来 → 整个内核起不来」的死锁）；缓解手段
// 留给调用方：换规则集 URL（镜像）、关规则集（DisableRuleSets）、
// 设 CacheFilePath 落盘缓存、或在 1.12/1.13 上设
// RuleSetDownloadDetour="proxy"。
//
// # 不支持的明示跳过
//
// XHTTP 传输、SSR、未知协议、未知传输、缺关键参数等节点不会静默丢弃：
// Generate 返回结构化 Result（生成了哪些、跳过哪些、按原因分类计数、
// 中文原因、降级警告）。全部节点被跳过时返回明确错误，不生成空配置
// 冒充成功。
//
// # 确定性
//
// 同一输入字节级稳定：全部用结构体 + omitempty 固定字段顺序，
// 不用 map 拼配置（transport headers 是唯一 map，encoding/json 对
// map 键排序输出，仍确定）。节点 tag 重名时按输入顺序加后缀。
package singboxgen

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"linkgobrowser/internal/configimport"
)

// Mode 是分流模式。
type Mode string

const (
	// ModeRule 规则模式：私有网段与国内（geosite-cn/geoip-cn）直连，其余走代理。
	ModeRule Mode = "rule"
	// ModeGlobal 全局模式：除私有网段直连外，全部走代理（selector）。
	ModeGlobal Mode = "global"
	// ModeDirect 直连模式：全部直连，不走代理。
	ModeDirect Mode = "direct"
)

// 基础设施默认值。界面/设置页应明示这些值（design.md §6）。
const (
	DefaultMixedPort    = 18080
	DefaultLANSharePort = 18081
	DefaultURLTestURL   = "https://www.gstatic.com/generate_204"
	DefaultDirectDNS    = "https://223.5.5.5/dns-query"
	DefaultRemoteDNS    = "https://1.1.1.1/dns-query"
	DefaultGeositeCNURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"
	DefaultGeoIPCNURL   = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"

	// 固定 tag，引擎控制层（选组/测速）按这些 tag 操作。
	TagProxy  = "proxy"  // selector 手动选组
	TagAuto   = "auto"   // urltest 自动选最快组
	TagDirect = "direct" // direct 出站
	TagBlock  = "block"  // block 出站
)

// Options 是生成选项。零值即默认（规则模式、本地 18080、共享关、
// 规则集开、FakeIP 关）。需要改的字段再填。
type Options struct {
	// Mode 分流模式，空 = ModeRule。
	Mode Mode
	// MixedPort 本地 mixed 入站端口，0 = DefaultMixedPort。
	MixedPort int
	// LANShare 是否开启局域网共享入站（0.0.0.0，默认关）。
	// 开启时路由规则限制来源为私有网段。提醒文案（只在自己家 Wi-Fi
	// 打开）由界面负责。
	LANShare bool
	// LANSharePort 共享入站端口，0 = DefaultLANSharePort。
	LANSharePort int
	// SelectedTag selector 的默认选中 tag（节点 tag 或 TagAuto），
	// 空 = 第一个可用节点。填了不存在/已被跳过的 tag 会报错。
	SelectedTag string
	// URLTestURL 自动测速 URL，空 = DefaultURLTestURL。
	URLTestURL string
	// URLTestInterval 自动测速间隔（Go duration，如 "3m"），空 = "3m"。
	URLTestInterval string
	// DirectDNS 直连/国内 DNS，写法如 "https://223.5.5.5/dns-query"、
	// "udp://223.5.5.5"、"tls://223.5.5.5"、"local"（系统 DNS）。
	// 空 = DefaultDirectDNS。同时用作节点域名的 bootstrap 解析。
	DirectDNS string
	// RemoteDNS 远程 DNS（经代理），写法同 DirectDNS。
	// 空 = DefaultRemoteDNS。直连模式下不经代理。
	RemoteDNS string
	// EnableFakeIP 是否启用 FakeIP（默认关）。开启后非国内 A/AAAA
	// 查询返回 198.18.0.0/15 / fc00::/18 的假 IP，域名分流更准；
	// 代价是部分应用拿到假 IP 会异常。直连模式下忽略（并给警告）。
	EnableFakeIP bool
	// DNSStrategy DNS 策略：prefer_ipv4 / prefer_ipv6 / ipv4_only /
	// ipv6_only，空 = 不写（内核默认）。
	DNSStrategy string
	// DisableRuleSets 关闭 geosite-cn/geoip-cn 规则集（默认开）。
	// 关闭后规则模式只剩私有网段直连，国内域名也走代理（降级）。
	DisableRuleSets bool
	// GeositeCNPath / GeoIPCNPath 本地规则集 .srs 文件路径。非空时
	// 生成 type: local 本地规则集（format: binary + path），首次
	// 连接不联网下载；对应的 URL/更新间隔/下载 detour 不再使用。
	// 桌面端由 internal/rulesets 内嵌释放后传入。两个可分别设置，
	// 只给一个时另一个仍走远程。
	GeositeCNPath string
	GeoIPCNPath   string
	// GeositeCNURL / GeoIPCNURL 远程规则集 .srs 地址，空 = 官方默认。
	// 仅在对应本地路径为空时使用。
	GeositeCNURL string
	GeoIPCNURL   string
	// RuleSetUpdateInterval 规则集更新间隔，空 = "1d"。
	RuleSetUpdateInterval string
	// RuleSetDownloadDetour 规则集下载经哪个出站，空 = 直连下载。
	// 注意：该字段 sing-box 1.14 已弃用（改 http_client），
	// 仅建议在锁 1.12/1.13 时设为 TagProxy。见包注释的取舍说明。
	RuleSetDownloadDetour string
	// CacheFilePath 非空时启用 experimental.cache_file，把规则集与
	// FakeIP 映射落盘，后续启动不等下载。路径由调用方给数据目录。
	CacheFilePath string
	// AutoDetectInterface 写 route.auto_detect_interface。
	// 仅 Linux/Windows/macOS 支持，TUN 模式防回环用；本包只生成
	// mixed 入站，默认关，桌面端接 TUN 时再开。安卓/iOS 不要开。
	AutoDetectInterface bool
	// LogLevel 内核日志级别，空 = "info"；"off" = 不写 log 段。
	LogLevel string
}

// SkipCategory 是节点被跳过的原因分类，供界面计数展示
// （如「导入 40 个，3 个不支持已跳过：XHTTP×2、SSR×1」）。
type SkipCategory string

const (
	SkipXHTTP                SkipCategory = "xhttp"
	SkipSSR                  SkipCategory = "ssr"
	SkipUnsupportedProtocol  SkipCategory = "unsupported-protocol"
	SkipUnsupportedTransport SkipCategory = "unsupported-transport"
	SkipUnsupportedParam     SkipCategory = "unsupported-param"
	SkipMissingParam         SkipCategory = "missing-param"
	SkipInvalidParam         SkipCategory = "invalid-param"
)

// GeneratedNode 是成功生成的一个节点出站。
type GeneratedNode struct {
	Name     string // 节点原名
	Tag      string // 配置里的出站 tag（重名已加后缀）
	Protocol string // 归一化协议名
}

// SkippedNode 是被跳过的一个节点及中文原因。
type SkippedNode struct {
	Name     string
	Protocol string
	Category SkipCategory
	Reason   string // 中文原因，可直接给用户看
}

// Result 是 Generate 的结构化结果。即使返回 error（全部跳过等），
// Result 里的 Skipped/Counts 仍有值，供界面展示。
type Result struct {
	// Config 是 sing-box JSON 配置（缩进、末尾换行）。出错时为空。
	Config []byte
	// Generated 成功生成的节点（输入顺序）。
	Generated []GeneratedNode
	// Skipped 被跳过的节点（输入顺序）。
	Skipped []SkippedNode
	// Counts 按原因分类的跳过计数。
	Counts map[SkipCategory]int
	// Warnings 降级警告（节点生成了但参数可能不全，如传输路径/
	// 服务名缺失按默认生成）。中文，可直接给用户看。
	Warnings []string
}

// Generate 把节点列表 + 选项生成 sing-box JSON 配置。
func Generate(nodes []configimport.Node, opts Options) (Result, error) {
	var res Result
	res.Counts = map[SkipCategory]int{}
	if len(nodes) == 0 {
		return res, fmt.Errorf("没有节点，无法生成配置：请先导入订阅或节点链接")
	}
	o, err := normalizeOptions(opts)
	if err != nil {
		return res, err
	}

	usedTags := map[string]bool{
		TagProxy: true, TagAuto: true, TagDirect: true, TagBlock: true,
		"mixed-in": true, "lan-in": true,
		"dns-direct": true, "dns-remote": true, "dns-fakeip": true,
		"geosite-cn": true, "geoip-cn": true,
	}
	var outbounds []outbound
	var nodeTags []string
	for _, node := range nodes {
		ob, protocol, skip, warnings := convertNode(node)
		res.Warnings = append(res.Warnings, warnings...)
		if skip != nil {
			res.Skipped = append(res.Skipped, *skip)
			res.Counts[skip.Category]++
			continue
		}
		tag := uniqueTag(node.Name, protocol, node.Server, node.Port, usedTags)
		ob.Tag = tag
		outbounds = append(outbounds, ob)
		nodeTags = append(nodeTags, tag)
		res.Generated = append(res.Generated, GeneratedNode{
			Name: node.Name, Tag: tag, Protocol: protocol,
		})
	}
	if len(outbounds) == 0 {
		return res, fmt.Errorf("没有可用节点：共 %d 个节点全部被跳过（%s），无法生成配置",
			len(nodes), skipSummary(res.Counts))
	}

	selected := o.SelectedTag
	if selected == "" {
		selected = nodeTags[0]
	} else if selected != TagAuto && !contains(nodeTags, selected) {
		return res, fmt.Errorf("选中的节点「%s」不存在或已被跳过，请重新选择", selected)
	}

	cfg := buildConfig(o, nodeTags, selected, outbounds, &res)
	data, err := marshalConfig(cfg)
	if err != nil {
		return res, fmt.Errorf("生成配置失败：%v", err)
	}
	res.Config = data
	return res, nil
}

func skipSummary(counts map[SkipCategory]int) string {
	labels := map[SkipCategory]string{
		SkipXHTTP:                "XHTTP 传输不支持",
		SkipSSR:                  "SSR 不支持",
		SkipUnsupportedProtocol:  "协议不支持",
		SkipUnsupportedTransport: "传输方式不支持",
		SkipUnsupportedParam:     "参数不支持",
		SkipMissingParam:         "缺关键参数",
		SkipInvalidParam:         "参数不对",
	}
	// 固定顺序，保证错误信息确定。
	order := []SkipCategory{
		SkipXHTTP, SkipSSR, SkipUnsupportedProtocol, SkipUnsupportedTransport,
		SkipUnsupportedParam, SkipMissingParam, SkipInvalidParam,
	}
	var parts []string
	for _, c := range order {
		if counts[c] > 0 {
			parts = append(parts, fmt.Sprintf("%s×%d", labels[c], counts[c]))
		}
	}
	return strings.Join(parts, "、")
}

func uniqueTag(name, protocol, server string, port int, used map[string]bool) string {
	tag := strings.TrimSpace(name)
	if tag == "" {
		tag = fmt.Sprintf("%s-%s:%d", protocol, server, port)
	}
	if !used[tag] {
		used[tag] = true
		return tag
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s (%d)", tag, i)
		if !used[candidate] {
			used[candidate] = true
			return candidate
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// normalizeOptions 填默认值并校验，返回可直接用的选项副本。
func normalizeOptions(opts Options) (Options, error) {
	o := opts
	if o.Mode == "" {
		o.Mode = ModeRule
	}
	switch o.Mode {
	case ModeRule, ModeGlobal, ModeDirect:
	default:
		return o, fmt.Errorf("分流模式「%s」不对，应为 rule（规则）/ global（全局）/ direct（直连）", o.Mode)
	}
	if o.MixedPort == 0 {
		o.MixedPort = DefaultMixedPort
	}
	if o.LANSharePort == 0 {
		o.LANSharePort = DefaultLANSharePort
	}
	for _, p := range []struct {
		name string
		port int
	}{{"本地代理端口", o.MixedPort}, {"局域网共享端口", o.LANSharePort}} {
		if p.port < 1 || p.port > 65535 {
			return o, fmt.Errorf("%s %d 不对，应为 1-65535", p.name, p.port)
		}
	}
	if o.LANShare && o.LANSharePort == o.MixedPort {
		return o, fmt.Errorf("局域网共享端口不能和本地代理端口相同（都是 %d），请换一个", o.MixedPort)
	}
	if o.URLTestURL == "" {
		o.URLTestURL = DefaultURLTestURL
	}
	if u, err := url.Parse(o.URLTestURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return o, fmt.Errorf("测速地址「%s」不对，应为 http/https 地址", o.URLTestURL)
	}
	if o.URLTestInterval == "" {
		o.URLTestInterval = "3m"
	}
	if _, err := time.ParseDuration(o.URLTestInterval); err != nil {
		return o, fmt.Errorf("测速间隔「%s」不对，应为如 3m 的时长", o.URLTestInterval)
	}
	if o.DirectDNS == "" {
		o.DirectDNS = DefaultDirectDNS
	}
	if o.RemoteDNS == "" {
		o.RemoteDNS = DefaultRemoteDNS
	}
	if _, err := parseDNSSpec(o.DirectDNS); err != nil {
		return o, fmt.Errorf("直连 DNS 不对：%v", err)
	}
	if _, err := parseDNSSpec(o.RemoteDNS); err != nil {
		return o, fmt.Errorf("远程 DNS 不对：%v", err)
	}
	switch o.DNSStrategy {
	case "", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only":
	default:
		return o, fmt.Errorf("DNS 策略「%s」不对", o.DNSStrategy)
	}
	if o.GeositeCNURL == "" {
		o.GeositeCNURL = DefaultGeositeCNURL
	}
	if o.GeoIPCNURL == "" {
		o.GeoIPCNURL = DefaultGeoIPCNURL
	}
	if !o.DisableRuleSets && o.Mode == ModeRule {
		// 本地路径已给的规则集不再校验远程 URL（根本不会联网下载）。
		var remoteURLs []string
		if strings.TrimSpace(o.GeositeCNPath) == "" {
			remoteURLs = append(remoteURLs, o.GeositeCNURL)
		}
		if strings.TrimSpace(o.GeoIPCNPath) == "" {
			remoteURLs = append(remoteURLs, o.GeoIPCNURL)
		}
		for _, u := range remoteURLs {
			if parsed, err := url.Parse(u); err != nil || parsed.Host == "" ||
				(parsed.Scheme != "http" && parsed.Scheme != "https") {
				return o, fmt.Errorf("规则集地址「%s」不对，应为 http/https 地址", u)
			}
		}
	}
	if o.RuleSetUpdateInterval == "" {
		o.RuleSetUpdateInterval = "1d"
	}
	if _, err := time.ParseDuration(o.RuleSetUpdateInterval); err != nil {
		// sing-box 接受 "1d" 这类 Go duration 不认的写法，单独放行。
		if !strings.HasSuffix(o.RuleSetUpdateInterval, "d") {
			return o, fmt.Errorf("规则集更新间隔「%s」不对，应为如 1d / 12h 的时长", o.RuleSetUpdateInterval)
		}
	}
	if o.LogLevel == "" {
		o.LogLevel = "info"
	}
	switch o.LogLevel {
	case "off", "trace", "debug", "info", "warn", "error", "fatal", "panic":
	default:
		return o, fmt.Errorf("日志级别「%s」不对", o.LogLevel)
	}
	return o, nil
}

func marshalConfig(cfg config) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ---- sing-box 配置结构体（字段顺序即输出顺序，勿用 map 拼） ----

type config struct {
	Log          *logConfig    `json:"log,omitempty"`
	DNS          dnsConfig     `json:"dns"`
	Inbounds     []inbound     `json:"inbounds"`
	Outbounds    []outbound    `json:"outbounds"`
	Route        routeConfig   `json:"route"`
	Experimental *experimental `json:"experimental,omitempty"`
}

type logConfig struct {
	Level     string `json:"level"`
	Timestamp bool   `json:"timestamp"`
}

type inbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Listen     string `json:"listen"`
	ListenPort int    `json:"listen_port"`
}

type experimental struct {
	CacheFile cacheFile `json:"cache_file"`
}

type cacheFile struct {
	Enabled     bool   `json:"enabled"`
	Path        string `json:"path"`
	StoreFakeIP bool   `json:"store_fakeip,omitempty"`
}

// sortedKeys 供大小写不敏感查 Params 时保证确定性。
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
