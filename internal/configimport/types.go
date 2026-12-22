// Package configimport 负责把用户自己导入的配置解析成统一的数据模型。
//
// 支持的来源：订阅链接（HTTP 抓取）、Clash YAML、base64 节点列表、
// 多行 URI 列表、单个节点 URI（ss / vmess / vless / trojan /
// hysteria2 / tuic / anytls）。
//
// 本包只做导入与解析，不负责连接；软件不内置任何真实节点或订阅，
// 所有节点都来自用户导入的内容。
package configimport

// SourceType 表示一个 Profile 的来源类型。
type SourceType string

const (
	// SourceSubscription 表示通过订阅链接抓取得到。
	SourceSubscription SourceType = "subscription"
	// SourceClashYAML 表示 Clash YAML 配置文件。
	SourceClashYAML SourceType = "clash-yaml"
	// SourceBase64List 表示 base64 编码的节点列表（常见于订阅内容）。
	SourceBase64List SourceType = "base64-list"
	// SourceURIList 表示多行节点 URI 列表。
	SourceURIList SourceType = "uri-list"
	// SourceSingleURI 表示单个节点 URI。
	SourceSingleURI SourceType = "single-uri"
	// SourceSingBoxJSON 表示 sing-box JSON 配置（outbounds）。
	SourceSingBoxJSON SourceType = "sing-box-json"
	// SourceSurgeList 表示 Surge/Quantumult X/Loon 风格节点行。
	SourceSurgeList SourceType = "surge-list"
)

// Node 是一个解析出来的节点。
type Node struct {
	// Name 是节点名称（URI 的备注 / fragment，或 Clash 里的 name）。
	Name string
	// Protocol 是协议名，已归一化，如 ss、vmess、vless、trojan、
	// hysteria2（hy2 别名会归一化为 hysteria2）、tuic、anytls。
	// Clash 节点保留 YAML 里的 type 原值。
	Protocol string
	// Server 是服务器主机名或 IP。
	Server string
	// Port 是服务器端口（1-65535）。
	Port int
	// RawURI 是原始节点 URI；Clash YAML 节点没有 URI，此字段为空。
	RawURI string
	// Params 保存协议关键参数，如 uuid、password、method、sni、
	// type（传输方式）、security、flow、alpn、insecure 等。
	// URI 查询参数会原样保留在里面。
	Params map[string]string
}

// Profile 是一次导入得到的完整配置。
type Profile struct {
	// Name 是配置名称（用户起名，或订阅来源主机名）。
	Name string
	// Source 是来源类型；订阅抓取时为 SourceSubscription。
	Source SourceType
	// DetectedFormat 是内容实际识别出的格式。订阅抓取时 Source 为
	// subscription，这里记录订阅内容本身是 clash-yaml / base64-list /
	// uri-list 中的哪一种；非订阅导入时与 Source 相同。
	DetectedFormat SourceType
	// SourceURL 是订阅链接（仅订阅导入时有值）。
	SourceURL string
	// Subscription 订阅流量/到期（响应头 Subscription-Userinfo，
	// 没有就为 nil，不编数字）。
	Subscription *SubscriptionInfo
	// Nodes 是解析出的节点列表。
	Nodes []Node
	// RawClashYAML 是 Clash YAML 原文透传保存（仅 Clash 导入时有值），
	// 后续交给内核时直接使用，不重新拼装，避免丢字段。
	RawClashYAML string
	// GroupCount 是 Clash 配置里 proxy-groups 的分组数量。
	GroupCount int
	// RuleCount 是 Clash 配置里 rules 的规则数量。
	RuleCount int
	// Warnings 记录导入时跳过个别坏节点等非致命问题，供界面提示用户。
	Warnings []string
}

// SubscriptionInfo 是订阅响应头给的流量与到期信息（字节/Unix 秒）。
type SubscriptionInfo struct {
	Upload   int64
	Download int64
	Total    int64
	Expire   int64
}
