package main

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"linkgobrowser/internal/configimport"
	"linkgobrowser/internal/singboxgen"
)

const AppName = "链行多开浏览器"
const AppVersion = "0.1.5"

// Fingerprint 是一个环境固定不变的指纹。建环境时生成一次，存下来，
// 以后每次打开都用同一套，不会变来变去。
type Fingerprint struct {
	UserAgent     string   `json:"userAgent"`
	Platform      string   `json:"platform"`
	ScreenW       int      `json:"screenW"`
	ScreenH       int      `json:"screenH"`
	Language      string   `json:"language"`
	Languages     []string `json:"languages"`
	Timezone      string   `json:"timezone"`
	TZOffsetMin   int      `json:"tzOffsetMin"` // Date.getTimezoneOffset() 的值（分钟，符号与 UTC 偏移相反）
	CPUCores      int      `json:"cpuCores"`
	MemoryGB      int      `json:"memoryGB"`
	WebGLVendor   string   `json:"webglVendor"`
	WebGLRenderer string   `json:"webglRenderer"`
	CanvasSeed    int      `json:"canvasSeed"`
	AudioSeed     int      `json:"audioSeed"`
}

// Env 是一个浏览器环境：独立目录、独立登录、固定指纹、一个专属节点。
type Env struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Group       string      `json:"group"`
	Note        string      `json:"note"`
	Direct      bool        `json:"direct"` // 用户明确选的直连环境（不用节点）
	NodeKey     string      `json:"nodeKey"`
	NodeName    string      `json:"nodeName"` // 分配时记下，节点被删后也能提示
	Country     string      `json:"country"`
	Fingerprint Fingerprint `json:"fingerprint"`
	CreatedAt   string      `json:"createdAt"`
	// OpenedOnce 表示这个环境曾经成功打开过（可能已经登录账号）。
	// 打开失败时：没打开过的可自动换节点重试；打开过的不擅自换，
	// 免得登录的 IP 突然变了，只提供一键自动换按钮让用户自己决定。
	OpenedOnce bool `json:"openedOnce,omitempty"`
	// LastExitLoc 是上次成功打开时实测的出口地区代码（如 HK），
	// 以实际出口为准，不信节点名字里写的国家。
	LastExitLoc string `json:"lastExitLoc,omitempty"`
	// LastExitIP 是上次成功打开时实测的出口 IP。不同节点可能经
	// 订阅商中转落到同一出口，只按节点去重不够，打开时要按
	// 实测出口 IP 与已运行环境去重。只存本机，不进日志。
	LastExitIP string `json:"lastExitIp,omitempty"`
}

// NodeExitInfo 是某个节点上次实测的出口（打开环境时测得）。
// 只存本机数据文件，不含凭据，不进日志。出口可能变化，
// 超过 nodeExitCacheTTL 后不再拿它避让，以打开时实测为准。
type NodeExitInfo struct {
	IP  string `json:"ip"`
	Loc string `json:"loc,omitempty"`
	At  string `json:"at"`
}

const nodeExitCacheTTL = 7 * 24 * time.Hour

// DelayInfo 是节点延迟测试结果。
type DelayInfo struct {
	State string `json:"state"` // ok / timeout / failed
	MS    int    `json:"ms"`
	At    string `json:"at"`
}

// storeData 是落盘的全部数据。含订阅链接与节点凭据，只存本机数据目录，
// 绝不进日志、绝不通过状态接口原样返回（界面只看脱敏视图）。
type storeData struct {
	Sources []configimport.StoredSource `json:"sources"`
	Envs    []Env                       `json:"envs"`
	Delays  map[string]DelayInfo        `json:"delays"`
	// NodeExits: 节点 key -> 上次实测出口，用于分配/打开时避开
	// 已知会和别的环境撞出口 IP 的节点。
	NodeExits map[string]NodeExitInfo `json:"nodeExits,omitempty"`
	NextNum   int                     `json:"nextNum"`
}

type store struct {
	mu      sync.Mutex
	dir     string
	data    storeData
	running map[string]*runningEnv // envID -> 运行中状态（不落盘）
	// 以下都不落盘，重启后重新来过：
	failedNodes map[string]time.Time // 本次运行里打开失败过的节点，暂时避开
	opening     map[string]bool      // 正在打开中的环境，防重复点/并发
	reserved    map[string]string    // 正在试的节点 key -> 环境 ID，防两个环境抢同一节点
	// reservedExits: 已实测、正在打开中的出口 IP -> 环境 ID。
	// 两个环境并发打开时，测得出口后先在这里原子预订，
	// 第二个测到同一出口的会被拦下换节点，不会两个一起开成同 IP。
	reservedExits map[string]string
}

func dataDir() string {
	if v := os.Getenv("LINKGO_BROWSER_DATA"); v != "" {
		return v
	}
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		base, _ = os.UserHomeDir()
	}
	return filepath.Join(base, "LinkGoBrowser")
}

func openStore(dir string) (*store, error) {
	for _, sub := range []string{"", "profiles", "extensions", "engine", "run"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	s := &store{dir: dir, running: map[string]*runningEnv{},
		failedNodes: map[string]time.Time{}, opening: map[string]bool{},
		reserved: map[string]string{}, reservedExits: map[string]string{}}
	s.data.Delays = map[string]DelayInfo{}
	s.data.NodeExits = map[string]NodeExitInfo{}
	s.data.NextNum = 1
	raw, err := os.ReadFile(filepath.Join(dir, "data.json"))
	if err == nil {
		if err := json.Unmarshal(raw, &s.data); err != nil {
			// 数据文件坏了：改名留底，用空数据启动并在日志里说明，不直接崩。
			_ = os.Rename(filepath.Join(dir, "data.json"),
				filepath.Join(dir, "data.json.bak-"+time.Now().Format("20060102-150405")))
			s.data = storeData{Delays: map[string]DelayInfo{}, NodeExits: map[string]NodeExitInfo{}, NextNum: 1}
			logLine(dir, "data.json 损坏，已改名留底并用空数据启动")
		}
	}
	if s.data.Delays == nil {
		s.data.Delays = map[string]DelayInfo{}
	}
	if s.data.NodeExits == nil {
		s.data.NodeExits = map[string]NodeExitInfo{}
	}
	if s.data.NextNum < 1 {
		s.data.NextNum = 1
	}
	// 旧版本数据没有 OpenedOnce 记录：环境目录里已有浏览器文件，
	// 说明以前成功打开过（可能已登录），补记上，免得被当成新环境
	// 擅自换节点/改语言时区。
	changed := false
	for i := range s.data.Envs {
		if s.data.Envs[i].OpenedOnce {
			continue
		}
		entries, err := os.ReadDir(filepath.Join(dir, "profiles", s.data.Envs[i].ID))
		if err == nil && len(entries) > 0 {
			s.data.Envs[i].OpenedOnce = true
			changed = true
		}
	}
	if changed {
		_ = s.saveLocked()
	}
	return s, nil
}

func (s *store) saveLocked() error {
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "data.json.tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, "data.json"))
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// nodeKey 是节点在本机内的稳定标识（不含凭据，可安全出现在界面/日志里）。
func nodeKey(sourceID string, n configimport.Node) string {
	h := sha1.Sum([]byte(sourceID + "|" + n.Name + "|" + n.Protocol + "|" + n.Server + "|" + fmt.Sprint(n.Port)))
	return hex.EncodeToString(h[:8])
}

// nodeEntry 是展开后的一个节点（内部用，含凭据，禁止直接序列化给界面）。
type nodeEntry struct {
	Key         string
	SourceID    string
	SourceLabel string
	Node        configimport.Node
	Supported   bool
	SkipReason  string
	Country     string
}

func (s *store) allNodesLocked() []nodeEntry {
	var out []nodeEntry
	for _, src := range s.data.Sources {
		if src.Profile == nil {
			continue
		}
		label := configimport.SourceLabel(src.Profile)
		for _, n := range src.Profile.Nodes {
			e := nodeEntry{
				Key: nodeKey(src.ID, n), SourceID: src.ID, SourceLabel: label,
				Node: n, Country: guessCountry(n.Name),
			}
			if _, err := singboxgen.Generate([]configimport.Node{n}, genOptions(0)); err != nil {
				e.SkipReason = skipReasonOf(n)
			} else {
				e.Supported = true
			}
			out = append(out, e)
		}
	}
	return out
}

func skipReasonOf(n configimport.Node) string {
	res, _ := singboxgen.Generate([]configimport.Node{n}, genOptions(0))
	if len(res.Skipped) > 0 {
		return res.Skipped[0].Reason
	}
	return "这个节点格式不支持"
}

func genOptions(port int) singboxgen.Options {
	if port == 0 {
		port = 18080
	}
	return singboxgen.Options{
		Mode:            singboxgen.ModeGlobal,
		MixedPort:       port,
		DisableRuleSets: true,
		LogLevel:        "error",
	}
}

// usedNodeKeys 返回已被环境占用的节点 key 集合。
func (s *store) usedNodeKeysLocked() map[string]string {
	used := map[string]string{}
	for _, e := range s.data.Envs {
		if !e.Direct && e.NodeKey != "" {
			used[e.NodeKey] = e.ID
		}
	}
	return used
}

// runningExitIPsLocked 返回当前运行中（及正在打开预订中）的其他
// 环境出口 IP 集合。关掉的环境不在 running 里，出口自然释放。
func (s *store) runningExitIPsLocked(excludeEnvID string) map[string]bool {
	out := map[string]bool{}
	for id, run := range s.running {
		if id != excludeEnvID && run.ExitIP != "" {
			out[run.ExitIP] = true
		}
	}
	for ip, id := range s.reservedExits {
		if id != excludeEnvID {
			out[ip] = true
		}
	}
	return out
}

// knownNodeExitLocked 返回节点缓存的实测出口 IP；缓存过期（超过
// nodeExitCacheTTL）或没有记录时返回空，调用方以打开时实测为准，
// 不会因为旧缓存把节点永久排除。
func (s *store) knownNodeExitLocked(key string, now time.Time) string {
	info, ok := s.data.NodeExits[key]
	if !ok || info.IP == "" {
		return ""
	}
	if at, err := time.Parse(time.RFC3339, info.At); err == nil && now.Sub(at) > nodeExitCacheTTL {
		return ""
	}
	return info.IP
}

// boundExitIPsLocked 返回其他环境已绑节点已知/上次的出口 IP 集合，
// 建环境分配时避开这些，免得新环境一打开就和已有环境撞 IP。
func (s *store) boundExitIPsLocked(excludeEnvID string, now time.Time) map[string]bool {
	out := s.runningExitIPsLocked(excludeEnvID)
	for _, e := range s.data.Envs {
		if e.ID == excludeEnvID || e.Direct {
			continue
		}
		if e.LastExitIP != "" {
			out[e.LastExitIP] = true
		}
		if ip := s.knownNodeExitLocked(e.NodeKey, now); ip != "" {
			out[ip] = true
		}
	}
	return out
}

// nodeEndpointKey 是节点入口标识（server 不分大小写 + port）。
// 同入口换名字大概率同出口，同一次打开里只优先试一个。
func nodeEndpointKey(n configimport.Node) string {
	return strings.ToLower(strings.TrimSpace(n.Server)) + ":" + fmt.Sprint(n.Port)
}

// partitionAvoidLast 把 avoid 集合里的节点稳定地挪到最后（不删除：
// 候选不足时仍可放宽重试，打开时以实测出口为准）。
func partitionAvoidLast(nodes []nodeEntry, avoid map[string]bool) {
	if len(avoid) == 0 {
		return
	}
	var first, last []nodeEntry
	for _, n := range nodes {
		if avoid[n.Key] {
			last = append(last, n)
		} else {
			first = append(first, n)
		}
	}
	copy(nodes, append(first, last...))
}

func maskServer(server string) string {
	server = strings.TrimSpace(server)
	if server == "" {
		return ""
	}
	parts := strings.Split(server, ".")
	if len(parts) == 4 { // IPv4：只露第一段
		return parts[0] + ".*.*.*"
	}
	if len(parts) >= 2 {
		return "***." + strings.Join(parts[len(parts)-2:], ".")
	}
	if len(server) > 3 {
		return server[:3] + "***"
	}
	return "***"
}

// failedNodeCooldown 是打开失败过的节点被暂时避开的时长（只记内存，
// 重启软件后可再试）。过了这个时间自动恢复候选资格。
const failedNodeCooldown = 30 * time.Minute

// nodeRank 给分配/自动换节点排优先级：0=延迟测通且低，1=未测，
// 2=延迟测不通，3=本次运行打开失败过（冷却中）。数字越小越优先。
func nodeRank(e nodeEntry, delays map[string]DelayInfo, failed map[string]time.Time, now time.Time) (int, int) {
	if t, ok := failed[e.Key]; ok && now.Sub(t) < failedNodeCooldown {
		return 3, 0
	}
	d, ok := delays[e.Key]
	if ok && d.State == "ok" {
		return 0, d.MS
	}
	if !ok {
		return 1, 0
	}
	return 2, 0
}

// sortNodesForAssign 分配节点排序：优先延迟低且测通的；未测的打散
// 顺序，避免按订阅列表顺序扎堆分到同一批（可能整批都死了的）节点；
// 测不通/刚失败的排最后。测通组内也轻微打散同延迟段，避免每次都
// 先分同一批节点。
func sortNodesForAssign(nodes []nodeEntry, delays map[string]DelayInfo) {
	sortNodesForAssignAt(nodes, delays, nil, time.Now())
}

func sortNodesForAssignAt(nodes []nodeEntry, delays map[string]DelayInfo, failed map[string]time.Time, now time.Time) {
	// 先整体打散，再按优先级稳定排序：同优先级内保持打散后的顺序。
	mrand.Shuffle(len(nodes), func(i, j int) { nodes[i], nodes[j] = nodes[j], nodes[i] })
	sort.SliceStable(nodes, func(i, j int) bool {
		ri, mi := nodeRank(nodes[i], delays, failed, now)
		rj, mj := nodeRank(nodes[j], delays, failed, now)
		if ri != rj {
			return ri < rj
		}
		if ri == 0 {
			// 延迟按 100ms 分段，段内已打散，不必死磕最低的几个。
			return mi/100 < mj/100
		}
		return false
	})
}

func logLine(dir, msg string) {
	// 日志只记事件与数量，绝不记订阅链接、节点凭据。
	f, err := os.OpenFile(filepath.Join(dir, "run.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
}
