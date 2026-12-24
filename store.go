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
const AppVersion = "0.1.13"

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
	ID string `json:"id"`
	// Num 是环境号（环境 3 的 3）。新建时先补空着的最小号，
	// 没有空号再往后排；重置保留号码。旧版数据没有这个字段，
	// 启动时从名字「环境 N」回填（见 backfillEnvNumsLocked）。
	Num      int    `json:"num,omitempty"`
	Name     string `json:"name"`
	Group    string `json:"group"`
	Note     string `json:"note"`
	Direct   bool   `json:"direct"` // 用户明确选的直连环境（不用节点）
	NodeKey  string `json:"nodeKey"`
	NodeName string `json:"nodeName"` // 分配时记下，节点被删后也能提示
	// 分配时记下的节点身份（协议/服务器/端口，不含凭据）：
	// 订阅被删后重新导入来源 ID 会变、NodeKey 对不上，靠这组
	// 身份把环境自动对回同一个节点。旧版环境没有这组字段，
	// 对回时退而按节点名匹配（见 rebindMissingEnvsLocked）。
	NodeProtocol string      `json:"nodeProtocol,omitempty"`
	NodeServer   string      `json:"nodeServer,omitempty"`
	NodePort     int         `json:"nodePort,omitempty"`
	Country      string      `json:"country"`
	Fingerprint  Fingerprint `json:"fingerprint"`
	CreatedAt    string      `json:"createdAt"`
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
	// LoginDataKnown 是上次检测到的登录状态（面板「有登录
	// 数据/未登录」标记，见 login.go）：只存有没有，不存
	// 账号信息。Cookies 文件被 Chrome 占用读不了时退回
	// 这个值；nil 表示还没检测过。状态接口不暴露本字段，
	// 只暴露算好的 hasLoginData。
	LoginDataKnown *bool `json:"loginDataKnown,omitempty"`
}

// NodeExitInfo 是某个节点上次实测的出口（打开环境或点「测全部
// 节点出口」时测得）。State=ok 时 IP/Loc 是真出口；State=failed
// 表示上次真连没测通（IP/Loc 为空），面板显示「连不上」。
// 只存本机数据文件，不含凭据，不进日志。出口可能变化，
// 超过 nodeExitCacheTTL 后不再拿它避让/显示，以重新实测为准。
type NodeExitInfo struct {
	State string `json:"state,omitempty"` // ok / failed；旧数据为空但有 IP 时按 ok
	IP    string `json:"ip,omitempty"`
	Loc   string `json:"loc,omitempty"`
	At    string `json:"at"`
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
	// 旧版环境没有 Num：从名字回填，列表按号码排。
	numsChanged := s.backfillEnvNumsLocked()
	s.sortEnvsByNumLocked()
	s.syncNextNumLocked()
	// 旧版本数据没有 OpenedOnce 记录：环境目录里已有浏览器文件，
	// 说明以前成功打开过（可能已登录），补记上，免得被当成新环境
	// 擅自换节点/改语言时区。
	changed := numsChanged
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

// parseEnvNum 解析自动命名「环境 N」的号码；改过名字的返回 0。
func parseEnvNum(name string) int {
	name = strings.TrimSpace(name)
	if !strings.HasPrefix(name, "环境") {
		return 0
	}
	rest := strings.TrimSpace(strings.TrimPrefix(name, "环境"))
	if rest == "" {
		return 0
	}
	n := 0
	for _, c := range rest {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// usedEnvNumsLocked 返回已被占用的环境号：Num 字段和自动命名
// 「环境 N」都算占用，免得新建的「环境 3」和已有环境重名重号。
func (s *store) usedEnvNumsLocked() map[int]bool {
	used := map[int]bool{}
	for _, e := range s.data.Envs {
		if e.Num > 0 {
			used[e.Num] = true
		}
		if n := parseEnvNum(e.Name); n > 0 {
			used[n] = true
		}
	}
	return used
}

// allocateEnvNumsLocked 分 count 个环境号：先补空着的最小号
// （删掉环境 3 后新建先用 3），没有空号再往后排，不重号。
func (s *store) allocateEnvNumsLocked(count int) []int {
	used := s.usedEnvNumsLocked()
	nums := make([]int, 0, count)
	for n := 1; len(nums) < count; n++ {
		if !used[n] {
			used[n] = true
			nums = append(nums, n)
		}
	}
	return nums
}

// backfillEnvNumsLocked 给旧版环境补 Num：先按名字「环境 N」认领
// （号码没被占才认），认不到的（改过名或重号）分最小空号。
// 已有环境的名字一律不动。返回是否有改动。
func (s *store) backfillEnvNumsLocked() bool {
	changed := false
	claimed := map[int]bool{}
	for i := range s.data.Envs {
		if s.data.Envs[i].Num > 0 {
			claimed[s.data.Envs[i].Num] = true
		}
	}
	for i := range s.data.Envs {
		e := &s.data.Envs[i]
		if e.Num > 0 {
			continue
		}
		if n := parseEnvNum(e.Name); n > 0 && !claimed[n] {
			e.Num = n
			claimed[n] = true
			changed = true
		}
	}
	for i := range s.data.Envs {
		e := &s.data.Envs[i]
		if e.Num > 0 {
			continue
		}
		for n := 1; ; n++ {
			if !claimed[n] {
				e.Num = n
				claimed[n] = true
				changed = true
				break
			}
		}
	}
	return changed
}

// sortEnvsByNumLocked 让环境列表按号码排（补号的新环境回到
// 它号码的位置，不堆在最后）。号码相同保持原顺序。
func (s *store) sortEnvsByNumLocked() {
	sort.SliceStable(s.data.Envs, func(i, j int) bool {
		return s.data.Envs[i].Num < s.data.Envs[j].Num
	})
}

// syncNextNumLocked 维护旧字段 NextNum（降级回旧版时它只会
// 往后排，不会和现有环境重号）。
func (s *store) syncNextNumLocked() {
	max := 0
	for n := range s.usedEnvNumsLocked() {
		if n > max {
			max = n
		}
	}
	if s.data.NextNum < max+1 {
		s.data.NextNum = max + 1
	}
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
	// Country 是分配/指纹用的国家：有新鲜的实测出口时以实测
	// 国家为准（名字写韩国、实际出口日本就按日本），没有实测
	// 才退回按名字猜。GuessCountry 保留名字猜测，面板「国家
	// （按名字猜）」一列显示它，真出口看「出口」一列。
	Country      string
	GuessCountry string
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
				Node: n, Country: guessCountry(n.Name), GuessCountry: guessCountry(n.Name),
			}
			// 实测出口国家优先于名字猜测：分配同国家、建环境指纹
			// 都按真出口走，名字写错国家也不会分错。
			if info, ok := s.knownNodeExitInfoLocked(e.Key, time.Now()); ok && info.IP != "" {
				if c := countryNameOfLoc(info.Loc); c != "" {
					e.Country = c
				}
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

// bindNode 把环境绑到一个节点，并记下节点身份供日后对回。
func (e *Env) bindNode(n nodeEntry) {
	e.NodeKey = n.Key
	e.NodeName = n.Node.Name
	e.NodeProtocol = n.Node.Protocol
	e.NodeServer = n.Node.Server
	e.NodePort = n.Node.Port
}

// unbindNode 清掉环境的节点绑定（含身份），直连环境用。
func (e *Env) unbindNode() {
	e.NodeKey = ""
	e.NodeName = ""
	e.NodeProtocol = ""
	e.NodeServer = ""
	e.NodePort = 0
}

// rebindMissingEnvsLocked 把「节点没了」的环境自动对回新导入的
// 同一个节点，返回对上的环境数。场景：订阅被删（或来源换了
// ID）后重新导入同一条订阅，节点还在但 NodeKey 含来源 ID 已
// 变，旧环境会对不上。匹配规则：
//   - 环境记有完整身份（协议+服务器+端口）：按节点名+协议+
//     服务器+端口全对上才绑，服务器换了就不冒充原节点，
//     保留 NodeMissing 走打开时自动换节点；
//   - 旧版环境只有节点名：按节点名对上（同名多个时逐个分，
//     已被别的环境占用的跳过，绝不两个环境抢同一个节点）。
//
// 直连环境不动；对不上的环境原样保留。调用方须持有 s.mu，
// 且要在导入/更新成功、保存之前调用。
func (s *store) rebindMissingEnvsLocked() int {
	nodes := s.allNodesLocked()
	byKey := map[string]nodeEntry{}
	for _, n := range nodes {
		byKey[n.Key] = n
	}
	used := s.usedNodeKeysLocked()
	rebound := 0
	for i := range s.data.Envs {
		e := &s.data.Envs[i]
		if e.Direct {
			continue
		}
		if n, ok := byKey[e.NodeKey]; ok && e.NodeKey != "" {
			// 节点还在：顺手补记身份（旧版环境），下次能严格对回。
			if e.NodeProtocol == "" || e.NodeServer == "" || e.NodePort == 0 {
				e.bindNode(n)
			}
			continue
		}
		if e.NodeName == "" {
			continue // 没记下原节点，无从对回，保留 NodeMissing
		}
		strict := e.NodeProtocol != "" && e.NodeServer != "" && e.NodePort != 0
		for _, n := range nodes {
			if !n.Supported {
				continue
			}
			if otherID, taken := used[n.Key]; taken && otherID != e.ID {
				continue // 已被别的环境占用，不抢
			}
			if n.Node.Name != e.NodeName {
				continue
			}
			if strict && (!strings.EqualFold(n.Node.Protocol, e.NodeProtocol) ||
				!strings.EqualFold(n.Node.Server, e.NodeServer) ||
				n.Node.Port != e.NodePort) {
				continue
			}
			e.bindNode(n)
			used[n.Key] = e.ID
			rebound++
			break
		}
	}
	return rebound
}

// envPreferredCountry 推断环境原来所在的国家/地区，批量补分节点
// 时优先分同国家的，免得登录 IP 国家突然变了。顺序：上次实测
// 出口地区（最可信）> 分配时记下的节点国家 > 指纹时区 > 指纹
// 语言。旧版环境可能只有指纹，靠时区/语言也能推出来（如
// ko-KR + Asia/Seoul = 韩国）。推不出来返回空串。
func envPreferredCountry(e Env) string {
	if c := countryNameOfLoc(e.LastExitLoc); c != "" {
		return c
	}
	if _, ok := locales[e.Country]; ok {
		return e.Country
	}
	for country, li := range locales {
		if e.Fingerprint.Timezone != "" && li.Timezone == e.Fingerprint.Timezone {
			return country
		}
	}
	for country, li := range locales {
		if e.Fingerprint.Language != "" && li.Language == e.Fingerprint.Language {
			return country
		}
	}
	return ""
}

// assignResult 是一次批量补分的结果，面板靠它给用户说清分了
// 几个、哪几个换了国家、还剩几个没分到。
type assignResult struct {
	Assigned  []assignOne `json:"assigned"`
	Remaining int         `json:"remaining"`
}

type assignOne struct {
	order          int    `json:"-"`
	EnvName        string `json:"envName"`
	NodeName       string `json:"nodeName"`
	FromCountry    string `json:"fromCountry,omitempty"`
	ToCountry      string `json:"toCountry,omitempty"`
	CountryChanged bool   `json:"countryChanged,omitempty"`
}

// assignMissingEnvsLocked 给所有「节点没了」的环境批量分配新
// 节点，只绑节点、不打开浏览器。规则：
//   - 先给每个环境分原来国家的节点，同国家空闲节点不够时才
//     分其他国家的，并在结果里标明换了国家；
//   - 优先延迟测通的，未测的其次，已知测不通/刚打开失败的
//     最后（实在没别的才分，打开时还会自动换）；
//   - 避开已知出口 IP 与已有环境相同、同入口（server+port）
//     的节点，实在不够时才放宽（打开时按实测出口去重兜底）；
//   - 绝不两个环境分同一个节点，绝不直连兜底；节点不够时
//     分到哪算哪，Remaining 报还剩几个；
//   - 直连环境、已有节点的环境、正开着的环境不动；
//   - 已打开过的环境语言/时区保持不变（换国家也不改指纹），
//     没打开过的换国家时同步语言/时区。
//
// 调用方须持有 s.mu，保存由调用方负责（失败时还原环境绑定）。
func (s *store) assignMissingEnvsLocked() assignResult {
	nodes := s.allNodesLocked()
	byKey := map[string]nodeEntry{}
	for _, n := range nodes {
		byKey[n.Key] = n
	}
	used := s.usedNodeKeysLocked()
	// 待分配环境（保持列表顺序，结果提示与面板顺序一致）。
	var missing []int
	for i := range s.data.Envs {
		e := &s.data.Envs[i]
		if e.Direct {
			continue
		}
		if _, running := s.running[e.ID]; running {
			continue // 正开着的不动它的节点
		}
		if e.NodeKey != "" {
			if _, ok := byKey[e.NodeKey]; ok {
				continue // 已有节点，不动
			}
		}
		missing = append(missing, i)
	}
	res := assignResult{Assigned: []assignOne{}}
	if len(missing) == 0 {
		return res
	}
	// 空闲可用节点，按延迟优先级排序（测通低延迟在前，死节点最后）。
	var free []nodeEntry
	for _, n := range nodes {
		if !n.Supported {
			continue
		}
		if _, taken := used[n.Key]; taken {
			continue
		}
		free = append(free, n)
	}
	now := time.Now()
	sortNodesForAssignAt(free, s.data.Delays, s.failedNodes, now)
	// 已知出口/入口避让集合：已有环境（含运行中）的出口与入口。
	avoidExits := s.boundExitIPsLocked("", now)
	usedEndpoints := map[string]bool{}
	for _, e := range s.data.Envs {
		if e.Direct {
			continue
		}
		if n, ok := byKey[e.NodeKey]; ok {
			usedEndpoints[nodeEndpointKey(n.Node)] = true
		}
	}
	taken := map[string]bool{} // 本次已分出去的节点 key
	conflict := func(n nodeEntry) bool {
		if usedEndpoints[nodeEndpointKey(n.Node)] {
			return true
		}
		if exit := s.knownNodeExitLocked(n.Key, now); exit != "" && avoidExits[exit] {
			return true
		}
		return false
	}
	// 分档依次分配，保证同国家需求先被满足，不被先处理的环境
	// 把别国节点抢走：同国家好节点 > 同国家冲突节点 > 其他
	// 国家好节点 > 其他国家冲突节点 > 已知死节点（同国家优先）。
	// rank>=2 表示延迟测不通或刚打开失败过。
	type tier struct {
		sameCountry bool
		maxRank     int // 允许的最大 nodeRank（含）
		allowClash  bool
	}
	tiers := []tier{
		{true, 1, false},
		{true, 1, true},
		{false, 1, false},
		{false, 1, true},
		{true, 3, true},
		{false, 3, true},
	}
	done := map[int]bool{}
	for _, tr := range tiers {
		for _, idx := range missing {
			if done[idx] {
				continue
			}
			e := &s.data.Envs[idx]
			want := envPreferredCountry(*e)
			for _, n := range free {
				if taken[n.Key] {
					continue
				}
				same := want != "" && n.Country == want
				if same != tr.sameCountry {
					continue
				}
				if rank, _ := nodeRank(n, s.data.Delays, s.failedNodes, now); rank > tr.maxRank {
					continue
				}
				if !tr.allowClash && conflict(n) {
					continue
				}
				// 分到这个节点。
				e.bindNode(n)
				changed := want != "" && n.Country != "" && n.Country != want
				if n.Country != e.Country {
					e.Country = n.Country
					if !e.OpenedOnce {
						// 没打开过的同步语言/时区；打开过的保持
						// 原指纹不动，免得登录状态对不上。
						applyLocaleToFingerprint(&e.Fingerprint, n.Country)
					}
				}
				taken[n.Key] = true
				usedEndpoints[nodeEndpointKey(n.Node)] = true
				if exit := s.knownNodeExitLocked(n.Key, now); exit != "" {
					avoidExits[exit] = true
				}
				done[idx] = true
				res.Assigned = append(res.Assigned, assignOne{
					order: idx, EnvName: e.Name, NodeName: n.Node.Name,
					FromCountry: want, ToCountry: n.Country,
					CountryChanged: changed,
				})
				break
			}
		}
	}
	// 结果按环境列表顺序排，提示里顺序与面板一致。
	sort.SliceStable(res.Assigned, func(i, j int) bool {
		return res.Assigned[i].order < res.Assigned[j].order
	})
	res.Remaining = len(missing) - len(res.Assigned)
	return res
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

// knownNodeExitInfoLocked 返回节点缓存的上次实测出口记录；
// 缓存过期（超过 nodeExitCacheTTL）或没有记录时 ok=false，
// 调用方以重新实测为准，不会因为旧缓存把节点永久排除，
// 面板上过期记录也显示回「未测」，提醒重新测。
func (s *store) knownNodeExitInfoLocked(key string, now time.Time) (NodeExitInfo, bool) {
	info, ok := s.data.NodeExits[key]
	if !ok {
		return NodeExitInfo{}, false
	}
	if info.State == "" && info.IP != "" {
		info.State = "ok" // 旧版数据只有 IP/Loc，没有 State
	}
	if info.State != "ok" && info.State != "failed" {
		return NodeExitInfo{}, false
	}
	if at, err := time.Parse(time.RFC3339, info.At); err == nil && now.Sub(at) > nodeExitCacheTTL {
		return NodeExitInfo{}, false
	}
	return info, true
}

// knownNodeExitLocked 返回节点缓存的实测出口 IP（测不通/过期/
// 没记录时返回空），分配与打开去重用。
func (s *store) knownNodeExitLocked(key string, now time.Time) string {
	info, ok := s.knownNodeExitInfoLocked(key, now)
	if !ok {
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
