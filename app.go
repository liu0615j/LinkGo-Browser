package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"linkgobrowser/internal/configimport"
)

type app struct {
	st *store
	// showWindow 把独立面板窗口唤到前面（重复双击时用），main 注入。
	showWindow func()
	// 以下为测试注入点，生产为 nil 时走真实实现。
	startProxyFn    func(node configimport.Node, timeout time.Duration) (*exec.Cmd, int, string, string, string, error)
	findBrowserFn   func() (string, string)
	launchBrowserFn func(path string, args []string) (*exec.Cmd, error)
	// 自动换节点重试上限（测试可调小）。
	autoDelayOff bool // 测试可关掉导入后后台测延迟
	// updatingSources 记正在一键更新的订阅 ID，防重复点击并发拉取
	// （面板按钮也会禁用，这里是后端兜底）。
	updatingMu      sync.Mutex
	updatingSources map[string]bool
	// exitTesting 记「测全部节点出口」是否正在跑，防重复点击
	// 并发真连一堆节点（面板按钮也会禁用，这里是后端兜底）。
	exitTestMu           sync.Mutex
	exitTesting          bool
	exitTestConcurrency  int           // 测试可调小；<=0 默认 4
	exitTestTimeout      time.Duration // 单节点真测超时；<=0 默认 8s
	exitTestTotalTimeout time.Duration // 整批总上限；<=0 默认 180s
	maxOpenAttempts      int
	openTotalTimeout     time.Duration
	perAttemptTimeout    time.Duration
	// login 检测各环境有没有登录数据（面板标记，见 login.go），
	// 带文件指纹缓存，零值可用。
	login loginDetector
}

func (a *app) browser() (string, string) {
	if a.findBrowserFn != nil {
		return a.findBrowserFn()
	}
	return findBrowser()
}

func (a *app) launchBrowser(path string, args []string) (*exec.Cmd, error) {
	if a.launchBrowserFn != nil {
		return a.launchBrowserFn(path, args)
	}
	cmd := exec.Command(path, args...)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func (a *app) tryStartProxy(enginePath string, node configimport.Node, timeout time.Duration) (*exec.Cmd, int, string, string, string, error) {
	if a.startProxyFn != nil {
		return a.startProxyFn(node, timeout)
	}
	return startProxy(a.st.dir, enginePath, node, timeout)
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", a.handlePanel)
	mux.HandleFunc("/favicon.ico", handleFavicon)
	mux.HandleFunc("/icon.png", handleIconPNG)
	mux.HandleFunc("/api/ping", a.handlePing)
	mux.HandleFunc("/api/state", a.handleState)
	mux.HandleFunc("/api/import", a.handleImport)
	mux.HandleFunc("/api/sources/update", a.handleUpdateSource)
	mux.HandleFunc("/api/sources/delete", a.handleDeleteSource)
	mux.HandleFunc("/api/nodes/delete", a.handleDeleteNode)
	mux.HandleFunc("/api/delay", a.handleDelay)
	mux.HandleFunc("/api/nodes/exits", a.handleMeasureExits)
	mux.HandleFunc("/api/envs/create", a.handleCreateEnvs)
	mux.HandleFunc("/api/envs/update", a.handleUpdateEnv)
	mux.HandleFunc("/api/envs/assign", a.handleAssign)
	mux.HandleFunc("/api/envs/assign-missing", a.handleAssignMissing)
	mux.HandleFunc("/api/envs/open", a.handleOpenEnv)
	mux.HandleFunc("/api/envs/close", a.handleCloseEnv)
	mux.HandleFunc("/api/envs/delete", a.handleDeleteEnv)
	mux.HandleFunc("/api/envs/reset", a.handleResetEnv)
	mux.HandleFunc("/api/backup/export", a.handleBackupExport)
	mux.HandleFunc("/api/backup/import", a.handleBackupImport)
	mux.HandleFunc("/api/quit", a.handleQuit)
	mux.HandleFunc("/api/window/show", a.handleWindowShow)
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": msg})
}

// writeErrCode 带机器可读 code 的错误，面板据此显示一键按钮等。
func writeErrCode(w http.ResponseWriter, msg, code string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": msg, "code": code})
}

// friendlyErrorText 把底层英文错误翻成大白话，绝不把 context canceled
// 这类原文直接甩给用户。认不出的英文长串统一收成一句人话。
func friendlyErrorText(s string) string {
	s = sanitize(s)
	repls := []struct{ from, to string }{
		{"context deadline exceeded", "读取超时（等太久自动停了）"},
		{"context canceled", "读取超时（等太久自动停了）"},
		{"deadline exceeded", "读取超时"},
		{"i/o timeout", "连接超时"},
		{"connection refused", "对方拒绝连接"},
		{"connection reset by peer", "连接被对方断开"},
		{"no such host", "找不到服务器地址"},
		{"network is unreachable", "网络连不上"},
		{"no route to host", "网络连不上"},
		{"tls handshake timeout", "安全连接超时"},
		{"certificate", "安全证书"},
		{"x509", "安全证书"},
		{"unexpected eof", "连接提前断开"},
		{"eof", "连接提前断开"},
		{"permission denied", "没有权限"},
		{"no space left on device", "磁盘空间不够"},
		{"file exists", "文件已存在"},
		{"no such file or directory", "文件不见了"},
	}
	lower := strings.ToLower(s)
	for _, r := range repls {
		if strings.Contains(lower, r.from) {
			// 整句以英文为主时直接换成中文说明，不拼凑。
			return r.to
		}
	}
	return s
}

func readJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<20)).Decode(v)
}

// linkRe 只匹配真正的链接（scheme:// 后跟非分隔字符），
// 不误伤「base64 节点列表…（ss://、vmess://…）」这类说明文字。
var linkRe = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s，。；、）)\]}>"']+`)

// sanitize 去掉错误/警告里可能带出的链接与凭据。
func sanitize(s string) string {
	return linkRe.ReplaceAllString(s, "[链接已隐藏]")
}

func (a *app) handlePanel(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(panelHTML)
}

func handleFavicon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/x-icon")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(iconICO)
}

func handleIconPNG(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(iconPNG)
}

func (a *app) handlePing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"app": "linkgo-browser", "version": AppVersion})
}

// ---- 状态（脱敏视图） ----

type nodeView struct {
	Key         string     `json:"key"`
	Name        string     `json:"name"`
	Protocol    string     `json:"protocol"`
	Server      string     `json:"server"`
	Country     string     `json:"country"`
	SourceID    string     `json:"sourceId"`
	SourceLabel string     `json:"sourceLabel"`
	Supported   bool       `json:"supported"`
	SkipReason  string     `json:"skipReason,omitempty"`
	Delay       *DelayInfo `json:"delay,omitempty"`
	UsedBy      string     `json:"usedBy,omitempty"`
	// 上次实测真出口（只给自己面板看，不进日志）：ExitState
	// ok=测到过（ExitIP/ExitLoc/ExitCountry 有值）、failed=
	// 上次真连没测通、空=未测或记录已过期。
	ExitState   string `json:"exitState,omitempty"`
	ExitIP      string `json:"exitIp,omitempty"`
	ExitLoc     string `json:"exitLoc,omitempty"`
	ExitCountry string `json:"exitCountry,omitempty"`
}

type envView struct {
	Env
	Running     bool   `json:"running"`
	ExitIP      string `json:"exitIp,omitempty"`
	ExitLoc     string `json:"exitLoc,omitempty"`
	ExitCountry string `json:"exitCountry,omitempty"`
	NodeMissing bool   `json:"nodeMissing"`
	// DuplicateExit: 历史数据里两个运行环境同出口 IP 时为 true，
	// 面板醒目提醒（新版打开时已按实测出口去重，不应再发生）。
	DuplicateExit bool `json:"duplicateExit,omitempty"`
	// HasLoginData：环境里有没有登录数据（关着也能看，
	// 见 login.go）。面板据此显示「有登录数据/未登录」。
	HasLoginData bool `json:"hasLoginData"`
}

func (a *app) handleState(w http.ResponseWriter, r *http.Request) {
	// 登录状态标记：先在锁外检测各环境 Cookies（文件 IO
	// 不占锁；带指纹缓存，面板频繁刷新不反复解析）。
	// 检测失败（文件被 Chrome 占用）退回上次已知状态。
	type loginSnap struct {
		id       string
		fallback bool
	}
	a.st.mu.Lock()
	snaps := make([]loginSnap, 0, len(a.st.data.Envs))
	for _, e := range a.st.data.Envs {
		fb := e.LoginDataKnown != nil && *e.LoginDataKnown
		snaps = append(snaps, loginSnap{e.ID, fb})
	}
	a.st.mu.Unlock()
	loginByID := make(map[string]bool, len(snaps))
	for _, s := range snaps {
		loginByID[s.id] = a.login.detect(s.id, filepath.Join(a.st.dir, "profiles", s.id), s.fallback)
	}

	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	nodes := a.st.allNodesLocked()
	used := a.st.usedNodeKeysLocked()
	envNameByID := map[string]string{}
	for _, e := range a.st.data.Envs {
		envNameByID[e.ID] = e.Name
	}
	nodeViews := make([]nodeView, 0, len(nodes))
	nodeKeys := map[string]bool{}
	for _, n := range nodes {
		nodeKeys[n.Key] = true
		nv := nodeView{
			Key: n.Key, Name: n.Node.Name, Protocol: n.Node.Protocol,
			Server: maskServer(n.Node.Server), Country: n.GuessCountry,
			SourceID: n.SourceID, SourceLabel: n.SourceLabel,
			Supported: n.Supported, SkipReason: n.SkipReason,
		}
		if info, ok := a.st.knownNodeExitInfoLocked(n.Key, time.Now()); ok {
			nv.ExitState = info.State
			nv.ExitIP = info.IP
			nv.ExitLoc = info.Loc
			nv.ExitCountry = countryNameOfLoc(info.Loc)
		}
		if d, ok := a.st.data.Delays[n.Key]; ok {
			dd := d
			nv.Delay = &dd
		}
		if envID, ok := used[n.Key]; ok {
			nv.UsedBy = envNameByID[envID]
		}
		nodeViews = append(nodeViews, nv)
	}
	type sourceView struct {
		ID             string `json:"id"`
		Label          string `json:"label"`
		Kind           string `json:"kind"`
		NodeCount      int    `json:"nodeCount"`
		SupportedCount int    `json:"supportedCount"`
		// CanUpdate 只暴露能不能一键更新（本机存了订阅链接），
		// 链接本身绝不出现在状态接口里。
		CanUpdate bool `json:"canUpdate"`
	}
	sources := make([]sourceView, 0, len(a.st.data.Sources))
	for _, src := range a.st.data.Sources {
		sv := sourceView{ID: src.ID, Label: configimport.SourceLabel(src.Profile), Kind: configimport.SourceKind(src.Profile),
			CanUpdate: configimport.SourceKind(src.Profile) == "subscription" && strings.TrimSpace(src.SubscriptionURL) != ""}
		if src.Profile != nil {
			sv.NodeCount = len(src.Profile.Nodes)
		}
		for _, n := range nodes {
			if n.SourceID == src.ID && n.Supported {
				sv.SupportedCount++
			}
		}
		sources = append(sources, sv)
	}
	exitCounts := map[string]int{}
	for _, run := range a.st.running {
		if run.ExitIP != "" {
			exitCounts[run.ExitIP]++
		}
	}
	envViews := make([]envView, 0, len(a.st.data.Envs))
	loginChanged := false
	for i := range a.st.data.Envs {
		e := a.st.data.Envs[i]
		ev := envView{Env: e}
		// 节点身份（服务器/端口）只存本机供对回，状态接口不暴露
		// 完整服务器地址（与节点列表 maskServer 同一口径）。
		ev.NodeProtocol, ev.NodeServer, ev.NodePort = "", "", 0
		// 登录标记只暴露算好的布尔，上次已知状态原字段不外露。
		ev.LoginDataKnown = nil
		ev.HasLoginData = loginByID[e.ID]
		if e.LoginDataKnown == nil || *e.LoginDataKnown != ev.HasLoginData {
			v := ev.HasLoginData
			a.st.data.Envs[i].LoginDataKnown = &v
			loginChanged = true
		}
		if run, ok := a.st.running[e.ID]; ok {
			ev.Running = true
			ev.ExitIP = run.ExitIP
			ev.ExitLoc = run.ExitLoc
			ev.ExitCountry = countryNameOfLoc(run.ExitLoc)
			ev.DuplicateExit = run.ExitIP != "" && exitCounts[run.ExitIP] > 1
		}
		if !e.Direct && (e.NodeKey == "" || !nodeKeys[e.NodeKey]) {
			ev.NodeMissing = true
		}
		envViews = append(envViews, ev)
	}
	if loginChanged {
		_ = a.st.saveLocked() // 存上次已知登录状态，失败不影响面板
	}
	browserPath, browserName := findBrowser()
	writeJSON(w, map[string]any{
		"version":     AppVersion,
		"browser":     map[string]any{"found": browserPath != "", "name": browserName},
		"openCount":   len(a.st.running),
		"sources":     sources,
		"nodes":       nodeViews,
		"envs":        envViews,
		"dataDirHint": "数据只存在这台电脑上",
	})
}

// ---- 导入 ----

func (a *app) handleImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Content string `json:"content"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, "导入内容读不出来，请重新粘贴")
		return
	}
	content := strings.TrimSpace(req.Content)
	if content == "" {
		writeErr(w, "先把订阅链接或节点链接粘贴进来")
		return
	}
	isSub := isSubscriptionURL(content)
	// 同一条订阅重复导入：先认出来。拉取失败时明确告诉用户旧节点
	// 还在、不用重复导入；成功则算刷新，不新增一条。
	alreadyImported := false
	if isSub {
		masked := maskedSourceURL(content)
		a.st.mu.Lock()
		for _, src := range a.st.data.Sources {
			if src.Profile != nil && src.Profile.SourceURL == masked {
				alreadyImported = true
				break
			}
		}
		a.st.mu.Unlock()
	}
	var profile *configimport.Profile
	var err error
	if isSub {
		ctx, cancel := context.WithTimeout(r.Context(), 105*time.Second) // 抓取总预算 90s + 解析/保存余量
		defer cancel()
		profile, err = configimport.FetchSubscription(ctx, content)
		if err != nil {
			msg := "订阅拉取失败：" + friendlyErrorText(err.Error()) + "。检查链接对不对、网络通不通，再试一次"
			if alreadyImported {
				msg = "这条订阅之前已经导入过了，旧节点还在，不用重复导入。这次刷新没成功（" +
					friendlyErrorText(err.Error()) + "），不影响已导入的节点"
				writeErrCode(w, msg, "already_imported")
				return
			}
			writeErr(w, msg)
			return
		}
	} else {
		profile, err = configimport.ParseContent("", []byte(content))
		if err != nil {
			writeErr(w, friendlyErrorText(err.Error()))
			return
		}
	}
	sanitizeProfileForStore(profile)
	// 订阅链接原文只存本机 data 文件供「更新节点」用，不进日志/
	// 状态接口/备份；手动粘贴导入不存链接。
	subURL := ""
	if isSub {
		subURL = content
	}
	a.st.mu.Lock()
	a.st.data.Sources = configimport.UpsertSource(a.st.data.Sources, profile, subURL, newID)
	// 订阅删掉后重新导入来源 ID 会变：把「节点没了」的环境
	// 自动对回同一个节点，不用逐个手动重新分配。
	envsBefore := append([]Env(nil), a.st.data.Envs...)
	rebound := a.st.rebindMissingEnvsLocked()
	// 对不回原节点的（新一批节点名全变了）直接批量补分，
	// 优先同国家，不用用户再逐个点自动换。
	assigned := a.st.assignMissingEnvsLocked()
	saveErr := a.st.saveLocked()
	if saveErr != nil {
		a.st.data.Envs = envsBefore // 保存失败就还原环境绑定
	}
	supported, untested := a.supportedAndUntestedLocked()
	a.st.mu.Unlock()
	if saveErr != nil {
		writeErr(w, "保存失败，请检查磁盘空间后重试")
		return
	}
	autoDelay := a.startAutoDelay(untested)
	warnings := make([]string, 0, len(profile.Warnings))
	for _, wn := range profile.Warnings {
		warnings = append(warnings, friendlyErrorText(wn))
	}
	logLine(a.st.dir, fmt.Sprintf("导入一份配置，节点 %d 个（刷新=%v）", len(profile.Nodes), alreadyImported))
	writeJSON(w, map[string]any{
		"ok": true, "nodeCount": len(profile.Nodes),
		"totalSupported": supported, "warnings": warnings,
		"refreshed": alreadyImported, "autoDelay": autoDelay,
		"reboundEnvs": rebound, "assignedEnvs": len(assigned.Assigned),
		"assigned": assigned.Assigned, "assignRemaining": assigned.Remaining,
	})
}

// supportedAndUntestedLocked 数全部可用节点，并挑出还没测过延迟
// 的可用节点（UDP 协议跳过）。调用方须持有 a.st.mu。
func (a *app) supportedAndUntestedLocked() (int, []nodeEntry) {
	supported := 0
	var untested []nodeEntry
	for _, n := range a.st.allNodesLocked() {
		if n.Supported {
			supported++
			if _, ok := a.st.data.Delays[n.Key]; !ok && !isUDPProtocol(n.Node.Protocol) {
				untested = append(untested, n)
			}
		}
	}
	return supported, untested
}

// startAutoDelay 导入/更新后后台自动测一遍新节点延迟（不卡界面），
// 建环境/自动换节点时就能优先分到测通的节点，避开死节点。
func (a *app) startAutoDelay(untested []nodeEntry) bool {
	if len(untested) == 0 || a.autoDelayOff {
		return false
	}
	if len(untested) > 300 {
		untested = untested[:300]
	}
	go a.measureAndStoreDelays(untested)
	return true
}

// handleUpdateSource 一键更新一条订阅的节点：用本机保存的订阅
// 链接重新拉取，成功才替换这条的节点（保留来源 ID 与链接，
// 不新增一条）；失败保留旧节点不动。更新不删环境、不动登录
// 状态；环境分到的旧节点更新后没了先自动对回同一个节点，
// 对不上的状态接口会标 NodeMissing，
// 打开时走现有的自动换节点路径，不会裸连或直连兜底。
// 订阅链接绝不出现在响应、日志和错误文案里。
func (a *app) handleUpdateSource(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, "请求不对")
		return
	}
	a.st.mu.Lock()
	var subURL, kind string
	found := false
	for _, src := range a.st.data.Sources {
		if src.ID == req.ID {
			found = true
			kind = configimport.SourceKind(src.Profile)
			subURL = strings.TrimSpace(src.SubscriptionURL)
			break
		}
	}
	a.st.mu.Unlock()
	if !found {
		writeErr(w, "这条订阅已经不在了")
		return
	}
	if kind != "subscription" {
		writeErrCode(w, "这条是手动粘贴导入的，没有订阅链接，不能一键更新。要更新就把新节点粘贴到下面导入框，再点一次「导入」。", "manual_source")
		return
	}
	if subURL == "" {
		// 旧版导入的订阅没存链接：让用户把同一条链接在导入框
		// 再导入一次，那次导入会把链接存到本机，以后就能一键更新。
		writeErrCode(w, "这条订阅是旧版导入的，这台电脑里还没存它的链接。把同一条订阅链接粘贴到下面导入框、再导入一次，以后就能点「更新节点」一键更新了。旧节点还在，不受影响。", "need_reimport")
		return
	}
	// 防重复点击：同一条订阅同时只允许一个更新在跑。
	a.updatingMu.Lock()
	if a.updatingSources == nil {
		a.updatingSources = map[string]bool{}
	}
	if a.updatingSources[req.ID] {
		a.updatingMu.Unlock()
		writeErrCode(w, "这条订阅正在更新，等一下就好，不用重复点。", "updating")
		return
	}
	a.updatingSources[req.ID] = true
	a.updatingMu.Unlock()
	defer func() {
		a.updatingMu.Lock()
		delete(a.updatingSources, req.ID)
		a.updatingMu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(r.Context(), 105*time.Second) // 抓取总预算 90s + 解析/保存余量
	defer cancel()
	profile, err := configimport.FetchSubscription(ctx, subURL)
	if err != nil {
		writeErrCode(w, "更新失败："+friendlyErrorText(err.Error())+"。旧节点还在，可以照常用，过一会儿再点「更新节点」试试。", "update_failed")
		return
	}
	sanitizeProfileForStore(profile)
	a.st.mu.Lock()
	idx := -1
	for i, src := range a.st.data.Sources {
		if src.ID == req.ID {
			idx = i
			break
		}
	}
	if idx < 0 {
		// 更新期间这条被删掉了：不把已删的订阅复活。
		a.st.mu.Unlock()
		writeErr(w, "这条订阅已经删掉了，更新结果没有保存。")
		return
	}
	oldProfile := a.st.data.Sources[idx].Profile
	// 清掉更新后消失的旧节点的延迟/出口缓存，免得以后同名节点
	// 误用旧记录；还在的节点记录保留。
	newKeys := map[string]bool{}
	for _, n := range profile.Nodes {
		newKeys[nodeKey(req.ID, n)] = true
	}
	if oldProfile != nil {
		for _, n := range oldProfile.Nodes {
			k := nodeKey(req.ID, n)
			if !newKeys[k] {
				delete(a.st.data.Delays, k)
				delete(a.st.data.NodeExits, k)
			}
		}
	}
	a.st.data.Sources[idx].Profile = profile
	a.st.data.Sources[idx].SubscriptionURL = subURL
	// 更新后节点身份没变的环境自动对回（来源 ID 不变时本就对得上，
	// 这里兜住旧版环境补记身份等情形）；对不上的保留 NodeMissing，
	// 打开时走自动换节点，不用逐个手动重新分配。
	envsBefore := append([]Env(nil), a.st.data.Envs...)
	rebound := a.st.rebindMissingEnvsLocked()
	// 更新后旧节点没了又对不回的，直接批量补分新节点
	// （优先同国家），不用逐个环境点自动换。
	assigned := a.st.assignMissingEnvsLocked()
	saveErr := a.st.saveLocked()
	if saveErr != nil {
		a.st.data.Sources[idx].Profile = oldProfile // 保存失败就还原旧节点
		a.st.data.Envs = envsBefore
		a.st.mu.Unlock()
		writeErr(w, "更新没保存上：保存失败，请检查磁盘空间后重试。旧节点还在，可以照常用。")
		return
	}
	supportedHere := 0
	for _, n := range a.st.allNodesLocked() {
		if n.SourceID == req.ID && n.Supported {
			supportedHere++
		}
	}
	totalSupported, untested := a.supportedAndUntestedLocked()
	a.st.mu.Unlock()
	autoDelay := a.startAutoDelay(untested)
	warnings := make([]string, 0, len(profile.Warnings))
	for _, wn := range profile.Warnings {
		warnings = append(warnings, friendlyErrorText(wn))
	}
	logLine(a.st.dir, fmt.Sprintf("更新一条订阅，节点 %d 个", len(profile.Nodes)))
	writeJSON(w, map[string]any{
		"ok": true, "updated": true, "nodeCount": len(profile.Nodes),
		"supportedCount": supportedHere, "totalSupported": totalSupported,
		"warnings": warnings, "autoDelay": autoDelay, "reboundEnvs": rebound,
		"assignedEnvs": len(assigned.Assigned), "assigned": assigned.Assigned,
		"assignRemaining": assigned.Remaining,
	})
}

// isSubscriptionURL 判断单行 http(s) 链接是不是订阅（带路径/参数），
// 而不是 http 代理节点（http://user:pass@host:port#名字）。
func isSubscriptionURL(s string) bool {
	if strings.Contains(s, "\n") || strings.Contains(s, " ") {
		return false
	}
	lower := strings.ToLower(s)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	rest := s[strings.Index(s, "://")+3:]
	if strings.Contains(rest, "@") {
		return false // 带账号密码的是代理节点
	}
	// 有查询参数，或路径不只是 "/"，按订阅处理。
	if strings.Contains(rest, "?") {
		return true
	}
	if i := strings.Index(rest, "/"); i >= 0 && len(rest[i:]) > 1 {
		return true
	}
	return false
}

func (a *app) handleDeleteSource(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, "请求不对")
		return
	}
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	for _, src := range a.st.data.Sources {
		if src.ID == req.ID && src.Profile != nil {
			for _, n := range src.Profile.Nodes {
				delete(a.st.data.NodeExits, nodeKey(src.ID, n))
				delete(a.st.data.Delays, nodeKey(src.ID, n))
			}
		}
	}
	found := false
	kept := a.st.data.Sources[:0]
	for _, s := range a.st.data.Sources {
		if s.ID == req.ID {
			found = true
			continue
		}
		kept = append(kept, s)
	}
	a.st.data.Sources = kept
	if !found {
		writeErr(w, "这条订阅已经不在了")
		return
	}
	if err := a.st.saveLocked(); err != nil {
		writeErr(w, "保存失败，请检查磁盘空间后重试")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (a *app) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key string `json:"key"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, "请求不对")
		return
	}
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	for si := range a.st.data.Sources {
		src := &a.st.data.Sources[si]
		if src.Profile == nil {
			continue
		}
		for ni, n := range src.Profile.Nodes {
			if nodeKey(src.ID, n) == req.Key {
				src.Profile.Nodes = append(src.Profile.Nodes[:ni], src.Profile.Nodes[ni+1:]...)
				delete(a.st.data.Delays, req.Key)
				delete(a.st.data.NodeExits, req.Key)
				if err := a.st.saveLocked(); err != nil {
					writeErr(w, "保存失败，请检查磁盘空间后重试")
					return
				}
				writeJSON(w, map[string]any{"ok": true})
				return
			}
		}
	}
	writeErr(w, "这个节点已经不在了")
}

// ---- 延迟 ----

// isUDPProtocol 判断节点是不是 UDP 协议。TCP 拨号测延迟对这类节点
// 没意义（测出来连不上不代表不能用），自动/手动测延迟都跳过，
// 免得把能用的 hy2/tuic 节点误判成死节点排到最后。
func isUDPProtocol(proto string) bool {
	switch strings.ToLower(proto) {
	case "hysteria", "hysteria2", "hy2", "tuic":
		return true
	}
	return false
}

// measureDelays 并发 TCP 拨号测一批节点延迟。
func measureDelays(ctx context.Context, targets []nodeEntry) map[string]DelayInfo {
	results := make(map[string]DelayInfo, len(targets))
	var mu sync.Mutex
	sem := make(chan struct{}, 20)
	var wg sync.WaitGroup
	dialer := net.Dialer{Timeout: 3 * time.Second}
	for _, t := range targets {
		wg.Add(1)
		go func(t nodeEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			addr := net.JoinHostPort(t.Node.Server, strconv.Itoa(t.Node.Port))
			start := time.Now()
			conn, err := dialer.DialContext(ctx, "tcp", addr)
			res := DelayInfo{State: "failed", At: time.Now().Format(time.RFC3339)}
			if err == nil {
				_ = conn.Close()
				res.State = "ok"
				res.MS = int(time.Since(start).Milliseconds())
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				res.State = "timeout"
			}
			mu.Lock()
			results[t.Key] = res
			mu.Unlock()
		}(t)
	}
	wg.Wait()
	return results
}

// measureAndStoreDelays 后台测延迟并落盘（导入后自动调用）。
func (a *app) measureAndStoreDelays(targets []nodeEntry) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	results := measureDelays(ctx, targets)
	a.st.mu.Lock()
	for k, v := range results {
		a.st.data.Delays[k] = v
	}
	_ = a.st.saveLocked()
	a.st.mu.Unlock()
}

func (a *app) handleDelay(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SourceID string `json:"sourceId"`
	}
	_ = readJSON(r, &req)
	a.st.mu.Lock()
	nodes := a.st.allNodesLocked()
	a.st.mu.Unlock()
	var targets []nodeEntry
	udpSkipped := 0
	for _, n := range nodes {
		if n.Supported && (req.SourceID == "" || n.SourceID == req.SourceID) {
			if isUDPProtocol(n.Node.Protocol) {
				udpSkipped++
				continue
			}
			targets = append(targets, n)
		}
	}
	if len(targets) == 0 {
		if udpSkipped > 0 {
			writeErr(w, "这些节点是 hy2/tuic 这类 UDP 节点，测延迟测不准，打开环境时会自动真测")
			return
		}
		writeErr(w, "还没有可用节点，先导入订阅或节点再测延迟")
		return
	}
	results := measureDelays(r.Context(), targets)
	a.st.mu.Lock()
	for k, v := range results {
		a.st.data.Delays[k] = v
	}
	_ = a.st.saveLocked()
	a.st.mu.Unlock()
	ok := 0
	for _, v := range results {
		if v.State == "ok" {
			ok++
		}
	}
	writeJSON(w, map[string]any{"ok": true, "tested": len(results), "reachable": ok, "udpSkipped": udpSkipped})
}

// handleMeasureExits 真连每个可用节点测真出口（面板「测全部
// 节点出口」按钮）：逐个起独立端口的临时代理、经代理测到
// 出口 IP 才算通，测完立刻杀进程删临时配置，结果存 NodeExits
// 供节点列表显示与分配去重/同国家优先。hy2/tuic 等 UDP 节点
// 也真测（这正是真测的意义，测延迟跳过的它们在这里能测）。
// 并发克制（默认同时 4 个），单节点默认 8s，整批默认 180s
// 上限，超时的剩余节点不测、如实报还剩几个。正开着的环境
// 不受影响：它绑的节点直接用运行中的实测出口记账，不另起
// 进程碰它。重复点击后端拦下。
func (a *app) handleMeasureExits(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SourceID string `json:"sourceId"`
	}
	_ = readJSON(r, &req)
	a.exitTestMu.Lock()
	if a.exitTesting {
		a.exitTestMu.Unlock()
		writeErrCode(w, "正在测全部节点出口，稍等测完再点", "exit_testing")
		return
	}
	a.exitTesting = true
	a.exitTestMu.Unlock()
	defer func() {
		a.exitTestMu.Lock()
		a.exitTesting = false
		a.exitTestMu.Unlock()
	}()

	a.st.mu.Lock()
	nodes := a.st.allNodesLocked()
	used := a.st.usedNodeKeysLocked()
	runningExitByKey := map[string]NodeExitInfo{}
	for _, n := range nodes {
		envID, taken := used[n.Key]
		if !taken {
			continue
		}
		if run, ok := a.st.running[envID]; ok && run.ExitIP != "" {
			runningExitByKey[n.Key] = NodeExitInfo{
				State: "ok", IP: run.ExitIP, Loc: run.ExitLoc,
				At: time.Now().Format(time.RFC3339),
			}
		}
	}
	a.st.mu.Unlock()

	var targets []nodeEntry
	for _, n := range nodes {
		if n.Supported && (req.SourceID == "" || n.SourceID == req.SourceID) {
			targets = append(targets, n)
		}
	}
	if len(targets) == 0 {
		writeErr(w, "还没有可用节点，先导入订阅或节点再测出口")
		return
	}
	enginePath := ""
	if a.startProxyFn == nil {
		var err error
		enginePath, err = ensureEngine(a.st.dir)
		if err != nil {
			writeErr(w, friendlyErrorText(err.Error()))
			return
		}
	}
	concurrency := a.exitTestConcurrency
	if concurrency <= 0 {
		concurrency = 4
	}
	perNode := a.exitTestTimeout
	if perNode <= 0 {
		perNode = 8 * time.Second
	}
	total := a.exitTestTotalTimeout
	if total <= 0 {
		total = 180 * time.Second
	}
	deadline := time.Now().Add(total)

	var mu sync.Mutex
	tested, reachable, remaining := 0, 0, 0
	record := func(key string, info NodeExitInfo) {
		a.st.mu.Lock()
		if a.st.data.NodeExits == nil {
			a.st.data.NodeExits = map[string]NodeExitInfo{}
		}
		a.st.data.NodeExits[key] = info
		_ = a.st.saveLocked() // 测一个存一个，面板定时刷新能看到进度
		a.st.mu.Unlock()
		mu.Lock()
		tested++
		if info.State == "ok" {
			reachable++
		}
		mu.Unlock()
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for _, t := range targets {
		if info, ok := runningExitByKey[t.Key]; ok {
			record(t.Key, info) // 正开着：用运行中的真出口，不另起进程
			continue
		}
		wg.Add(1)
		go func(t nodeEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if time.Now().After(deadline) {
				mu.Lock()
				remaining++
				mu.Unlock()
				return
			}
			cmd, _, cfgPath, exitIP, exitLoc, err := a.tryStartProxy(enginePath, t.Node, perNode)
			if err == nil && exitIP != "" {
				discardProxy(cmd, cfgPath) // 测完立刻清理，不留进程/临时配置
				record(t.Key, NodeExitInfo{
					State: "ok", IP: exitIP, Loc: exitLoc,
					At: time.Now().Format(time.RFC3339),
				})
				return
			}
			discardProxy(cmd, cfgPath)
			record(t.Key, NodeExitInfo{
				State: "failed", At: time.Now().Format(time.RFC3339),
			})
		}(t)
	}
	wg.Wait()
	logLine(a.st.dir, fmt.Sprintf("测全部节点出口：测了 %d 个，通了 %d 个，还剩 %d 个没测", tested, reachable, remaining))
	writeJSON(w, map[string]any{
		"ok": true, "tested": tested, "reachable": reachable,
		"failed": tested - reachable, "remaining": remaining,
	})
}

// ---- 环境 ----

func (a *app) handleCreateEnvs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Count  int    `json:"count"`
		Group  string `json:"group"`
		Direct bool   `json:"direct"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, "请求不对")
		return
	}
	if req.Count < 1 || req.Count > 200 {
		writeErr(w, "一次建 1 到 200 个环境，填个合适的数")
		return
	}
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	var chosen []nodeEntry
	if !req.Direct {
		used := a.st.usedNodeKeysLocked()
		var free []nodeEntry
		for _, n := range a.st.allNodesLocked() {
			if n.Supported {
				if _, taken := used[n.Key]; !taken {
					free = append(free, n)
				}
			}
		}
		now := time.Now()
		sortNodesForAssignAt(free, a.st.data.Delays, a.st.failedNodes, now)
		if len(free) < req.Count {
			writeErr(w, fmt.Sprintf("节点不够分：你想建 %d 个环境，但没被占用的可用节点只有 %d 个。每个环境必须用不同节点，不能共用。请先导入更多节点，或把数量改成 %d 个以内",
				req.Count, len(free), len(free)))
			return
		}
		// 不同节点可能落到同一出口 IP：分配时避开已知出口与已有
		// 环境相同、以及同入口（server+port）的节点；实在不够时
		// 放宽补齐（打开时还会按实测出口自动换，不会开成同 IP）。
		chosenExits := a.st.boundExitIPsLocked("", now)
		chosenEndpoints := map[string]bool{}
		byKey := map[string]nodeEntry{}
		for _, n := range a.st.allNodesLocked() {
			byKey[n.Key] = n
		}
		for _, e := range a.st.data.Envs {
			if n, ok := byKey[e.NodeKey]; ok && !e.Direct {
				chosenEndpoints[nodeEndpointKey(n.Node)] = true
			}
		}
		var deferred []nodeEntry
		for _, n := range free {
			if len(chosen) >= req.Count {
				break
			}
			knownExit := a.st.knownNodeExitLocked(n.Key, now)
			if (knownExit != "" && chosenExits[knownExit]) || chosenEndpoints[nodeEndpointKey(n.Node)] {
				deferred = append(deferred, n)
				continue
			}
			chosen = append(chosen, n)
			chosenEndpoints[nodeEndpointKey(n.Node)] = true
			if knownExit != "" {
				chosenExits[knownExit] = true
			}
		}
		for _, n := range deferred {
			if len(chosen) >= req.Count {
				break
			}
			chosen = append(chosen, n)
		}
	}
	nowText := time.Now().Format("2006-01-02 15:04")
	// 环境号先补空号（删掉环境 3 后新建先用 3），没有空号再往后排。
	nums := a.st.allocateEnvNumsLocked(req.Count)
	for i := 0; i < req.Count; i++ {
		env := Env{
			ID:        newID(),
			Num:       nums[i],
			Name:      fmt.Sprintf("环境 %d", nums[i]),
			Group:     strings.TrimSpace(req.Group),
			Direct:    req.Direct,
			CreatedAt: nowText,
		}
		if req.Direct {
			env.Fingerprint = newFingerprint("中国")
			env.Country = ""
		} else {
			n := chosen[i]
			env.bindNode(n)
			env.Country = n.Country
			env.Fingerprint = newFingerprint(n.Country)
		}
		a.st.data.Envs = append(a.st.data.Envs, env)
	}
	a.st.sortEnvsByNumLocked()
	a.st.syncNextNumLocked()
	if err := a.st.saveLocked(); err != nil {
		writeErr(w, "保存失败，请检查磁盘空间后重试")
		return
	}
	logLine(a.st.dir, fmt.Sprintf("新建环境 %d 个（直连=%v）", req.Count, req.Direct))
	writeJSON(w, map[string]any{"ok": true, "created": req.Count})
}

func (a *app) findEnvLocked(id string) *Env {
	for i := range a.st.data.Envs {
		if a.st.data.Envs[i].ID == id {
			return &a.st.data.Envs[i]
		}
	}
	return nil
}

func (a *app) handleUpdateEnv(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID, Name, Group, Note string
	}
	// json 字段名小写匹配靠 encoding/json 大小写不敏感。
	if err := readJSON(r, &req); err != nil {
		writeErr(w, "请求不对")
		return
	}
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	env := a.findEnvLocked(req.ID)
	if env == nil {
		writeErr(w, "这个环境已经不在了")
		return
	}
	if strings.TrimSpace(req.Name) != "" {
		env.Name = strings.TrimSpace(req.Name)
	}
	env.Group = strings.TrimSpace(req.Group)
	env.Note = strings.TrimSpace(req.Note)
	if err := a.st.saveLocked(); err != nil {
		writeErr(w, "保存失败，请检查磁盘空间后重试")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// handleAssignMissing 给所有「节点没了」的环境一次批量分配
// 节点（只绑节点、不打开窗口）：优先分原来国家的、延迟测通
// 的节点，绝不共用、绝不直连兜底；节点不够时分到哪算哪并
// 报还剩几个。tai 的节点已导入好时，打开面板点一次按钮就
// 全分好，不用逐个环境点「自动换可用节点」。
func (a *app) handleAssignMissing(w http.ResponseWriter, r *http.Request) {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	envsBefore := append([]Env(nil), a.st.data.Envs...)
	res := a.st.assignMissingEnvsLocked()
	if len(res.Assigned) > 0 {
		if err := a.st.saveLocked(); err != nil {
			a.st.data.Envs = envsBefore
			writeErr(w, "分配没保存上：保存失败，请检查磁盘空间后重试。环境还是原样，没被改动。")
			return
		}
		logLine(a.st.dir, fmt.Sprintf("批量分配节点：分好 %d 个环境，还剩 %d 个没分到", len(res.Assigned), res.Remaining))
	}
	writeJSON(w, map[string]any{
		"ok": true, "assignedEnvs": len(res.Assigned),
		"assigned": res.Assigned, "assignRemaining": res.Remaining,
	})
}

func (a *app) handleAssign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      string `json:"id"`
		NodeKey string `json:"nodeKey"`
		Direct  bool   `json:"direct"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, "请求不对")
		return
	}
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	if _, running := a.st.running[req.ID]; running {
		writeErr(w, "这个环境正开着，先关闭再换节点")
		return
	}
	env := a.findEnvLocked(req.ID)
	if env == nil {
		writeErr(w, "这个环境已经不在了")
		return
	}
	if req.Direct {
		env.Direct = true
		env.unbindNode()
		env.Country = ""
	} else {
		used := a.st.usedNodeKeysLocked()
		if otherID, taken := used[req.NodeKey]; taken && otherID != req.ID {
			writeErr(w, "这个节点已经被别的环境用了，每个环境要用不同节点，换一个没被占用的")
			return
		}
		var found *nodeEntry
		for _, n := range a.st.allNodesLocked() {
			if n.Key == req.NodeKey {
				nn := n
				found = &nn
				break
			}
		}
		if found == nil || !found.Supported {
			writeErr(w, "这个节点不存在或不支持，换一个")
			return
		}
		env.Direct = false
		env.bindNode(*found)
		// 国家变了就同步语言/时区，其余指纹保持不变。
		// 已成功打开过的环境不改语言/时区，免得登录状态对不上。
		if found.Country != env.Country {
			env.Country = found.Country
			if !env.OpenedOnce {
				applyLocaleToFingerprint(&env.Fingerprint, found.Country)
			}
		}
	}
	if err := a.st.saveLocked(); err != nil {
		writeErr(w, "保存失败，请检查磁盘空间后重试")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// launchEnv 打开浏览器窗口并登记运行状态。run 里已带好代理进程
// （直连环境为空）。浏览器关掉后自动停掉它的代理进程。
func (a *app) launchEnv(w http.ResponseWriter, env Env, browserPath string, run *runningEnv, notice string, swapped bool, attempts int) {
	profileDir := filepath.Join(a.st.dir, "profiles", env.ID)
	extDir := filepath.Join(a.st.dir, "extensions", env.ID)
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		discardProxy(run.SingBox, run.CfgPath)
		writeErr(w, "环境目录建不了，请检查磁盘空间后重试")
		return
	}
	if err := writeFingerprintExtension(extDir, env.Fingerprint); err != nil {
		discardProxy(run.SingBox, run.CfgPath)
		writeErr(w, "指纹文件写不了，请检查磁盘空间后重试")
		return
	}
	startURL, err := writeStartPage(profileDir, env, run.ExitIP, run.ExitLoc)
	if err != nil {
		startURL = "" // 起始页写不了就开空白页，不挡打开环境
	}
	bcmd, err := a.launchBrowser(browserPath, browserArgs(env, profileDir, extDir, run.Port, startURL))
	if err != nil {
		discardProxy(run.SingBox, run.CfgPath)
		writeErr(w, "浏览器打开失败，关掉软件重新打开再试")
		return
	}
	run.Browser = bcmd
	a.st.mu.Lock()
	a.st.running[env.ID] = run
	openCount := len(a.st.running)
	a.st.mu.Unlock()
	logLine(a.st.dir, fmt.Sprintf("打开环境 %s（直连=%v，自动换节点=%v，试了%d个）", env.Name, env.Direct, swapped, attempts))
	go func() {
		_ = bcmd.Wait()
		a.st.mu.Lock()
		if a.st.running[env.ID] == run {
			delete(a.st.running, env.ID)
		}
		a.st.mu.Unlock()
		killTree(run.SingBox)
		if run.SingBox != nil {
			_ = run.SingBox.Wait()
		}
		if run.CfgPath != "" {
			_ = os.Remove(run.CfgPath)
		}
	}()
	writeJSON(w, map[string]any{
		"ok": true, "exitIp": run.ExitIP, "exitLoc": run.ExitLoc,
		"exitCountry": countryNameOfLoc(run.ExitLoc),
		"openCount":   openCount, "direct": env.Direct,
		"swapped": swapped, "attempts": attempts, "notice": notice,
	})
}

// discardProxy 杀掉一次试用/失败的代理进程并删临时配置，不留残留。
func discardProxy(cmd *exec.Cmd, cfgPath string) {
	killTree(cmd)
	if cmd != nil {
		_ = cmd.Wait()
	}
	if cfgPath != "" {
		_ = os.Remove(cfgPath)
	}
}

func (a *app) handleOpenEnv(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID       string `json:"id"`
		AutoSwap bool   `json:"autoSwap"` // 用户点了一键「自动换一个可用节点」
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, "请求不对")
		return
	}
	a.st.mu.Lock()
	envPtr := a.findEnvLocked(req.ID)
	if envPtr == nil {
		a.st.mu.Unlock()
		writeErr(w, "这个环境已经不在了")
		return
	}
	env := *envPtr
	if _, running := a.st.running[env.ID]; running {
		a.st.mu.Unlock()
		writeErr(w, "这个环境已经打开了，看任务栏里的浏览器窗口")
		return
	}
	if a.st.opening[env.ID] {
		a.st.mu.Unlock()
		writeErr(w, "这个环境正在打开中，稍等一下，别重复点")
		return
	}
	a.st.opening[env.ID] = true
	nodes := a.st.allNodesLocked()
	used := a.st.usedNodeKeysLocked()
	delays := make(map[string]DelayInfo, len(a.st.data.Delays))
	for k, v := range a.st.data.Delays {
		delays[k] = v
	}
	failed := make(map[string]time.Time, len(a.st.failedNodes))
	for k, v := range a.st.failedNodes {
		failed[k] = v
	}
	knownExitByKey := map[string]string{}
	for _, n := range nodes {
		if ip := a.st.knownNodeExitLocked(n.Key, time.Now()); ip != "" {
			knownExitByKey[n.Key] = ip
		}
	}
	runningExits := a.st.runningExitIPsLocked(env.ID)
	a.st.mu.Unlock()
	defer func() {
		a.st.mu.Lock()
		delete(a.st.opening, env.ID)
		a.st.mu.Unlock()
	}()

	if env.Direct {
		browserPath, _ := a.browser()
		if browserPath == "" {
			writeErr(w, "没找到 Chrome 或 Edge 浏览器。先装一个 Chrome 或 Edge，再回来打开环境")
			return
		}
		run := &runningEnv{EnvID: env.ID, StartedAt: time.Now()}
		a.launchEnv(w, env, browserPath, run, "直连环境已打开（用的是本机 IP）。", false, 0)
		return
	}

	// 候选节点：先试环境自己绑的；允许自动换时，再从没被占用的
	// 节点里按优先级补上。不同节点可能经订阅商中转落到同一出口
	// IP，所以还要按实测出口去重：
	//   - 已知出口（缓存）与已运行环境相同的节点先避开不试，
	//     候选不足时才放宽重试（出口可能已变，以实测为准）；
	//   - 同入口（server+port）只优先试一个，其余排到最后放宽；
	//   - 测得出口与已运行/正在打开环境相同时，杀掉这次代理
	//     继续换下一个，绝不开成两个环境同 IP。
	// 绝不共用别的环境的节点，绝不直连兜底。
	canAutoSwap := !env.OpenedOnce || req.AutoSwap
	var current *nodeEntry
	var free []nodeEntry
	for _, n := range nodes {
		if !n.Supported {
			continue
		}
		if n.Key == env.NodeKey {
			nn := n
			current = &nn
			continue
		}
		if _, taken := used[n.Key]; !taken {
			free = append(free, n)
		}
	}
	sortNodesForAssignAt(free, delays, failed, time.Now())
	knownDupKeys := map[string]bool{}
	for key, ip := range knownExitByKey {
		if runningExits[ip] {
			knownDupKeys[key] = true
		}
	}
	partitionAvoidLast(free, knownDupKeys)
	var primary, deferredKnownDup, deferredSameEndpoint []nodeEntry
	seenEndpoints := map[string]bool{}
	skippedKnownDupCurrent := false
	addCandidate := func(n nodeEntry, isCurrent bool) {
		ep := nodeEndpointKey(n.Node)
		if seenEndpoints[ep] {
			deferredSameEndpoint = append(deferredSameEndpoint, n)
			return
		}
		seenEndpoints[ep] = true
		if canAutoSwap && knownDupKeys[n.Key] {
			deferredKnownDup = append(deferredKnownDup, n)
			if isCurrent {
				skippedKnownDupCurrent = true
			}
			return
		}
		primary = append(primary, n)
	}
	if current != nil {
		addCandidate(*current, true)
	}
	if canAutoSwap {
		for _, n := range free {
			addCandidate(n, false)
		}
	}
	candidates := append(append(primary, deferredKnownDup...), deferredSameEndpoint...)
	if len(candidates) == 0 {
		if env.OpenedOnce && !req.AutoSwap {
			writeErrCode(w, "这个环境的节点已经被删了，已经拦下没有打开（不会用你家 IP 直接打开）。这个环境以前打开过，点「自动换一个可用节点」可以自动换到能通的。", "node_dead_used_env")
			return
		}
		writeErr(w, "这个环境的节点已经被删了，也没有空闲节点可自动重新分配。先导入更多节点，再打开这个环境（不会用你家 IP 直接打开）")
		return
	}

	browserPath, _ := a.browser()
	if browserPath == "" {
		writeErr(w, "没找到 Chrome 或 Edge 浏览器。先装一个 Chrome 或 Edge，再回来打开环境")
		return
	}
	enginePath := ""
	if a.startProxyFn == nil {
		var err error
		enginePath, err = ensureEngine(a.st.dir)
		if err != nil {
			writeErr(w, friendlyErrorText(err.Error()))
			return
		}
	}
	maxAttempts := a.maxOpenAttempts
	if maxAttempts <= 0 {
		maxAttempts = 15
	}
	if !canAutoSwap {
		maxAttempts = 1
	}
	totalTimeout := a.openTotalTimeout
	if totalTimeout <= 0 {
		totalTimeout = 90 * time.Second
	}
	perAttempt := a.perAttemptTimeout
	if perAttempt <= 0 {
		if maxAttempts == 1 {
			perAttempt = 12 * time.Second
		} else {
			perAttempt = 7 * time.Second
		}
	}
	deadline := time.Now().Add(totalTimeout)
	tried, deadCount, dupCount := 0, 0, 0
	// dupServers: 本次已测出出口重复的 server，同 server 其余候选
	// 先跳过（大概率同出口）；全部候选试完仍没成功才放宽试它们，
	// 实测出口判定仍然把关，不会开成同 IP。
	dupServers := map[string]bool{}
	var deferredSameServer []nodeEntry
	queue := candidates
	relaxed := false
	for qi := 0; qi < len(queue); qi++ {
		cand := queue[qi]
		if tried >= maxAttempts || time.Now().After(deadline) {
			break
		}
		serverKey := strings.ToLower(strings.TrimSpace(cand.Node.Server))
		if !relaxed && dupServers[serverKey] {
			deferredSameServer = append(deferredSameServer, cand)
			if qi == len(queue)-1 && len(deferredSameServer) > 0 {
				queue = append(queue, deferredSameServer...)
				deferredSameServer = nil
				relaxed = true
			}
			continue
		}
		// 预订这个节点，防止两个环境同时打开时抢同一个。
		a.st.mu.Lock()
		conflict := false
		if other, taken := a.st.usedNodeKeysLocked()[cand.Key]; taken && other != env.ID {
			conflict = true
		}
		if other, taken := a.st.reserved[cand.Key]; taken && other != env.ID {
			conflict = true
		}
		if !conflict {
			a.st.reserved[cand.Key] = env.ID
		}
		a.st.mu.Unlock()
		if conflict {
			if qi == len(queue)-1 && len(deferredSameServer) > 0 && !relaxed {
				queue = append(queue, deferredSameServer...)
				deferredSameServer = nil
				relaxed = true
			}
			continue
		}
		tried++
		cmd, port, cfgPath, exitIP, exitLoc, err := a.tryStartProxy(enginePath, cand.Node, perAttempt)
		// 测得出口后原子判定+预订：与已运行或正在打开的其他环境
		// 出口相同就拒绝（并发打开也不能抢到同一出口）。
		duplicateExit := false
		a.st.mu.Lock()
		delete(a.st.reserved, cand.Key)
		if err != nil || exitIP == "" {
			a.st.failedNodes[cand.Key] = time.Now()
			if err == nil {
				err = fmt.Errorf("节点没有测到出口 IP")
			}
		} else {
			delete(a.st.failedNodes, cand.Key)
			// 记住实测出口（只存本机），下次分配/打开提前避让。
			if a.st.data.NodeExits == nil {
				a.st.data.NodeExits = map[string]NodeExitInfo{}
			}
			a.st.data.NodeExits[cand.Key] = NodeExitInfo{
				State: "ok", IP: exitIP, Loc: exitLoc, At: time.Now().Format(time.RFC3339),
			}
			_ = a.st.saveLocked()
			if a.st.runningExitIPsLocked(env.ID)[exitIP] {
				duplicateExit = true
			} else {
				a.st.reservedExits[exitIP] = env.ID
			}
		}
		a.st.mu.Unlock()
		if err != nil {
			deadCount++
			// 放宽同 server 候选：主队列试完后补上。
			if qi == len(queue)-1 && len(deferredSameServer) > 0 && !relaxed {
				queue = append(queue, deferredSameServer...)
				deferredSameServer = nil
				relaxed = true
			}
			continue
		}
		if duplicateExit {
			dupCount++
			dupServers[serverKey] = true
			discardProxy(cmd, cfgPath)
			if !canAutoSwap {
				writeErrCode(w, "这个环境节点的出口 IP 和已经打开的环境一样，已经拦下没有打开，免得两个环境用同一个 IP。这个环境以前打开过，没有擅自换节点。点「自动换一个可用节点」，会自动换到出口 IP 不同的节点再打开。", "exit_ip_duplicate_used_env")
				return
			}
			if qi == len(queue)-1 && len(deferredSameServer) > 0 && !relaxed {
				queue = append(queue, deferredSameServer...)
				deferredSameServer = nil
				relaxed = true
			}
			continue
		}
		// 出口不同且测通了：改绑节点（如换过）、记下已打开过与实测出口。
		swapped := cand.Key != env.NodeKey
		openedOnceBefore := env.OpenedOnce
		actualCountry := countryNameOfLoc(exitLoc)
		a.st.mu.Lock()
		if ep := a.findEnvLocked(env.ID); ep != nil {
			if swapped {
				ep.bindNode(cand)
				ep.Country = cand.Country
			} else if ep.NodeProtocol == "" || ep.NodeServer == "" || ep.NodePort == 0 {
				ep.bindNode(cand) // 旧版环境补记节点身份
			}
			if !ep.OpenedOnce && actualCountry != "" {
				applyLocaleToFingerprint(&ep.Fingerprint, actualCountry)
			}
			ep.OpenedOnce = true
			ep.LastExitLoc = exitLoc
			ep.LastExitIP = exitIP
			_ = a.st.saveLocked()
			env = *ep
		}
		a.st.mu.Unlock()

		locText := exitLoc
		if actualCountry != "" {
			locText = actualCountry + " " + exitLoc
		}
		notice := fmt.Sprintf("环境已打开，出口 IP %s（%s），确认走的是节点。", exitIP, locText)
		if swapped && (dupCount > 0 || skippedKnownDupCurrent) {
			notice = "原来的节点出口 IP 和已打开的环境一样，已自动换了一个出口不同的节点。" + notice
		} else if swapped {
			notice = "原来的节点连不通，已自动换了一个能通的节点。" + notice
		}
		if cand.Country != "" && actualCountry != "" && cand.Country != actualCountry {
			notice += fmt.Sprintf("节点名字写的是%s，实际出口在%s，以实际出口为准。", cand.Country, actualCountry)
			if !openedOnceBefore {
				notice += "语言和时区已按实际出口调整。"
			} else {
				notice += "语言和时区保持不变。"
			}
		}
		run := &runningEnv{EnvID: env.ID, StartedAt: time.Now(),
			SingBox: cmd, Port: port, CfgPath: cfgPath, ExitIP: exitIP, ExitLoc: exitLoc}
		a.launchEnv(w, env, browserPath, run, notice, swapped, tried)
		// 打开成功后 running 已登记出口；失败则释放预订。
		a.st.mu.Lock()
		if a.st.reservedExits[exitIP] == env.ID {
			delete(a.st.reservedExits, exitIP)
		}
		a.st.mu.Unlock()
		return
	}
	if !canAutoSwap {
		writeErrCode(w, "这个环境原来的节点连不通，已经拦下没有打开（不会暴露你家 IP）。这个环境以前打开过，为免登录的 IP 突然变了，没有擅自换节点。点「自动换一个可用节点」可以自动换到能通的。", "node_dead_used_env")
		return
	}
	if dupCount > 0 && deadCount == 0 {
		writeErrCode(w, fmt.Sprintf("试了 %d 个节点，能通的出口 IP 都和已打开的环境一样，已经拦下没有打开，免得两个环境用同一个 IP。关掉一个已打开的环境，或导入更多节点再试。", tried), "exit_ip_all_duplicate")
		return
	}
	if dupCount > 0 {
		writeErrCode(w, fmt.Sprintf("试了 %d 个节点：%d 个连不通，%d 个出口 IP 和已打开的环境一样，已经拦下没有打开（不会暴露你家 IP，也不会两个环境用同一个 IP）。稍后再试，或导入更多节点。", tried, deadCount, dupCount), "node_all_dead")
		return
	}
	writeErrCode(w, fmt.Sprintf("试了 %d 个节点都连不通，已经拦下没有打开（不会暴露你家 IP）。节点可能大批失效了，稍后再试，或导入更多节点。", tried), "node_all_dead")
}

func (a *app) handleCloseEnv(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, "请求不对")
		return
	}
	a.st.mu.Lock()
	run, ok := a.st.running[req.ID]
	a.st.mu.Unlock()
	if !ok {
		writeJSON(w, map[string]any{"ok": true, "alreadyClosed": true})
		return
	}
	killTree(run.Browser)
	killTree(run.SingBox)
	writeJSON(w, map[string]any{"ok": true})
}

func (a *app) handleDeleteEnv(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, "请求不对")
		return
	}
	a.st.mu.Lock()
	if run, ok := a.st.running[req.ID]; ok {
		killTree(run.Browser)
		killTree(run.SingBox)
		delete(a.st.running, req.ID)
	}
	found := false
	kept := a.st.data.Envs[:0]
	for _, e := range a.st.data.Envs {
		if e.ID == req.ID {
			found = true
			continue
		}
		kept = append(kept, e)
	}
	a.st.data.Envs = kept
	err := a.st.saveLocked()
	a.st.mu.Unlock()
	if !found {
		writeErr(w, "这个环境已经不在了")
		return
	}
	if err != nil {
		writeErr(w, "保存失败，请检查磁盘空间后重试")
		return
	}
	// 只删这个环境自己的目录。浏览器进程可能还没完全退出，稍等再删。
	profileDir := filepath.Join(a.st.dir, "profiles", req.ID)
	extDir := filepath.Join(a.st.dir, "extensions", req.ID)
	for i := 0; i < 10; i++ {
		if err := os.RemoveAll(profileDir); err == nil {
			if _, serr := os.Stat(profileDir); os.IsNotExist(serr) {
				break
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	_ = os.RemoveAll(extDir)
	writeJSON(w, map[string]any{"ok": true})
}

// handleResetEnv 重置一个环境：清掉登录、Cookie、浏览记录，
// 变回刚建的样子；环境号、名字、备注、分组、节点、指纹都保留
// （指纹存在数据文件里，不在浏览器目录里，删目录不会换指纹）。
// 环境正开着时先自动关闭再重置，少让用户多点一次。
func (a *app) handleResetEnv(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, "请求不对")
		return
	}
	a.st.mu.Lock()
	env := a.findEnvLocked(req.ID)
	if env == nil {
		a.st.mu.Unlock()
		writeErr(w, "这个环境已经不在了")
		return
	}
	if a.st.opening[req.ID] {
		a.st.mu.Unlock()
		writeErr(w, "这个环境正在打开中，等它打开完再重置")
		return
	}
	name := env.Name
	wasRunning := false
	if run, ok := a.st.running[req.ID]; ok {
		wasRunning = true
		killTree(run.Browser)
		killTree(run.SingBox)
		delete(a.st.running, req.ID)
	}
	a.st.mu.Unlock()

	// 只清这个环境自己的目录。浏览器进程可能还没完全退出，
	// 稍等重试；删不干净就如实报错，不假装重置成功。
	profileDir := filepath.Join(a.st.dir, "profiles", req.ID)
	extDir := filepath.Join(a.st.dir, "extensions", req.ID)
	removed := false
	for i := 0; i < 10; i++ {
		if err := os.RemoveAll(profileDir); err == nil {
			if _, serr := os.Stat(profileDir); os.IsNotExist(serr) {
				removed = true
				break
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !removed {
		writeErr(w, "重置没完成：这个环境的登录数据删不掉，可能浏览器还没退干净。等几秒再点一次「重置」")
		return
	}
	_ = os.RemoveAll(extDir) // 指纹扩展下次打开时按原指纹重建
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		writeErr(w, "重置没完成：环境目录建不回来，请检查磁盘空间后重试")
		return
	}

	a.st.mu.Lock()
	env = a.findEnvLocked(req.ID)
	if env == nil {
		a.st.mu.Unlock()
		writeErr(w, "这个环境已经不在了")
		return
	}
	// 变回刚建的样子：没打开过、上次出口记录清掉；
	// 号、名字、备注、分组、节点、指纹都不动。
	env.OpenedOnce = false
	env.LastExitIP = ""
	env.LastExitLoc = ""
	// 登录标记立即变「未登录」，缓存一并清掉。
	noLogin := false
	env.LoginDataKnown = &noLogin
	a.login.forget(req.ID)
	err := a.st.saveLocked()
	a.st.mu.Unlock()
	if err != nil {
		writeErr(w, "登录数据已清掉，但保存状态失败，请检查磁盘空间")
		return
	}
	logLine(a.st.dir, fmt.Sprintf("重置环境 %s（原先开着=%v）", name, wasRunning))
	writeJSON(w, map[string]any{"ok": true, "wasRunning": wasRunning, "name": name})
}

func (a *app) handleQuit(w http.ResponseWriter, r *http.Request) {
	a.st.mu.Lock()
	runs := make([]*runningEnv, 0, len(a.st.running))
	for _, run := range a.st.running {
		runs = append(runs, run)
	}
	a.st.mu.Unlock()
	writeJSON(w, map[string]any{"ok": true})
	go func() {
		time.Sleep(300 * time.Millisecond)
		for _, run := range runs {
			killTree(run.Browser)
			killTree(run.SingBox)
		}
		os.Exit(0)
	}()
}

var _ = sort.Strings

// sanitizeProfileForStore 落盘前去掉 Profile 里的秘密原文：
// Profile.SourceURL 只留域名+哈希（够界面显示和重复导入识别）；
// 订阅链接原文单独存在 StoredSource.SubscriptionURL，只在本机
// data 文件里供「更新节点」用，不进日志/状态接口/备份。
// 节点原始 URI 与 Clash 原文不存，连接参数已在 Params 里。
func sanitizeProfileForStore(profile *configimport.Profile) {
	if profile == nil {
		return
	}
	if profile.SourceURL != "" {
		profile.SourceURL = maskedSourceURL(profile.SourceURL)
	}
	profile.RawClashYAML = ""
	for i := range profile.Nodes {
		profile.Nodes[i].RawURI = ""
	}
}

func maskedSourceURL(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	host := "subscription"
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	return "https://" + host + "/#sha256=" + hex.EncodeToString(sum[:8])
}

// handleWindowShow 把独立面板窗口唤到前面（重复双击软件时调用）。
func (a *app) handleWindowShow(w http.ResponseWriter, r *http.Request) {
	if a.showWindow == nil {
		writeErr(w, "独立窗口还没打开")
		return
	}
	a.showWindow()
	writeJSON(w, map[string]any{"ok": true})
}
