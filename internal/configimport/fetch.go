package configimport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultFetchTimeout 是单次订阅抓取尝试的默认超时（含下完
	// body）。慢订阅/慢代理下 body 可能要几十秒，给足 45s，
	// 不让第一次尝试在 15s 就撞线、总预算还没用上。
	DefaultFetchTimeout = 45 * time.Second
	// DefaultFetchTotalTimeout 是含换 UA 重试的总超时默认 90s：
	// 第一次尝试慢但能下完时不被总预算掐断，解析失败换 UA 时
	// 也有余量；界面最多等约 90s，不无限等。
	DefaultFetchTotalTimeout = 90 * time.Second
	// DefaultMaxSubscriptionBytes 是订阅内容大小上限（10 MB）。
	DefaultMaxSubscriptionBytes = 10 << 20
	// DefaultUserAgent 是抓取订阅时发送的 UA。
	// 部分订阅服务会按 UA 返回不同格式；这里表明自己是通用客户端，
	// 返回 base64 列表或 Clash YAML 都能被 ParseContent 识别。
	DefaultUserAgent = "LinkGo/0.1"
)

// Fetcher 负责抓取订阅链接。Client 可注入，便于测试或走已有代理。
// Client 为 nil 时走默认选路：环境变量代理优先，其次 Windows
// 系统代理（注册表现行值），都没有则直连；经代理连接层失败时
// 自动回退直连一次（见 sysproxy.go）。
type Fetcher struct {
	// Client 非 nil 时原样使用（调用方自带选路，不再叠加系统代理
	// 与回退逻辑）；为 nil 时使用默认选路。
	Client *http.Client
	// systemProxy / getenv 是测试注入点（假系统代理/假环境变量），
	// 生产为 nil 时读真实注册表/环境变量。
	systemProxy func() systemProxyState
	getenv      func(string) string
	// Timeout 是含换 UA 重试的总超时，为 0 时默认 90s。
	Timeout time.Duration
	// UserAgent 为空时使用 DefaultUserAgent。
	UserAgent string
	// MaxBytes 为 0 时使用 DefaultMaxSubscriptionBytes。
	MaxBytes int64
}

// FetchSubscription 用默认设置抓取订阅链接并解析。
func FetchSubscription(ctx context.Context, subscriptionURL string) (*Profile, error) {
	return (&Fetcher{}).FetchSubscription(ctx, subscriptionURL)
}

// subscriptionUserAgents 是订阅抓取依次尝试的客户端 UA。
// 很多订阅服务按 UA 返回不同格式：不认识的 UA 可能返回网页、
// 空内容或自有格式，换常见客户端 UA 往往就能拿到节点内容。
var subscriptionUserAgents = []string{
	DefaultUserAgent,
	"clash.meta/1.18.7",
	"ClashforWindows/0.20.39",
	"v2rayN/7.13.8",
	"sing-box/1.11.4",
	"Shadowrocket/2.2.65 CFNetwork/1494.0.7 Darwin/23.4.0",
	"Quantumult%20X/1.5.2",
	"Surge/5.16.0",
}

// FetchSubscription 抓取订阅链接，自动识别返回内容格式并解析成 Profile。
// 第一次返回的内容解析不了（或服务器按 UA 拒绝）时，自动换常见
// 客户端 UA 重试同一链接，直到解析成功；每次重试仍走原有选路
// （系统代理/直连回退）。总超时默认 90s。
// Profile.Source 为 subscription，DetectedFormat 记录内容实际格式。
func (f *Fetcher) FetchSubscription(ctx context.Context, subscriptionURL string) (*Profile, error) {
	subscriptionURL = strings.TrimSpace(subscriptionURL)
	parsed, err := url.Parse(subscriptionURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("订阅链接格式不对，应以 http:// 或 https:// 开头")
	}

	totalTimeout := f.Timeout
	if totalTimeout <= 0 {
		totalTimeout = DefaultFetchTotalTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	uas := subscriptionUserAgents
	if f.UserAgent != "" {
		uas = append([]string{f.UserAgent}, uas...)
	}
	seen := map[string]bool{}
	var lastErr error
	var kinds []string
	attempts := 0
	for _, ua := range uas {
		if seen[ua] {
			continue
		}
		seen[ua] = true
		if ctx.Err() != nil {
			break
		}
		attempts++
		profile, kind, retryable, err := f.fetchOnce(ctx, subscriptionURL, parsed, ua, totalTimeout)
		if err == nil {
			return profile, nil
		}
		lastErr = err
		if kind != "" {
			found := false
			for _, k := range kinds {
				if k == kind {
					found = true
				}
			}
			if !found {
				kinds = append(kinds, kind)
			}
		}
		if !retryable {
			return nil, err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("抓取订阅超时，请检查网络或链接是否正确")
	}
	// 全部 UA 都试过仍失败：如实说明试过多次与返回内容类型，
	// 不回显链接或内容原文。
	if len(kinds) == 1 && kinds[0] == "HTML" {
		return nil, fmt.Errorf("订阅服务器返回的是网页不是节点内容（HTML），链接可能填错或已过期")
	}
	if attempts > 1 && strings.Contains(lastErr.Error(), "解析失败") {
		return nil, fmt.Errorf("订阅内容解析失败：已换 %d 种客户端方式重试，服务器返回的仍不是可识别的节点内容（%s）。链接可能已过期，或订阅服务返回了自有格式", attempts, strings.Join(kinds, "/"))
	}
	return nil, lastErr
}

// fetchOnce 用一个 UA 抓取并解析一次。kind 是返回内容类型
// （HTML/JSON/YAML/文本，网络层失败时为空）；retryable 表示
// 换 UA 重试可能成功（解析失败、按 UA 拒绝等）。
func (f *Fetcher) fetchOnce(ctx context.Context, subscriptionURL string, parsed *url.URL, ua string, totalTimeout time.Duration) (*Profile, string, bool, error) {
	// 单次尝试最多 DefaultFetchTimeout（45s，含下完 body），
	// 给后续 UA 留时间；总超时更短时以总超时为准。
	attemptTimeout := totalTimeout
	if attemptTimeout > DefaultFetchTimeout {
		attemptTimeout = DefaultFetchTimeout
	}
	attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, subscriptionURL, nil)
	if err != nil {
		// 不带 err 原文：url 解析错误可能回显完整订阅链接（含 token）。
		return nil, "", false, fmt.Errorf("订阅链接格式不对，应以 http:// 或 https:// 开头")
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")

	resp, cancelFetch, err := f.doFetch(attemptCtx, req, attemptTimeout)
	if err != nil {
		if ctx.Err() != nil || attemptCtx.Err() != nil ||
			errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, "", false, fmt.Errorf("抓取订阅超时（读取超时），请检查网络或链接是否正确")
		}
		var netErr net.Error
		if isTimeout(err, &netErr) {
			return nil, "", false, fmt.Errorf("抓取订阅超时，请检查网络或链接是否正确")
		}
		return nil, "", false, fmt.Errorf("抓取订阅失败：%s。请检查网络和链接", friendlyNetError(err))
	}
	// cancelFetch 必须等 body 读完/关掉之后再调用：提前取消请求
	// context 会把还没下完的 body 读断（慢订阅报「读取超时」）。
	// defer 后进先出：先关 Body，再 cancel。
	defer cancelFetch()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// 403/404/406 等可能是服务器按 UA 拒绝，换 UA 再试；
		// 其余状态码直接报错。
		retryable := resp.StatusCode == http.StatusForbidden ||
			resp.StatusCode == http.StatusNotFound ||
			resp.StatusCode == http.StatusNotAcceptable
		return nil, "", retryable, fmt.Errorf("订阅服务器返回了错误状态 %d，链接可能已过期或填错了", resp.StatusCode)
	}

	maxBytes := f.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxSubscriptionBytes
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		if attemptCtx.Err() == context.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, "", false, fmt.Errorf("读取订阅超时（没下完），请检查网络后重试")
		}
		return nil, "", false, fmt.Errorf("读取订阅内容失败：%s，请重试", friendlyNetError(err))
	}
	if int64(len(body)) > maxBytes {
		return nil, "", false, fmt.Errorf("订阅内容太大了（超过 %d MB），不像是正常的订阅", maxBytes>>20)
	}
	kind := ContentKind(body)
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, kind, true, fmt.Errorf("订阅内容解析失败：服务器返回了空内容，链接可能已过期")
	}

	name := profileNameFromHeaders(resp.Header)
	if name == "" {
		name = parsed.Hostname()
	}
	profile, err := ParseContent(name, body)
	if err != nil {
		return nil, kind, true, fmt.Errorf("订阅内容解析失败：%w", err)
	}
	// ParseContent 已填好 DetectedFormat（内容实际格式），这里只改来源。
	profile.Source = SourceSubscription
	profile.SourceURL = subscriptionURL
	profile.Subscription = parseSubscriptionUserinfo(resp.Header.Get("Subscription-Userinfo"))
	return profile, kind, false, nil
}

// profileNameFromHeaders 读取部分订阅服务返回的 Profile-Title 头
// （格式为 base64:xxxx 或明文），没有则返回空。
func profileNameFromHeaders(header http.Header) string {
	title := strings.TrimSpace(header.Get("Profile-Title"))
	if title == "" {
		return ""
	}
	if strings.HasPrefix(title, "base64:") {
		decoded, err := decodeBase64Loose(strings.TrimPrefix(title, "base64:"))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(decoded))
	}
	return title
}

func isTimeout(err error, target *net.Error) bool {
	for err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			*target = netErr
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// unwrapURLError 去掉 *url.Error 的包装，避免报错里带出完整订阅链接
// （链接里可能含用户自己的 token，不应出现在日志/界面上）。
func unwrapURLError(err error) error {
	if urlErr, ok := err.(*url.Error); ok && urlErr.Err != nil {
		return urlErr.Err
	}
	return err
}

// doFetch 执行抓取请求。注入 Client 时原样单次执行；默认选路时
// 按 环境变量代理 > Windows 系统代理 > 直连 选第一跳，经代理的
// 第一次尝试在连接层失败（请求未送达订阅服务器）则回退直连一次。
//
// 返回的 cancel 必须由调用方在读完并关掉 resp.Body 之后调用，
// 绝不能在返回 resp 前先 cancel：取消请求 context 会中断后续
// body 读取，慢订阅会被读断成「读取订阅超时（没下完）」。
// 出错时 cancel 已在内部调用，返回的 cancel 是空操作。
func (f *Fetcher) doFetch(ctx context.Context, req *http.Request, timeout time.Duration) (*http.Response, context.CancelFunc, error) {
	noop := func() {}
	if f.Client != nil {
		resp, err := f.Client.Do(req)
		return resp, noop, err
	}
	proxyURL := f.selectProxy(req.URL)
	if proxyURL == nil {
		resp, err := (&http.Client{Transport: fetchTransport(nil)}).Do(req)
		return resp, noop, err
	}

	// 经代理只给「连上并拿到响应头」设时限，给直连回退和下 body
	// 留时间：最多 timeout-5s 且不超过 20s（拨号/TLS 本身各 5s，
	// 20s 还拿不到响应头基本是代理/服务器卡死）；timeout 太短时
	// 不预留，第一次尝试用满。响应头一到就停掉这个计时，body
	// 改由外层 ctx 的总预算管，慢速下 body 不被代理时限掐断。
	headerTimeout := timeout
	if timeout >= 10*time.Second {
		headerTimeout = timeout - 5*time.Second
		if headerTimeout > 20*time.Second {
			headerTimeout = 20 * time.Second
		}
	}
	attemptCtx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(headerTimeout, cancel)
	resp, err := (&http.Client{Transport: fetchTransport(proxyURL)}).Do(req.Clone(attemptCtx))
	timer.Stop()
	if err == nil {
		// body 还没读完：cancel 交给调用方，读完关掉后再调用。
		return resp, cancel, nil
	}
	attemptTimedOut := attemptCtx.Err() != nil && ctx.Err() == nil
	cancel()
	if ctx.Err() != nil || (!attemptTimedOut && !isConnectionLayerError(err)) {
		return nil, noop, err
	}
	// 连接层失败且请求未送达：系统代理可能指向失效地址，
	// 回退直连再试一次（剩余时间由外层 ctx 控制，body 同样
	// 在外层 ctx 预算内读完，不提前取消）。
	resp, err = (&http.Client{Transport: fetchTransport(nil)}).Do(req.Clone(ctx))
	return resp, noop, err
}

// selectProxy 按 环境变量 > Windows 系统代理 的顺序选代理，
// 都没有（或 PAC-only、NO_PROXY 豁免）返回 nil 表示直连。
func (f *Fetcher) selectProxy(target *url.URL) *url.URL {
	getenv := f.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if envProxySet(getenv, target.Scheme) {
		if noProxyMatch(getenv, target.Hostname()) {
			return nil
		}
		name := "HTTP_PROXY"
		if strings.EqualFold(target.Scheme, "https") {
			name = "HTTPS_PROXY"
		}
		value := strings.TrimSpace(getenv(name))
		if value == "" {
			value = strings.TrimSpace(getenv(strings.ToLower(name)))
		}
		if u := parseProxyAddr(value, "http"); u != nil {
			return u
		}
		// 环境变量写了但解析不出可用代理：如实直连，
		// 不再叠加系统代理（环境变量优先的含义）。
		return nil
	}
	read := f.systemProxy
	if read == nil {
		read = readSystemProxy
	}
	st := read()
	if !st.enabled {
		// 没开固定代理（含 PAC-only）：直连，不假装解析了 PAC。
		return nil
	}
	return parseWindowsProxyServer(st.server, target.Scheme)
}

// noProxyMatch 做 NO_PROXY/no_proxy 的基本匹配：逗号分隔的域名
// 后缀（example.com 或 .example.com）、* 全豁免。端口部分忽略。
func noProxyMatch(getenv func(string) string, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		for _, entry := range strings.Split(getenv(name), ",") {
			entry = strings.ToLower(strings.TrimSpace(entry))
			if entry == "" {
				continue
			}
			if entry == "*" {
				return true
			}
			if h, _, err := net.SplitHostPort(entry); err == nil {
				entry = h
			}
			entry = strings.TrimPrefix(entry, ".")
			if host == entry || strings.HasSuffix(host, "."+entry) {
				return true
			}
		}
	}
	return false
}

// fetchTransport 克隆默认 Transport 并固定选路：proxyURL 非 nil 时
// 全部经该代理，nil 时直连（显式关掉环境变量代理，避免回退直连
// 时又被环境变量带回代理）。拨号/TLS 握手超时收紧到 5s，
// 死代理不至于把总超时吃光、没时间回退。
func fetchTransport(proxyURL *url.URL) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	} else {
		tr.Proxy = nil
	}
	tr.DialContext = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = 5 * time.Second
	return tr
}

// isConnectionLayerError 判断错误是否发生在连接层（请求还没送达
// 订阅服务器）：连不上代理、代理拒绝 CONNECT、DNS 失败、连接被
// 拒/重置/超时等。这类错误回退直连重试是安全的；证书错误、
// 上下文取消等不回退（直连大概率同样失败或用户已取消）。
func isConnectionLayerError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	inner := unwrapURLError(err)
	var dnsErr *net.DNSError
	if errors.As(inner, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(inner, &opErr) && opErr.Op == "dial" {
		return true
	}
	for _, errno := range []error{
		syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.ETIMEDOUT,
		syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EPIPE,
	} {
		if errors.Is(inner, errno) {
			return true
		}
	}
	if errors.Is(inner, io.EOF) || errors.Is(inner, io.ErrUnexpectedEOF) {
		return true
	}
	// Go 代理 CONNECT 阶段的错误带 "proxyconnect" 前缀，
	// 此时请求还没送达订阅服务器。
	if strings.Contains(inner.Error(), "proxyconnect") {
		return true
	}
	var netErr net.Error
	if errors.As(inner, &netErr) && netErr.Timeout() {
		return true
	}
	return false
}

// parseSubscriptionUserinfo 解析 "upload=..; download=..; total=..; expire=.."
// 响应头。没有/解析不出任何字段返回 nil，界面就不显示流量行。
func parseSubscriptionUserinfo(v string) *SubscriptionInfo {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	info := &SubscriptionInfo{}
	found := false
	for _, part := range strings.Split(v, ";") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
		if err != nil || n < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(kv[0])) {
		case "upload":
			info.Upload, found = n, true
		case "download":
			info.Download, found = n, true
		case "total":
			info.Total, found = n, true
		case "expire":
			info.Expire, found = n, true
		}
	}
	if !found {
		return nil
	}
	return info
}

// friendlyNetError 把底层网络英文错误翻成大白话，绝不把
// context canceled 这类原文甩给用户，也不回显订阅链接。
func friendlyNetError(err error) string {
	if err == nil {
		return "网络出问题了"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "读取超时（等太久自动停了）"
	}
	inner := unwrapURLError(err)
	var dnsErr *net.DNSError
	if errors.As(inner, &dnsErr) {
		return "找不到订阅服务器（地址解析失败）"
	}
	msg := strings.ToLower(inner.Error())
	switch {
	case strings.Contains(msg, "connection refused"):
		return "连不上订阅服务器（对方拒绝连接）"
	case strings.Contains(msg, "connection reset"):
		return "连接被对方断开"
	case strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "deadline exceeded"),
		strings.Contains(msg, "context canceled"), strings.Contains(msg, "timeout"):
		return "连接超时"
	case strings.Contains(msg, "certificate"), strings.Contains(msg, "x509"),
		strings.Contains(msg, "tls"):
		return "安全连接（证书）出问题"
	case strings.Contains(msg, "eof"):
		return "连接提前断开"
	case strings.Contains(msg, "proxyconnect"):
		return "本机代理连不上"
	case strings.Contains(msg, "no route"), strings.Contains(msg, "unreachable"):
		return "网络连不上"
	default:
		return "网络连接失败"
	}
}
