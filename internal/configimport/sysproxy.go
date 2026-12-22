package configimport

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// 订阅抓取跟随系统代理（0.1.3）。
//
// 背景：此前抓取用默认 http.Client，只认环境变量。Windows 上用户
// 开着家链/其他代理（系统代理已指向某个本地端口）时，订阅服务器
// 直连可能不通，导入直接失败——家链 v12 登录踩过同样的坑。
//
// 现在默认抓取的选路顺序：
//  1. 环境变量代理（http_proxy/https_proxy 等，含 NO_PROXY）优先，
//     与 Go 标准库 ProxyFromEnvironment 行为一致；
//  2. Windows 注册表现行系统代理（ProxyEnable 开 + ProxyServer），
//     解析单一地址与分协议（http=...;https=...;socks=...）两种写法；
//  3. 都没有则直连。PAC-only（只设了 AutoConfigURL 自动配置脚本、
//     没开固定代理）如实保持直连，不假装解析了 PAC。
//
// 经代理的第一次尝试若在连接层失败（连不上代理/代理拒绝 CONNECT/
// DNS 失败等，请求还没送达订阅服务器），自动回退直连再试一次：
// 系统代理指向失效地址时不至于把导入堵死。链行自己连接后系统
// 代理指向自己 18080 时，刷新订阅经自己代理出去是可接受的。
// 非 Windows 行为不变（只认环境变量，与此前一致）。

// systemProxyState 是平台层读到的一份系统代理快照。
type systemProxyState struct {
	// server 是注册表 ProxyServer 原文（单一地址或分协议写法）。
	server string
	// enabled 表示固定代理开关开着（ProxyEnable=1）。
	enabled bool
	// pacOnly 表示只设了 PAC 自动配置脚本、没开固定代理。
	// 此时保持直连（不解析 PAC），与家链 v12 取舍一致。
	pacOnly bool
}

// parseWindowsProxyServer 把注册表 ProxyServer 原文解析成适用于
// 目标 scheme（http/https）的代理 URL，解析不出可用代理返回 nil。
//
// 支持写法：
//   - 单一地址："127.0.0.1:7890"、"http://127.0.0.1:7890"
//   - 分协议："http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892"
//     目标 https 时优先 https=，其次 http=，最后 socks=（转 socks5）；
//     目标 http 时优先 http=，其次 socks=。ftp= 等无关协议忽略。
func parseWindowsProxyServer(server, scheme string) *url.URL {
	server = strings.TrimSpace(server)
	if server == "" {
		return nil
	}
	if !strings.Contains(server, "=") {
		return parseProxyAddr(server, "http")
	}
	byProto := map[string]string{}
	for _, part := range strings.Split(server, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(kv[0]))
		addr := strings.TrimSpace(kv[1])
		if addr != "" {
			byProto[proto] = addr
		}
	}
	var order []struct{ proto, proxyScheme string }
	if strings.EqualFold(scheme, "https") {
		order = []struct{ proto, proxyScheme string }{
			{"https", "http"}, {"http", "http"}, {"socks", "socks5"},
		}
	} else {
		order = []struct{ proto, proxyScheme string }{
			{"http", "http"}, {"socks", "socks5"},
		}
	}
	for _, o := range order {
		if addr, ok := byProto[o.proto]; ok {
			if u := parseProxyAddr(addr, o.proxyScheme); u != nil {
				return u
			}
		}
	}
	return nil
}

// parseProxyAddr 解析单个代理地址（可带 scheme），校验 host:port。
// defaultScheme 是地址没写 scheme 时用的代理协议（http/socks5）。
func parseProxyAddr(addr, defaultScheme string) *url.URL {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	if !strings.Contains(addr, "://") {
		addr = defaultScheme + "://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" {
		return nil
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return nil
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil
	}
	// 只留 scheme+host，不带路径/查询，避免注册表里的杂项影响请求。
	return &url.URL{Scheme: strings.ToLower(u.Scheme), Host: u.Host, User: u.User}
}

// envProxySet 判断环境变量里是否设了适用于 scheme 的代理。
// 与标准库一致地认大小写两种写法；NO_PROXY 的豁免判断交给
// http.ProxyFromEnvironment（选路时再查它对本请求的结果）。
func envProxySet(getenv func(string) string, scheme string) bool {
	names := []string{"HTTP_PROXY", "http_proxy"}
	if strings.EqualFold(scheme, "https") {
		names = []string{"HTTPS_PROXY", "https_proxy"}
	}
	for _, name := range names {
		if strings.TrimSpace(getenv(name)) != "" {
			return true
		}
	}
	return false
}
