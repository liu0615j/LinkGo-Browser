package configimport

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 全部假数据：本地 httptest 服务器 + 假系统代理/假环境变量，
// 不访问外网、不用任何真实订阅链接。

func fakeSubscriptionBody() string {
	plain := "trojan://fake-password@a.example.com:443?sni=a.example.com#假节点A\n"
	return base64.StdEncoding.EncodeToString([]byte(plain))
}

func noEnv(string) string { return "" }

func TestParseWindowsProxyServer(t *testing.T) {
	cases := []struct {
		server, scheme, want string
	}{
		{"127.0.0.1:7890", "https", "http://127.0.0.1:7890"},
		{"http://127.0.0.1:7890", "http", "http://127.0.0.1:7890"},
		{"http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892", "https", "http://127.0.0.1:7891"},
		{"http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892", "http", "http://127.0.0.1:7890"},
		{"http=127.0.0.1:7890;socks=127.0.0.1:7892", "https", "http://127.0.0.1:7890"},
		{"socks=127.0.0.1:7892", "https", "socks5://127.0.0.1:7892"},
		{"ftp=127.0.0.1:7893", "https", ""},
		{"", "https", ""},
		{"没有端口", "https", ""},
		{"127.0.0.1:99999", "https", ""},
		{"http=坏地址;https=127.0.0.1:7891", "https", "http://127.0.0.1:7891"},
	}
	for _, c := range cases {
		got := parseWindowsProxyServer(c.server, c.scheme)
		gotStr := ""
		if got != nil {
			gotStr = got.String()
		}
		if gotStr != c.want {
			t.Errorf("parseWindowsProxyServer(%q, %q) = %q, 期望 %q", c.server, c.scheme, gotStr, c.want)
		}
	}
}

// fakeHTTPProxy 起一个假 HTTP 代理：收到绝对 URI 请求时直接回假订阅，
// 并记录请求行，证明请求确实经代理走了。
func fakeHTTPProxy(t *testing.T, seen *[]string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = append(*seen, r.Method+" "+r.URL.String())
		_, _ = w.Write([]byte(fakeSubscriptionBody()))
	}))
	t.Cleanup(server.Close)
	return server
}

func proxyAddr(server *httptest.Server) string {
	return strings.TrimPrefix(server.URL, "http://")
}

func TestFetchFollowsSystemProxy(t *testing.T) {
	var seen []string
	proxy := fakeHTTPProxy(t, &seen)
	fetcher := &Fetcher{
		getenv: noEnv,
		systemProxy: func() systemProxyState {
			return systemProxyState{enabled: true, server: proxyAddr(proxy)}
		},
	}
	// 目标是假域名：直连必然解析失败，能成功只可能是经代理。
	profile, err := fetcher.FetchSubscription(context.Background(),
		"http://sub.example.com/fake?token=fake-token")
	if err != nil {
		t.Fatalf("经系统代理抓取应成功: %v", err)
	}
	if len(profile.Nodes) != 1 {
		t.Errorf("应解析出 1 个假节点: %+v", profile.Nodes)
	}
	if len(seen) != 1 || !strings.Contains(seen[0], "sub.example.com") {
		t.Errorf("代理应收到绝对 URI 请求: %v", seen)
	}
}

func TestFetchEnvProxyBeatsSystemProxy(t *testing.T) {
	var envSeen, sysSeen []string
	envProxy := fakeHTTPProxy(t, &envSeen)
	sysProxy := fakeHTTPProxy(t, &sysSeen)
	fetcher := &Fetcher{
		getenv: func(name string) string {
			if name == "HTTP_PROXY" {
				return envProxy.URL
			}
			return ""
		},
		systemProxy: func() systemProxyState {
			return systemProxyState{enabled: true, server: proxyAddr(sysProxy)}
		},
	}
	if _, err := fetcher.FetchSubscription(context.Background(),
		"http://sub.example.com/fake"); err != nil {
		t.Fatalf("经环境变量代理抓取应成功: %v", err)
	}
	if len(envSeen) != 1 || len(sysSeen) != 0 {
		t.Errorf("环境变量代理应优先: env=%v sys=%v", envSeen, sysSeen)
	}
}

func TestFetchFallsBackToDirectWhenSystemProxyDead(t *testing.T) {
	// 找一个没人监听的端口当失效系统代理。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fakeSubscriptionBody()))
	}))
	defer origin.Close()

	fetcher := &Fetcher{
		getenv: noEnv,
		systemProxy: func() systemProxyState {
			return systemProxyState{enabled: true, server: deadAddr}
		},
	}
	profile, err := fetcher.FetchSubscription(context.Background(),
		origin.URL+"/fake?token=fake-token")
	if err != nil {
		t.Fatalf("系统代理失效时应回退直连成功: %v", err)
	}
	if len(profile.Nodes) != 1 {
		t.Errorf("应解析出 1 个假节点: %+v", profile.Nodes)
	}
}

func TestFetchPACOnlyStaysDirect(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fakeSubscriptionBody()))
	}))
	defer origin.Close()
	fetcher := &Fetcher{
		getenv:      noEnv,
		systemProxy: func() systemProxyState { return systemProxyState{pacOnly: true} },
	}
	if _, err := fetcher.FetchSubscription(context.Background(), origin.URL+"/fake"); err != nil {
		t.Fatalf("PAC-only 应保持直连并成功: %v", err)
	}
}

func TestFetchNoProxyMatchStaysDirect(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fakeSubscriptionBody()))
	}))
	defer origin.Close()
	fetcher := &Fetcher{
		getenv: func(name string) string {
			switch name {
			case "HTTP_PROXY":
				return "http://127.0.0.1:1" // 死代理：若被使用必然失败
			case "NO_PROXY":
				return "127.0.0.1"
			}
			return ""
		},
		systemProxy: func() systemProxyState { return systemProxyState{} },
	}
	if _, err := fetcher.FetchSubscription(context.Background(), origin.URL+"/fake"); err != nil {
		t.Fatalf("NO_PROXY 豁免应直连成功: %v", err)
	}
}

func TestFetchErrorDoesNotLeakSubscriptionURL(t *testing.T) {
	// 死代理 + 直连也失败（假域名）：报错绝不带完整链接/token。
	fetcher := &Fetcher{
		getenv: noEnv,
		systemProxy: func() systemProxyState {
			return systemProxyState{enabled: true, server: "127.0.0.1:1"}
		},
	}
	_, err := fetcher.FetchSubscription(context.Background(),
		"http://sub.invalid/fake?token=super-secret-fake-token")
	if err == nil {
		t.Fatal("应抓取失败")
	}
	if strings.Contains(err.Error(), "super-secret-fake-token") ||
		strings.Contains(err.Error(), "token=") {
		t.Errorf("报错不应带订阅 token: %v", err)
	}
}

func TestIsConnectionLayerError(t *testing.T) {
	if isConnectionLayerError(nil) {
		t.Error("nil 不应算连接层错误")
	}
	if isConnectionLayerError(fmt.Errorf("普通错误")) {
		t.Error("普通错误不应算连接层错误")
	}
	if !isConnectionLayerError(fmt.Errorf("proxyconnect tcp: dial tcp 127.0.0.1:1: connect: refused")) {
		t.Error("proxyconnect 错误应算连接层错误")
	}
}
