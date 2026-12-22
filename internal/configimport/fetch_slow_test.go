package configimport

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 慢速分段吐 body 的假订阅服务器：先发一半、停顿、再发另一半。
// 停顿足以让「响应头一到就 cancel 请求 context」的旧 bug 必然
// 把 body 读断（报读取超时），而总时长仍在抓取预算内，
// 修好后应完整下完并解析成功。全部假数据，不访问外网。
func slowDripHandler(gap time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body := fakeSubscriptionBody()
		half := len(body) / 2
		flusher, _ := w.(http.Flusher)
		_, _ = w.Write([]byte(body[:half]))
		if flusher != nil {
			flusher.Flush()
		}
		select {
		case <-time.After(gap):
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte(body[half:]))
	}
}

func TestFetchSlowBodyViaProxy(t *testing.T) {
	proxy := httptest.NewServer(slowDripHandler(600 * time.Millisecond))
	t.Cleanup(proxy.Close)
	fetcher := &Fetcher{
		Timeout: 5 * time.Second,
		getenv:  noEnv,
		systemProxy: func() systemProxyState {
			return systemProxyState{enabled: true, server: proxyAddr(proxy)}
		},
	}
	profile, err := fetcher.FetchSubscription(context.Background(),
		"http://sub.example.com/fake?token=fake-token")
	if err != nil {
		t.Fatalf("经代理慢速下 body 应成功（旧 bug 会在这里报读取超时）: %v", err)
	}
	if len(profile.Nodes) != 1 {
		t.Errorf("应解析出 1 个假节点: %+v", profile.Nodes)
	}
}

func TestFetchSlowBodyDirect(t *testing.T) {
	origin := httptest.NewServer(slowDripHandler(600 * time.Millisecond))
	t.Cleanup(origin.Close)
	fetcher := &Fetcher{
		Timeout:     5 * time.Second,
		getenv:      noEnv,
		systemProxy: func() systemProxyState { return systemProxyState{} },
	}
	profile, err := fetcher.FetchSubscription(context.Background(),
		origin.URL+"/fake?token=fake-token")
	if err != nil {
		t.Fatalf("直连慢速下 body 应成功: %v", err)
	}
	if len(profile.Nodes) != 1 {
		t.Errorf("应解析出 1 个假节点: %+v", profile.Nodes)
	}
}

func TestFetchSlowBodyAfterProxyFallback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	origin := httptest.NewServer(slowDripHandler(600 * time.Millisecond))
	t.Cleanup(origin.Close)
	fetcher := &Fetcher{
		Timeout: 5 * time.Second,
		getenv:  noEnv,
		systemProxy: func() systemProxyState {
			return systemProxyState{enabled: true, server: deadAddr}
		},
	}
	profile, err := fetcher.FetchSubscription(context.Background(),
		origin.URL+"/fake?token=fake-token")
	if err != nil {
		t.Fatalf("代理失效回退直连后慢速下 body 应成功: %v", err)
	}
	if len(profile.Nodes) != 1 {
		t.Errorf("应解析出 1 个假节点: %+v", profile.Nodes)
	}
}

func TestFetchSlowBodyRealTimeout(t *testing.T) {
	// body 停顿远超总预算：应报中文超时，且不无限等。
	origin := httptest.NewServer(slowDripHandler(10 * time.Second))
	t.Cleanup(origin.Close)
	fetcher := &Fetcher{
		Timeout:     600 * time.Millisecond,
		getenv:      noEnv,
		systemProxy: func() systemProxyState { return systemProxyState{} },
	}
	start := time.Now()
	_, err := fetcher.FetchSubscription(context.Background(), origin.URL+"/fake")
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("真超时应报中文超时错误, 得到 %v", err)
	}
	if elapsed > 3*time.Second {
		t.Errorf("超时不应久等, 实际等了 %v", elapsed)
	}
}
