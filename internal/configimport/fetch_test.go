package configimport

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeSubscriptionServer 起一个本地测试服务器，模拟订阅服务。
// 全部假数据，不访问外网。
func fakeSubscriptionServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/base64", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("抓取订阅应带 User-Agent")
		}
		w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte("假订阅")))
		plain := "trojan://fake-password@a.example.com:443?sni=a.example.com#假节点A\n" +
			"vless://" + fakeUUID + "@b.example.com:443?security=tls&sni=b.example.com#假节点B\n"
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(plain))))
	})
	mux.HandleFunc("/clash", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fakeClashYAML))
	})
	mux.HandleFunc("/notfound", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	mux.HandleFunc("/bad", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("这不是订阅内容"))
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		_, _ = w.Write([]byte("trojan://fake-password@a.example.com:443#假节点A"))
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", 4096)))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func TestFetchSubscriptionBase64(t *testing.T) {
	server := fakeSubscriptionServer(t)
	fetcher := &Fetcher{Client: server.Client()}
	profile, err := fetcher.FetchSubscription(context.Background(), server.URL+"/base64?token=fake-token")
	if err != nil {
		t.Fatalf("FetchSubscription 出错: %v", err)
	}
	if profile.Source != SourceSubscription || profile.DetectedFormat != SourceBase64List {
		t.Errorf("来源/格式不符: %+v", profile)
	}
	if len(profile.Nodes) != 2 {
		t.Errorf("应有 2 个节点: %+v", profile.Nodes)
	}
	if profile.Name != "假订阅" {
		t.Errorf("应读取 Profile-Title 作为名称, 得到 %q", profile.Name)
	}
	if profile.SourceURL == "" {
		t.Error("应保存订阅链接")
	}
}

func TestFetchSubscriptionClash(t *testing.T) {
	server := fakeSubscriptionServer(t)
	profile, err := (&Fetcher{Client: server.Client()}).FetchSubscription(
		context.Background(), server.URL+"/clash")
	if err != nil {
		t.Fatalf("FetchSubscription 出错: %v", err)
	}
	if profile.Source != SourceSubscription || profile.DetectedFormat != SourceClashYAML {
		t.Errorf("来源/格式不符: %+v", profile)
	}
	if len(profile.Nodes) != 3 || profile.RawClashYAML == "" {
		t.Errorf("Clash 订阅应解析节点并透传原文: %+v", profile)
	}
}

func TestFetchSubscriptionErrors(t *testing.T) {
	server := fakeSubscriptionServer(t)

	t.Run("404", func(t *testing.T) {
		_, err := (&Fetcher{Client: server.Client()}).FetchSubscription(
			context.Background(), server.URL+"/notfound")
		if err == nil || !strings.Contains(err.Error(), "404") {
			t.Errorf("404 应报错并带状态码, 得到 %v", err)
		}
	})
	t.Run("坏内容", func(t *testing.T) {
		_, err := (&Fetcher{Client: server.Client()}).FetchSubscription(
			context.Background(), server.URL+"/bad")
		if err == nil || !strings.Contains(err.Error(), "解析失败") {
			t.Errorf("坏内容应报解析失败, 得到 %v", err)
		}
	})
	t.Run("超时", func(t *testing.T) {
		fetcher := &Fetcher{Client: server.Client(), Timeout: 50 * time.Millisecond}
		_, err := fetcher.FetchSubscription(context.Background(), server.URL+"/slow")
		if err == nil || !strings.Contains(err.Error(), "超时") {
			t.Errorf("超时应报中文超时错误, 得到 %v", err)
		}
	})
	t.Run("内容过大", func(t *testing.T) {
		fetcher := &Fetcher{Client: server.Client(), MaxBytes: 1024}
		_, err := fetcher.FetchSubscription(context.Background(), server.URL+"/big")
		if err == nil || !strings.Contains(err.Error(), "太大") {
			t.Errorf("超限应报错, 得到 %v", err)
		}
	})
	t.Run("链接格式不对", func(t *testing.T) {
		_, err := FetchSubscription(context.Background(), "不是链接")
		if err == nil || !strings.Contains(err.Error(), "订阅链接格式不对") {
			t.Errorf("坏链接应报错, 得到 %v", err)
		}
	})
}
