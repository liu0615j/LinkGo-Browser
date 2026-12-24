package main

import (
	"testing"
	"time"

	"linkgobrowser/internal/configimport"
)

// 0.1.8 修订阅导入超时：经代理抓取时请求 context 不能在读完
// body 前取消（慢订阅被读断成「读取订阅超时（没下完）」），
// 单次尝试/总预算放宽到慢订阅能下完。慢 body 回归测试在
// internal/configimport/fetch_slow_test.go。
func TestVersion018AndFetchBudgets(t *testing.T) {
	if AppVersion != "0.1.13" {
		t.Fatalf("version not bumped: %s", AppVersion)
	}
	if decideInstanceAction("0.1.7", AppVersion, true) != actionPromptReplace {
		t.Fatal("0.1.7 running + 0.1.8 double-click should prompt replace")
	}
	if configimport.DefaultFetchTimeout != 45*time.Second {
		t.Errorf("single attempt budget = %v, want 45s", configimport.DefaultFetchTimeout)
	}
	if configimport.DefaultFetchTotalTimeout != 90*time.Second {
		t.Errorf("total budget = %v, want 90s", configimport.DefaultFetchTotalTimeout)
	}
}
