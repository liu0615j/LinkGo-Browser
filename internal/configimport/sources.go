package configimport

import (
	"fmt"
	"net/url"
	"strings"
)

// StoredSource 是一条已导入来源（一个订阅链接或一次手动粘贴导入）。
// 删除订阅以条为单位：删掉一条，它带来的节点一并移除，其他条不受影响。
// Profile 里含节点凭据，只存本机、绝不进日志/状态接口。
// SubscriptionURL 是订阅链接原文，只存在本机 data 文件里供
// 「更新节点」重新拉取用：绝不进状态接口、日志、错误文案和
// 备份导出，删掉这条订阅时随条一起删掉。旧版导入的订阅没有
// 这个字段（为空），重新导入一次后才有。Profile.SourceURL 只存
// 域名+哈希（够界面显示和重复导入识别）。
type StoredSource struct {
	ID              string   `json:"id"`
	Profile         *Profile `json:"profile"`
	SubscriptionURL string   `json:"subscriptionUrl,omitempty"`
}

// SourceKind 来源类别：subscription（订阅链接）/ manual（手动粘贴）。
func SourceKind(p *Profile) string {
	if p != nil && strings.TrimSpace(p.SourceURL) != "" {
		return "subscription"
	}
	return "manual"
}

// SourceLabel 脱敏标识：订阅只显示域名（绝不显示完整链接/token），
// 手动导入显示配置名（默认名时显示「手动导入」）。
func SourceLabel(p *Profile) string {
	if p == nil {
		return "手动导入"
	}
	if strings.TrimSpace(p.SourceURL) != "" {
		if u, err := url.Parse(p.SourceURL); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
		if strings.TrimSpace(p.Name) != "" {
			return p.Name
		}
		return "订阅"
	}
	name := strings.TrimSpace(p.Name)
	if name == "" || name == "导入的配置" {
		return "手动导入"
	}
	return name
}

// UpsertSource 把新导入的一条并入来源列表：同一订阅链接重复导入
// 视为刷新该订阅（替换内容、保留原 ID，不新增一条、不重复节点），
// 并把订阅链接原文存到本机供以后一键更新（旧版导入的订阅靠这
// 一次重新导入补上链接）；手动粘贴每次新增一条，subscriptionURL
// 传空。newID 只在新增时调用。
func UpsertSource(sources []StoredSource, profile *Profile, subscriptionURL string, newID func() string) []StoredSource {
	if profile != nil && strings.TrimSpace(profile.SourceURL) != "" {
		for i, s := range sources {
			if s.Profile != nil && s.Profile.SourceURL == profile.SourceURL {
				sources[i].Profile = profile
				if strings.TrimSpace(subscriptionURL) != "" {
					sources[i].SubscriptionURL = subscriptionURL
				}
				return sources
			}
		}
	}
	return append(sources, StoredSource{ID: newID(), Profile: profile, SubscriptionURL: subscriptionURL})
}

// MergeSources 把多条来源合成一个 Profile 供生成配置/展示节点用。
// 无来源返回 nil；只有一条时原样返回该条（名称/来源不变）。
func MergeSources(sources []StoredSource) *Profile {
	var valid []StoredSource
	for _, s := range sources {
		if s.Profile != nil {
			valid = append(valid, s)
		}
	}
	if len(valid) == 0 {
		return nil
	}
	if len(valid) == 1 {
		return valid[0].Profile
	}
	merged := &Profile{
		Name:           fmt.Sprintf("%d 个订阅/配置", len(valid)),
		Source:         SourceType("multiple"),
		DetectedFormat: SourceType("multiple"),
	}
	for _, s := range valid {
		merged.Nodes = append(merged.Nodes, s.Profile.Nodes...)
		merged.Warnings = append(merged.Warnings, s.Profile.Warnings...)
		merged.GroupCount += s.Profile.GroupCount
		merged.RuleCount += s.Profile.RuleCount
	}
	return merged
}
