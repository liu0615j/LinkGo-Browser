package configimport

import (
	"fmt"
	"regexp"
	"strings"
)

var clashProxiesRe = regexp.MustCompile(`(?m)^[ \t]*["']?proxies["']?\s*:`)

// ContentKind 判断订阅内容大类，只用于报错说明，不回显原文。
// 返回 HTML / JSON / YAML / 文本 之一。
func ContentKind(content []byte) string {
	text := strings.TrimSpace(strings.TrimPrefix(string(content), "\ufeff"))
	lower := strings.ToLower(text)
	if strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") ||
		strings.Contains(lower[:min(len(lower), 512)], "<head") ||
		strings.Contains(lower[:min(len(lower), 512)], "<body") {
		return "HTML"
	}
	if looksLikeJSON(text) {
		return "JSON"
	}
	if clashProxiesRe.MatchString(text) || strings.Contains(text, ":\n") {
		return "YAML"
	}
	return "文本"
}

func isHTMLContent(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	head := lower[:min(len(lower), 1024)]
	return strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") ||
		(strings.HasPrefix(lower, "<") && (strings.Contains(head, "<head") || strings.Contains(head, "<body") || strings.Contains(head, "<title")))
}

// ParseContent 自动识别导入内容格式并解析：
//
//   - Clash YAML（含顶层 proxies:，含内联/多行 flow 变体）
//   - sing-box JSON（outbounds）/ Clash JSON（proxies 数组）
//   - Surge / Quantumult X / Loon 风格节点行
//   - base64 节点列表（解码后递归识别上面所有格式）
//   - 多行 URI 列表 / 单个节点 URI
//
// name 为空时使用默认名称。个别坏节点会被跳过并记入 Profile.Warnings；
// 一个可用节点都没有时返回中文错误（带内容类型，不回显原文）。
func ParseContent(name string, content []byte) (*Profile, error) {
	return parseContentDepth(name, content, 0)
}

func parseContentDepth(name string, content []byte, depth int) (*Profile, error) {
	original := strings.TrimPrefix(string(content), "\ufeff")
	text := strings.TrimSpace(original)
	if text == "" {
		return nil, fmt.Errorf("导入内容是空的")
	}
	if strings.TrimSpace(name) == "" {
		name = "导入的配置"
	}

	// 0) HTML 网页：明确报错，不笼统说无法识别。
	if isHTMLContent(text) {
		return nil, fmt.Errorf("订阅服务器返回的是网页不是节点内容（HTML），链接可能填错或已过期")
	}

	// 1) JSON：sing-box outbounds / Clash proxies 数组。
	if looksLikeJSON(text) {
		if profile, err := parseSingBoxJSON(name, []byte(text)); err == nil {
			return profile, nil
		} else if depth == 0 && strings.HasPrefix(text, "{") {
			// JSON 但不是节点配置：带类型报错，不再往下误判。
			return nil, fmt.Errorf("无法识别这份内容（服务器返回的是 JSON，但里面没有节点列表）。支持的格式：Clash YAML、sing-box JSON、base64 节点列表、节点链接、Surge/Quantumult X 节点行")
		}
	}

	// 2) Clash YAML（传原文，保证透传保存一字不改）。
	if clashProxiesRe.MatchString(text) {
		return ParseClashYAML(name, []byte(original))
	}

	// 3) URI 列表 / 单个 URI（首个有效行带协议头）。
	lines := candidateLines(text)
	if len(lines) > 0 && strings.Contains(lines[0], "://") {
		return parseURIList(name, lines)
	}

	// 4) Surge / Quantumult X / Loon 节点行。
	if looksLikeSurgeList(text) {
		if profile, err := parseSurgeList(name, text); err == nil {
			return profile, nil
		}
	}

	// 5) base64：解码后递归识别（URI/YAML/JSON/Surge 都行）。
	if depth < 2 {
		if decoded, err := decodeBase64Loose(text); err == nil {
			decodedText := strings.TrimSpace(string(decoded))
			if decodedText != "" && decodedText != text {
				if profile, err := parseContentDepth(name, decoded, depth+1); err == nil {
					if profile.DetectedFormat == SourceURIList || profile.DetectedFormat == SourceSingleURI {
						profile.DetectedFormat = SourceBase64List
					}
					profile.Source = SourceBase64List
					return profile, nil
				}
			}
		}
	}

	return nil, fmt.Errorf("无法识别这份内容（服务器返回的是%s）。支持的格式：Clash YAML 配置、sing-box JSON、base64 节点列表、多行节点链接（每行一个）、单个节点链接、Surge/Quantumult X/Loon 节点行", ContentKind(content))
}

// candidateLines 取非空、非注释行。
func candidateLines(text string) []string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

func parseURIList(name string, lines []string) (*Profile, error) {
	var nodes []Node
	var warnings []string
	var firstErr error
	for i, line := range lines {
		node, err := ParseURI(line)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			warnings = append(warnings, fmt.Sprintf("第 %d 行跳过：%v", i+1, err))
			continue
		}
		nodes = append(nodes, node)
	}
	if len(nodes) == 0 {
		if len(lines) == 1 && firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("没有解析出任何可用节点：%v", firstErr)
	}
	source := SourceURIList
	if len(lines) == 1 {
		source = SourceSingleURI
	}
	return &Profile{
		Name:           name,
		Source:         source,
		DetectedFormat: source,
		Nodes:          nodes,
		Warnings:       warnings,
	}, nil
}
