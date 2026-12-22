package configimport

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Clash YAML 采用「原文透传 + 轻量解析」方案（只用标准库）：
// 原文完整保存在 Profile.RawClashYAML，不重新拼装；这里提取节点
// 名/协议/服务器/端口、proxy-groups 与 rules 的数量，并把节点里
// 常见的嵌套字段（ws-opts / grpc-opts / h2-opts / http-opts /
// httpupgrade-opts / reality-opts / plugin-opts、alpn 列表等）
// 展开进 Node.Params，键名与 singboxgen 已识别的一致（如 path、
// host、grpc-service-name、public-key、plugin_opts；任意请求头
// 以 JSON 对象串存在 headers 键里）。未知嵌套（如 smux）忽略
// 不报错，原文透传里仍保留。支持块式写法和 flow 写法
// （- {name: ..., ws-opts: {path: /fake}}）。

var topLevelKeyRe = regexp.MustCompile(`^["']?([A-Za-z0-9_-]+)["']?\s*:(.*)$`)

type clashLine struct {
	no     int // 原始行号（从 1 开始），报错时用
	indent int
	text   string // 去掉缩进后的内容
}

// ParseClashYAML 解析 Clash YAML 配置，原文透传保存。
func ParseClashYAML(name string, content []byte) (*Profile, error) {
	raw := string(content)
	lines, err := splitClashLines(raw)
	if err != nil {
		return nil, err
	}
	// 整份文档统一缩进（每行都带相同前导空格）时先归一化。
	if len(lines) > 0 {
		minIndent := lines[0].indent
		for _, line := range lines {
			if line.indent < minIndent {
				minIndent = line.indent
			}
		}
		if minIndent > 0 {
			for i := range lines {
				lines[i].indent -= minIndent
			}
		}
	}

	// 按顶层 key 切分 section。
	sections := map[string][]clashLine{}
	inlineValues := map[string]string{}
	current := ""
	sawTopLevel := false
	for _, line := range lines {
		if line.indent == 0 {
			if m := topLevelKeyRe.FindStringSubmatch(line.text); m != nil {
				current = m[1]
				sawTopLevel = true
				inlineValues[current] = strings.TrimSpace(m[2])
				continue
			}
		}
		if current != "" {
			sections[current] = append(sections[current], line)
		}
	}
	if !sawTopLevel {
		return nil, fmt.Errorf("这份内容不是有效的 Clash YAML：没有找到顶层配置项")
	}
	proxiesInline, hasProxies := inlineValues["proxies"]
	if !hasProxies {
		return nil, fmt.Errorf("这份 Clash YAML 缺少 proxies（节点列表），无法导入")
	}

	var nodes []Node
	var warnings []string
	if strings.HasPrefix(proxiesInline, "[") {
		// proxies: [{...}, {...}] flow 写法，可能跨多行，拼齐再解析。
		joined := proxiesInline
		for _, line := range sections["proxies"] {
			if flowBalanced(joined) {
				break
			}
			joined += " " + strings.TrimSpace(line.text)
		}
		nodes, warnings, err = parseFlowProxies(joined)
		if err != nil {
			return nil, err
		}
	} else {
		nodes, warnings, err = parseBlockProxies(sections["proxies"])
		if err != nil {
			return nil, err
		}
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("这份 Clash YAML 里没有可用的节点（proxies 为空或节点缺少名称/协议/服务器/端口）")
	}

	if strings.TrimSpace(name) == "" {
		name = "导入的配置"
	}
	return &Profile{
		Name:           name,
		Source:         SourceClashYAML,
		DetectedFormat: SourceClashYAML,
		Nodes:          nodes,
		RawClashYAML:   raw,
		GroupCount:     countSectionItems(sections["proxy-groups"], inlineValues["proxy-groups"]),
		RuleCount:      countSectionItems(sections["rules"], inlineValues["rules"]),
		Warnings:       warnings,
	}, nil
}

// splitClashLines 把原文拆行并算缩进；跳过空行和整行注释。
func splitClashLines(raw string) ([]clashLine, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	rawLines := strings.Split(raw, "\n")
	lines := make([]clashLine, 0, len(rawLines))
	for i, rawLine := range rawLines {
		// YAML 不允许用制表符缩进，出现即视为文件损坏。
		trimmedLeft := strings.TrimLeft(rawLine, " ")
		if strings.HasPrefix(trimmedLeft, "\t") {
			return nil, fmt.Errorf("Clash YAML 第 %d 行用了制表符缩进，YAML 不允许这样写，文件可能已损坏", i+1)
		}
		text := strings.TrimSpace(rawLine)
		if text == "" || strings.HasPrefix(text, "#") || text == "---" {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " "))
		lines = append(lines, clashLine{no: i + 1, indent: indent, text: strings.TrimRight(rawLine[indent:], " \t")})
	}
	return lines, nil
}

// parseBlockProxies 解析块式 proxies 列表。
func parseBlockProxies(lines []clashLine) ([]Node, []string, error) {
	itemIndent, ok := minItemIndent(lines)
	if !ok {
		return nil, nil, nil
	}

	// 按列表项分组。
	var items [][]clashLine
	for _, line := range lines {
		if line.indent == itemIndent && isListItem(line.text) {
			items = append(items, []clashLine{line})
		} else if len(items) > 0 {
			items[len(items)-1] = append(items[len(items)-1], line)
		}
	}

	var nodes []Node
	var warnings []string
	for _, item := range items {
		node, warning, err := parseProxyItem(item, itemIndent)
		if err != nil {
			return nil, nil, err
		}
		if warning != "" {
			warnings = append(warnings, warning)
			continue
		}
		nodes = append(nodes, node)
	}
	return nodes, warnings, nil
}

// parseProxyItem 解析 proxies 里的一个节点（块式或单行 flow）。
func parseProxyItem(item []clashLine, itemIndent int) (Node, string, error) {
	first := item[0]
	rest := strings.TrimSpace(strings.TrimPrefix(first.text, "-"))

	fields := map[string]string{}
	if strings.HasPrefix(rest, "{") {
		// flow 写法，可能跨多行，拼到括号闭合为止。
		joined := rest
		for _, line := range item[1:] {
			if flowBalanced(joined) {
				break
			}
			joined += " " + strings.TrimSpace(line.text)
		}
		if !flowBalanced(joined) {
			return Node{}, "", fmt.Errorf("Clash YAML 第 %d 行的节点写法不完整（花括号没有闭合），文件可能已损坏", first.no)
		}
		parsed, err := parseFlowMap(joined)
		if err != nil {
			return Node{}, "", fmt.Errorf("Clash YAML 第 %d 行的节点解析失败：%v", first.no, err)
		}
		fields = parsed
	} else {
		// 块式写法：第一行可能直接带第一个字段，其余字段缩进一层，
		// 嵌套结构（ws-opts 等）再缩进。先解析成通用树，再展开。
		var norm []clashLine
		if rest != "" {
			// 第一个字段的虚拟缩进与后续字段对齐（通常是 itemIndent+2）。
			fieldIndent := itemIndent + 2
			minIndent := -1
			for _, line := range item[1:] {
				if line.indent > itemIndent && (minIndent < 0 || line.indent < minIndent) {
					minIndent = line.indent
				}
			}
			if minIndent > 0 {
				fieldIndent = minIndent
			}
			norm = append(norm, clashLine{no: first.no, indent: fieldIndent, text: rest})
		}
		norm = append(norm, item[1:]...)
		if len(norm) > 0 {
			tree, _ := parseBlockMap(norm, 0, norm[0].indent)
			fields = flattenClashFields(tree)
		}
	}
	return nodeFromClashFields(fields, first.no)
}

// parseFlowProxies 解析 proxies: [{...}, {...}] 单行写法。
func parseFlowProxies(inline string) ([]Node, []string, error) {
	if !flowBalanced(inline) {
		return nil, nil, fmt.Errorf("Clash YAML 的 proxies 单行写法不完整（括号没有闭合），文件可能已损坏")
	}
	var nodes []Node
	var warnings []string
	for _, chunk := range extractFlowMaps(inline) {
		fields, err := parseFlowMap(chunk)
		if err != nil {
			return nil, nil, fmt.Errorf("Clash YAML 的 proxies 解析失败：%v", err)
		}
		node, warning, err := nodeFromClashFields(fields, 0)
		if err != nil {
			return nil, nil, err
		}
		if warning != "" {
			warnings = append(warnings, warning)
			continue
		}
		nodes = append(nodes, node)
	}
	return nodes, warnings, nil
}

// nodeFromClashFields 把提取到的字段组装成 Node；缺关键字段时返回 warning 跳过。
func nodeFromClashFields(fields map[string]string, lineNo int) (Node, string, error) {
	where := "Clash 节点"
	if lineNo > 0 {
		where = fmt.Sprintf("Clash YAML 第 %d 行的节点", lineNo)
	}
	protocol := strings.TrimSpace(fields["type"])
	server := strings.TrimSpace(fields["server"])
	portStr := strings.TrimSpace(fields["port"])
	if protocol == "" || server == "" || portStr == "" {
		return Node{}, where + "缺少协议/服务器/端口，已跳过", nil
	}
	port, err := parsePort(portStr)
	if err != nil {
		return Node{}, where + err.Error() + "，已跳过", nil
	}
	name := strings.TrimSpace(fields["name"])
	if name == "" {
		name = defaultNodeName(protocol, server, port)
	}
	params := map[string]string{}
	for key, value := range fields {
		switch key {
		case "name", "type", "server", "port":
			continue
		}
		if value != "" {
			params[key] = value
		}
	}
	return Node{
		Name:     name,
		Protocol: protocol,
		Server:   server,
		Port:     port,
		Params:   params,
	}, "", nil
}

// countSectionItems 数一个 section（proxy-groups / rules）的顶层列表项数量。
func countSectionItems(lines []clashLine, inline string) int {
	if strings.HasPrefix(inline, "[") {
		// 单行 flow 列表：数顶层逗号分隔的非空元素。
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(inline, "["), "]"))
		if inner == "" {
			return 0
		}
		return len(splitTopLevel(inner, ','))
	}
	itemIndent, ok := minItemIndent(lines)
	if !ok {
		return 0
	}
	count := 0
	for _, line := range lines {
		if line.indent == itemIndent && isListItem(line.text) {
			count++
		}
	}
	return count
}

func isListItem(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

// minItemIndent 找列表项的最小缩进（即顶层列表项的缩进）。
func minItemIndent(lines []clashLine) (int, bool) {
	min := -1
	for _, line := range lines {
		if isListItem(line.text) && (min < 0 || line.indent < min) {
			min = line.indent
		}
	}
	return min, min >= 0
}

// splitYAMLField 拆 "key: value"，value 做标量清理。
func splitYAMLField(text string) (key, value string, ok bool) {
	key, raw, ok := splitYAMLFieldRaw(text)
	if !ok {
		return "", "", false
	}
	return key, parseYAMLScalar(raw), true
}

// splitYAMLFieldRaw 拆 "key: value"，value 保留原文（可能是 flow
// 嵌套 {…} / […]，或空表示下面跟块式嵌套）。
func splitYAMLFieldRaw(text string) (key, value string, ok bool) {
	idx := strings.Index(text, ":")
	if idx <= 0 {
		return "", "", false
	}
	key = strings.TrimSpace(text[:idx])
	if strings.ContainsAny(key, " \t{}[],") {
		return "", "", false
	}
	return key, strings.TrimSpace(text[idx+1:]), true
}

// parseYAMLScalar 清理 YAML 标量：去引号、去行尾注释。
func parseYAMLScalar(s string) string {
	if s == "" {
		return ""
	}
	if s[0] == '\'' && len(s) >= 2 && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if s[0] == '"' && len(s) >= 2 && s[len(s)-1] == '"' {
		if unquoted, err := strconv.Unquote(s); err == nil {
			return unquoted
		}
		return s[1 : len(s)-1]
	}
	if i := strings.Index(s, " #"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if s == "~" || s == "null" {
		return ""
	}
	return s
}

// flowBalanced 判断 flow 写法的括号和引号是否闭合。
func flowBalanced(s string) bool {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && quote == 0
}

// splitTopLevel 按分隔符切分，忽略引号和嵌套括号里的分隔符。
func splitTopLevel(s string, sep byte) []string {
	var parts []string
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		default:
			if c == sep && depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// extractFlowMaps 从 "[{...}, {...}]" 里取出每个 {...} 片段。
func extractFlowMaps(s string) []string {
	var maps []string
	depth := 0
	start := -1
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			depth--
			if depth == 0 && start >= 0 {
				maps = append(maps, s[start:i+1])
				start = -1
			}
		}
	}
	return maps
}

// parseFlowMap 解析 "{name: x, type: ss, port: 443}" 成字段表，
// 嵌套值（ws-opts: {...}、alpn: [...]）一并展开（见
// flattenClashFields）。
func parseFlowMap(s string) (map[string]string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return nil, fmt.Errorf("节点写法不是完整的 {…}")
	}
	value, err := parseFlowValue(s)
	if err != nil {
		return nil, err
	}
	tree, _ := value.(map[string]any)
	return flattenClashFields(tree), nil
}

// parseFlowValue 解析 flow 值：{…} → map[string]any，[…] → []any，
// 其余 → 标量字符串。嵌套任意层。
func parseFlowValue(s string) (any, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "{"):
		if !strings.HasSuffix(s, "}") {
			return nil, fmt.Errorf("字段写法不是完整的 {…}")
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		tree := map[string]any{}
		if inner == "" {
			return tree, nil
		}
		for _, part := range splitTopLevel(inner, ',') {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			kv := splitTopLevel(part, ':')
			if len(kv) < 2 {
				return nil, fmt.Errorf("字段「%s」缺少冒号", truncate(part))
			}
			key := parseYAMLScalar(strings.TrimSpace(kv[0]))
			value, err := parseFlowValue(strings.Join(kv[1:], ":"))
			if err != nil {
				return nil, err
			}
			if _, exists := tree[key]; !exists {
				tree[key] = value
			}
		}
		return tree, nil
	case strings.HasPrefix(s, "["):
		if !strings.HasSuffix(s, "]") {
			return nil, fmt.Errorf("字段写法不是完整的 […]")
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		var list []any
		if inner == "" {
			return list, nil
		}
		for _, part := range splitTopLevel(inner, ',') {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			value, err := parseFlowValue(part)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		return list, nil
	default:
		return parseYAMLScalar(s), nil
	}
}

// parseBlockMap 解析块式映射（从 lines[i] 起、缩进为 indent），
// 返回通用树与下一行下标。值可以是标量、flow {…}/[…]、块式
// 嵌套映射或块式列表。解析不了的行跳过，不报错（未知结构忽略）。
func parseBlockMap(lines []clashLine, i, indent int) (map[string]any, int) {
	tree := map[string]any{}
	for i < len(lines) {
		line := lines[i]
		if line.indent < indent {
			break
		}
		if line.indent > indent || isListItem(line.text) {
			i++ // 游离的深缩进行/列表项，忽略
			continue
		}
		key, raw, ok := splitYAMLFieldRaw(line.text)
		i++
		if !ok {
			continue
		}
		var value any
		switch {
		case raw != "":
			// 标量或 flow（可能跨多行）；flow 后可能跟行尾注释，
			// 截到闭合处。
			if raw[0] == '{' || raw[0] == '[' {
				for !flowBalanced(raw) && i < len(lines) {
					raw += " " + strings.TrimSpace(lines[i].text)
					i++
				}
				if end := flowValueEnd(raw); end > 0 {
					raw = raw[:end]
				}
				parsed, err := parseFlowValue(raw)
				if err == nil {
					value = parsed
				} else {
					value = ""
				}
			} else {
				value = parseYAMLScalar(raw)
			}
			// 标量/flow 值下面若还有更深缩进行（未知结构），跳过。
			for i < len(lines) && lines[i].indent > indent {
				i++
			}
		case i < len(lines) && lines[i].indent > indent:
			childIndent := lines[i].indent
			if isListItem(lines[i].text) {
				value, i = parseBlockList(lines, i, childIndent)
			} else {
				value, i = parseBlockMap(lines, i, childIndent)
			}
		case i < len(lines) && lines[i].indent == indent && isListItem(lines[i].text):
			// YAML 允许序列与键同缩进：alpn:\n- h2
			value, i = parseBlockList(lines, i, indent)
		default:
			value = ""
		}
		if _, exists := tree[key]; !exists {
			tree[key] = value
		}
	}
	return tree, i
}

// parseBlockList 解析块式列表（缩进为 indent 的 "- " 项）。
// 项可以是标量、flow 值、块式映射或嵌套列表。
func parseBlockList(lines []clashLine, i, indent int) ([]any, int) {
	var list []any
	for i < len(lines) && lines[i].indent == indent && isListItem(lines[i].text) {
		rest := strings.TrimSpace(strings.TrimPrefix(lines[i].text, "-"))
		i++
		switch {
		case rest == "":
			if i < len(lines) && lines[i].indent > indent {
				if isListItem(lines[i].text) {
					var sub []any
					sub, i = parseBlockList(lines, i, lines[i].indent)
					list = append(list, sub)
				} else {
					var sub map[string]any
					sub, i = parseBlockMap(lines, i, lines[i].indent)
					list = append(list, sub)
				}
			} else {
				list = append(list, "")
			}
		case rest[0] == '{' || rest[0] == '[':
			joined := rest
			for i < len(lines) && !flowBalanced(joined) {
				joined += " " + strings.TrimSpace(lines[i].text)
				i++
			}
			if end := flowValueEnd(joined); end > 0 {
				joined = joined[:end]
			}
			if parsed, err := parseFlowValue(joined); err == nil {
				list = append(list, parsed)
			} else {
				list = append(list, "")
			}
		case isBlockMapStart(rest):
			// "- key: value" 开头的映射项：拼上后续深缩进行一起解析。
			norm := []clashLine{{indent: indent + 2, text: rest}}
			for i < len(lines) && lines[i].indent > indent {
				norm = append(norm, lines[i])
				i++
			}
			fieldIndent := indent + 2
			for _, line := range norm[1:] {
				if line.indent < fieldIndent {
					fieldIndent = line.indent
				}
			}
			norm[0].indent = fieldIndent
			sub, _ := parseBlockMap(norm, 0, fieldIndent)
			list = append(list, sub)
		default:
			list = append(list, parseYAMLScalar(rest))
			for i < len(lines) && lines[i].indent > indent {
				i++
			}
		}
	}
	return list, i
}

// isBlockMapStart 判断列表项内容是不是 "key: value" 形式的映射开头
// （冒号后须有空格或行尾，避免把 https://… 之类标量误判）。
func isBlockMapStart(rest string) bool {
	idx := strings.Index(rest, ":")
	if idx <= 0 {
		return false
	}
	if idx+1 < len(rest) && rest[idx+1] != ' ' {
		return false
	}
	key := strings.TrimSpace(rest[:idx])
	return !strings.ContainsAny(key, " \t{}[],/")
}

// flowValueEnd 返回 flow 值（{…} 或 […]）闭合位置的下一字节下标，
// 未闭合返回 -1。用于截掉 flow 值后面的行尾注释。
func flowValueEnd(s string) int {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return i + 1
			}
			if depth < 0 {
				return -1
			}
		}
	}
	return -1
}

// flattenClashFields 把节点通用树展开成扁平字段表：顶层标量原样
// 保留，标量列表（如 alpn、host）转逗号串，已知嵌套 opts 展开
// 成 singboxgen 识别的键，未知嵌套（smux 等）忽略。
func flattenClashFields(tree map[string]any) map[string]string {
	fields := map[string]string{}
	headers := map[string]string{}
	setIfEmpty := func(key, value string) {
		if value != "" && fields[key] == "" {
			fields[key] = value
		}
	}
	mergeHeaders := func(value any) {
		for name, headerValue := range asHeaders(value) {
			if strings.EqualFold(name, "host") {
				name = "Host"
			}
			if _, exists := headers[name]; !exists && headerValue != "" {
				headers[name] = headerValue
			}
		}
	}

	for key, value := range tree {
		switch v := value.(type) {
		case string:
			fields[key] = v
		case []any:
			if list := asStringList(v); len(list) > 0 {
				fields[key] = strings.Join(list, ",")
			}
		}
	}

	if opts, ok := tree["ws-opts"].(map[string]any); ok {
		setIfEmpty("path", asString(opts["path"]))
		setIfEmpty("host", asString(opts["host"]))
		setIfEmpty("max-early-data", asString(opts["max-early-data"]))
		setIfEmpty("early-data-header-name", asString(opts["early-data-header-name"]))
		mergeHeaders(opts["headers"])
	}
	if opts, ok := tree["grpc-opts"].(map[string]any); ok {
		setIfEmpty("grpc-service-name", firstNonEmpty(
			asString(opts["grpc-service-name"]),
			asString(opts["service-name"]),
			asString(opts["serviceName"]),
		))
	}
	if opts, ok := tree["h2-opts"].(map[string]any); ok {
		setIfEmpty("path", asString(opts["path"]))
		setIfEmpty("host", strings.Join(asStringList(opts["host"]), ","))
		mergeHeaders(opts["headers"])
	}
	if opts, ok := tree["http-opts"].(map[string]any); ok {
		// Clash 的 http-opts path/host 是列表，sing-box 只用单个
		// path 与 host 列表：path 取第一个，host 全保留。
		setIfEmpty("path", asString(opts["path"]))
		setIfEmpty("host", strings.Join(asStringList(opts["host"]), ","))
		mergeHeaders(opts["headers"])
	}
	if opts, ok := tree["httpupgrade-opts"].(map[string]any); ok {
		setIfEmpty("path", asString(opts["path"]))
		setIfEmpty("host", asString(opts["host"]))
		mergeHeaders(opts["headers"])
	}
	if opts, ok := tree["reality-opts"].(map[string]any); ok {
		// 有 reality-opts 即 Reality 节点：置 security=reality，
		// 公钥缺失时由 singboxgen 明示跳过，不降级成普通 TLS。
		fields["security"] = "reality"
		setIfEmpty("public-key", asString(opts["public-key"]))
		setIfEmpty("short-id", asString(opts["short-id"]))
	}
	if opts, ok := tree["plugin-opts"].(map[string]any); ok {
		setIfEmpty("plugin_opts", formatPluginOpts(fields["plugin"], opts))
	}
	// plugin-opts 也可能是已拼好的字符串形式。
	setIfEmpty("plugin_opts", fields["plugin-opts"])
	delete(fields, "plugin-opts")

	if len(headers) > 0 {
		if encoded, err := json.Marshal(headers); err == nil {
			setIfEmpty("headers", string(encoded))
		}
		setIfEmpty("host", headers["Host"])
	}
	return fields
}

// asString 取标量字符串；列表取第一个非空标量；其余返回空。
func asString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// asStringList 取标量列表；单个标量视为单元素列表。
func asStringList(value any) []string {
	switch v := value.(type) {
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case []any:
		var list []string
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				list = append(list, s)
			}
		}
		return list
	}
	return nil
}

// asHeaders 取 headers 映射；值是列表时（如 http-opts 的
// User-Agent: [x]）用 ", " 连接。
func asHeaders(value any) map[string]string {
	opts, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	headers := map[string]string{}
	for name, headerValue := range opts {
		if list := asStringList(headerValue); len(list) > 0 {
			headers[name] = strings.Join(list, ", ")
		}
	}
	return headers
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// formatPluginOpts 把 Clash plugin-opts 映射转成 SIP003 插件参数串
// （k=v;k=v，布尔 true 写成单独 flag、false 省略）。obfs 的
// mode/host 按 obfs-local 的 SIP003 写法转成 obfs/obfs-host；
// v2ray-plugin 的 mode/host/path/tls/mux 等原样保留。键序确定：
// 常见键优先，其余按字典序。
func formatPluginOpts(plugin string, opts map[string]any) string {
	rename := map[string]string{}
	if plugin == "obfs" || plugin == "obfs-local" {
		rename["mode"] = "obfs"
		rename["host"] = "obfs-host"
	}
	keys := make([]string, 0, len(opts))
	for key := range opts {
		keys = append(keys, key)
	}
	priority := map[string]int{
		"mode": 0, "obfs": 0, "host": 1, "obfs-host": 1,
		"path": 2, "tls": 3, "mux": 4,
	}
	sort.Slice(keys, func(a, b int) bool {
		pa, oka := priority[keys[a]]
		pb, okb := priority[keys[b]]
		if oka && okb {
			return pa < pb
		}
		if oka != okb {
			return oka
		}
		return keys[a] < keys[b]
	})
	var parts []string
	for _, key := range keys {
		outKey := key
		if renamed, ok := rename[key]; ok {
			outKey = renamed
		}
		value := asString(opts[key])
		if list := asStringList(opts[key]); len(list) > 1 {
			value = strings.Join(list, ",")
		}
		switch {
		case value == "" || strings.EqualFold(value, "false"):
			continue
		case strings.EqualFold(value, "true"):
			parts = append(parts, outKey)
		default:
			parts = append(parts, outKey+"="+escapePluginOptValue(value))
		}
	}
	return strings.Join(parts, ";")
}

// escapePluginOptValue 按 SIP003 规则转义插件参数值里的 \ ; =。
func escapePluginOptValue(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, ";", `\;`, "=", `\=`)
	return replacer.Replace(value)
}
