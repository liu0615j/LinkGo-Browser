package configimport

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// sing-box JSON 订阅：{"outbounds":[...]}，也兼容顶层数组、
// {"proxies":[...]}（Clash JSON 形态，字段按 Clash 习惯读）。
// 非节点出站（direct/block/dns/selector/urltest 等）跳过并计数。

var nonNodeOutboundTypes = map[string]bool{
	"direct": true, "block": true, "dns": true, "selector": true,
	"urltest": true, "fallback": true, "loadbalance": true,
	"compatible": true, "pass": true, "reject": true, "reject-drop": true,
}

// looksLikeJSON 判断内容是否以 JSON 对象/数组开头。
func looksLikeJSON(text string) bool {
	t := strings.TrimSpace(text)
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

// parseSingBoxJSON 解析 sing-box JSON / Clash JSON。
func parseSingBoxJSON(name string, content []byte) (*Profile, error) {
	var root any
	if err := json.Unmarshal(content, &root); err != nil {
		return nil, fmt.Errorf("这份 JSON 内容解析失败，文件可能已损坏")
	}
	var items []any
	clashStyle := false
	switch v := root.(type) {
	case []any:
		items = v
	case map[string]any:
		if arr, ok := v["outbounds"].([]any); ok {
			items = arr
		} else if arr, ok := v["proxies"].([]any); ok {
			items = arr
			clashStyle = true
		} else if arr, ok := v["endpoints"].([]any); ok {
			items = arr
		}
	}
	if items == nil {
		return nil, fmt.Errorf("这份 JSON 里没有 outbounds（节点列表），不像是 sing-box 订阅")
	}
	var nodes []Node
	var warnings []string
	skippedNonNode := 0
	for i, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("第 %d 个出站格式不对，已跳过", i+1))
			continue
		}
		typ := strings.ToLower(jsonStr(obj, "type"))
		if nonNodeOutboundTypes[typ] {
			skippedNonNode++
			continue
		}
		node, warn := nodeFromJSONOutbound(obj, typ, clashStyle)
		if warn != "" {
			warnings = append(warnings, warn)
			continue
		}
		nodes = append(nodes, node)
	}
	if skippedNonNode > 0 {
		warnings = append(warnings, fmt.Sprintf("跳过 %d 个非节点出站（direct/selector 等分组与直连项）", skippedNonNode))
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("这份 JSON 里没有可用的节点（outbounds 为空或全是非节点出站）")
	}
	format := SourceSingBoxJSON
	if clashStyle {
		format = SourceClashYAML
	}
	return &Profile{Name: name, Source: format, DetectedFormat: format, Nodes: nodes, Warnings: warnings}, nil
}

func nodeFromJSONOutbound(obj map[string]any, typ string, clashStyle bool) (Node, string) {
	protocol := typ
	switch protocol {
	case "shadowsocks":
		protocol = "ss"
	case "socks":
		protocol = "socks5"
	case "hy2":
		protocol = "hysteria2"
	}
	server := jsonStr(obj, "server")
	port := jsonInt(obj, "server_port")
	if port == 0 {
		port = jsonInt(obj, "port")
	}
	name := jsonStr(obj, "tag")
	if name == "" {
		name = jsonStr(obj, "name")
	}
	if protocol == "" || server == "" || port < 1 || port > 65535 {
		label := name
		if label == "" {
			label = typ
		}
		return Node{}, fmt.Sprintf("JSON 节点「%s」缺少协议/服务器/端口，已跳过", label)
	}
	if name == "" {
		name = defaultNodeName(protocol, server, port)
	}
	params := map[string]string{}
	set := func(key string, value string) {
		if strings.TrimSpace(value) != "" {
			params[key] = value
		}
	}
	// 通用标量字段原样带上（键名与 singboxgen 识别的一致）。
	for _, key := range []string{
		"uuid", "password", "username", "method", "cipher", "flow",
		"plugin", "plugin_opts", "auth_str", "congestion_control",
		"udp_relay_mode", "heartbeat", "network", "sni", "servername",
		"alpn", "fingerprint", "client-fingerprint", "path", "host",
		"security", "encryption", "alter_id", "alterId",
	} {
		set(key, jsonStr(obj, key))
	}
	if v := jsonInt(obj, "up_mbps"); v > 0 {
		set("up", strconv.Itoa(v))
	}
	if v := jsonInt(obj, "down_mbps"); v > 0 {
		set("down", strconv.Itoa(v))
	}
	if v, ok := obj["zero_rtt_handshake"].(bool); ok && v {
		set("zero_rtt_handshake", "true")
	}
	// hysteria2 obfs 对象。
	if obfs, ok := obj["obfs"].(map[string]any); ok {
		set("obfs", jsonStr(obfs, "type"))
		set("obfs-password", jsonStr(obfs, "password"))
	} else {
		set("obfs", jsonStr(obj, "obfs"))
		set("obfs-password", jsonStr(obj, "obfs-password"))
	}
	// TLS 对象。
	if tlsObj, ok := obj["tls"].(map[string]any); ok {
		set("tls", "true")
		set("sni", jsonStr(tlsObj, "server_name"))
		if v, ok := tlsObj["insecure"].(bool); ok && v {
			set("insecure", "true")
		}
		if arr, ok := tlsObj["alpn"].([]any); ok {
			var parts []string
			for _, a := range arr {
				if s, ok := a.(string); ok && s != "" {
					parts = append(parts, s)
				}
			}
			set("alpn", strings.Join(parts, ","))
		}
		if utls, ok := tlsObj["utls"].(map[string]any); ok {
			set("client-fingerprint", jsonStr(utls, "fingerprint"))
		}
		if reality, ok := tlsObj["reality"].(map[string]any); ok {
			if v, ok := reality["enabled"].(bool); !ok || v {
				params["security"] = "reality"
				set("public-key", jsonStr(reality, "public_key"))
				set("short-id", jsonStr(reality, "short_id"))
			}
		}
	} else if v, ok := obj["tls"].(bool); ok && v {
		set("tls", "true")
	}
	if v, ok := obj["skip-cert-verify"].(bool); ok && v {
		set("insecure", "true")
	}
	// 传输对象。
	if tr, ok := obj["transport"].(map[string]any); ok {
		set("type", jsonStr(tr, "type"))
		set("network", jsonStr(tr, "type"))
		set("path", jsonStr(tr, "path"))
		set("grpc-service-name", jsonStr(tr, "service_name"))
		switch host := tr["host"].(type) {
		case string:
			set("host", host)
		case []any:
			var parts []string
			for _, h := range host {
				if s, ok := h.(string); ok && s != "" {
					parts = append(parts, s)
				}
			}
			set("host", strings.Join(parts, ","))
		}
		if headers, ok := tr["headers"].(map[string]any); ok && len(headers) > 0 {
			flat := map[string]string{}
			for k, hv := range headers {
				if s, ok := hv.(string); ok && s != "" {
					flat[k] = s
				}
			}
			if len(flat) > 0 {
				if encoded, err := json.Marshal(flat); err == nil {
					set("headers", string(encoded))
				}
				for k, v := range flat {
					if strings.EqualFold(k, "host") {
						set("host", v)
					}
				}
			}
		}
		if v := jsonInt(tr, "max_early_data"); v > 0 {
			set("max-early-data", strconv.Itoa(v))
		}
		set("early-data-header-name", jsonStr(tr, "early_data_header_name"))
	}
	// Clash JSON 的 ws-opts 等嵌套：复用 Clash 展开逻辑补齐。
	if clashStyle {
		for k, v := range flattenClashFields(jsonToClashTree(obj)) {
			if _, exists := params[k]; !exists && v != "" {
				params[k] = v
			}
		}
	}
	return Node{Name: name, Protocol: protocol, Server: server, Port: port, Params: params}, ""
}

// jsonToClashTree 把 JSON 对象转成 flattenClashFields 用的通用树
// （标量转字符串）。
func jsonToClashTree(obj map[string]any) map[string]any {
	tree := map[string]any{}
	for k, v := range obj {
		tree[k] = jsonValueToTree(v)
	}
	return tree
}

func jsonValueToTree(v any) any {
	switch value := v.(type) {
	case map[string]any:
		return jsonToClashTree(value)
	case []any:
		out := make([]any, 0, len(value))
		for _, item := range value {
			out = append(out, jsonValueToTree(item))
		}
		return out
	case string:
		return value
	case bool:
		return strconv.FormatBool(value)
	case float64:
		if value == float64(int64(value)) {
			return strconv.FormatInt(int64(value), 10)
		}
		return strconv.FormatFloat(value, 'f', -1, 64)
	case nil:
		return ""
	default:
		return fmt.Sprint(value)
	}
}

func jsonStr(obj map[string]any, key string) string {
	switch v := obj[key].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	case []any:
		var parts []string
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	}
	return ""
}

func jsonInt(obj map[string]any, key string) int {
	switch v := obj[key].(type) {
	case float64:
		return int(v)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(v))
		return n
	}
	return 0
}
