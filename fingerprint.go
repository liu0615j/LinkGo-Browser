package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
)

// 国家 -> 语言/时区。按节点名字猜国家（国旗或中文/英文地名），
// 猜不到就用英文+纽约，界面上会标“国家是按名字猜的”。
type localeInfo struct {
	Country   string
	Language  string
	Languages []string
	Timezone  string
	TZOffset  int // getTimezoneOffset 分钟
}

var locales = map[string]localeInfo{
	"香港":    {"香港", "zh-HK", []string{"zh-HK", "zh", "en"}, "Asia/Hong_Kong", -480},
	"台湾":    {"台湾", "zh-TW", []string{"zh-TW", "zh", "en"}, "Asia/Taipei", -480},
	"中国":    {"中国", "zh-CN", []string{"zh-CN", "zh"}, "Asia/Shanghai", -480},
	"日本":    {"日本", "ja-JP", []string{"ja-JP", "ja", "en"}, "Asia/Tokyo", -540},
	"韩国":    {"韩国", "ko-KR", []string{"ko-KR", "ko", "en"}, "Asia/Seoul", -540},
	"新加坡":   {"新加坡", "en-SG", []string{"en-SG", "en", "zh-CN"}, "Asia/Singapore", -480},
	"美国":    {"美国", "en-US", []string{"en-US", "en"}, "America/New_York", 300},
	"英国":    {"英国", "en-GB", []string{"en-GB", "en"}, "Europe/London", 0},
	"德国":    {"德国", "de-DE", []string{"de-DE", "de", "en"}, "Europe/Berlin", -60},
	"法国":    {"法国", "fr-FR", []string{"fr-FR", "fr", "en"}, "Europe/Paris", -60},
	"荷兰":    {"荷兰", "nl-NL", []string{"nl-NL", "nl", "en"}, "Europe/Amsterdam", -60},
	"加拿大":   {"加拿大", "en-CA", []string{"en-CA", "en", "fr"}, "America/Toronto", 300},
	"澳大利亚":  {"澳大利亚", "en-AU", []string{"en-AU", "en"}, "Australia/Sydney", -600},
	"印度":    {"印度", "en-IN", []string{"en-IN", "en", "hi"}, "Asia/Kolkata", -330},
	"泰国":    {"泰国", "th-TH", []string{"th-TH", "th", "en"}, "Asia/Bangkok", -420},
	"越南":    {"越南", "vi-VN", []string{"vi-VN", "vi", "en"}, "Asia/Ho_Chi_Minh", -420},
	"菲律宾":   {"菲律宾", "en-PH", []string{"en-PH", "en"}, "Asia/Manila", -480},
	"马来西亚":  {"马来西亚", "ms-MY", []string{"ms-MY", "ms", "en"}, "Asia/Kuala_Lumpur", -480},
	"印度尼西亚": {"印度尼西亚", "id-ID", []string{"id-ID", "id", "en"}, "Asia/Jakarta", -420},
	"俄罗斯":   {"俄罗斯", "ru-RU", []string{"ru-RU", "ru", "en"}, "Europe/Moscow", -180},
	"巴西":    {"巴西", "pt-BR", []string{"pt-BR", "pt", "en"}, "America/Sao_Paulo", 180},
	"土耳其":   {"土耳其", "tr-TR", []string{"tr-TR", "tr", "en"}, "Europe/Istanbul", -180},
	"阿联酋":   {"阿联酋", "en-AE", []string{"en-AE", "en", "ar"}, "Asia/Dubai", -240},
}

var countryKeywords = []struct {
	country string
	keys    []string
}{
	{"香港", []string{"🇭🇰", "香港", "hong kong", "hongkong", "hk"}},
	{"台湾", []string{"🇹🇼", "台湾", "taiwan", "tw"}},
	{"日本", []string{"🇯🇵", "日本", "东京", "大阪", "japan", "tokyo", "jp"}},
	{"韩国", []string{"🇰🇷", "韩国", "首尔", "korea", "seoul", "kr"}},
	{"新加坡", []string{"🇸🇬", "新加坡", "狮城", "singapore", "sg"}},
	{"美国", []string{"🇺🇸", "美国", "洛杉矶", "纽约", "硅谷", "圣何塞", "达拉斯", "芝加哥", "西雅图", "usa", "united states", "los angeles", "new york", "us"}},
	{"英国", []string{"🇬🇧", "英国", "伦敦", "united kingdom", "london", "uk"}},
	{"德国", []string{"🇩🇪", "德国", "法兰克福", "germany", "frankfurt", "de"}},
	{"法国", []string{"🇫🇷", "法国", "巴黎", "france", "paris", "fr"}},
	{"荷兰", []string{"🇳🇱", "荷兰", "阿姆斯特丹", "netherlands", "amsterdam", "nl"}},
	{"加拿大", []string{"🇨🇦", "加拿大", "多伦多", "温哥华", "canada", "toronto", "ca"}},
	{"澳大利亚", []string{"🇦🇺", "澳大利亚", "澳洲", "悉尼", "australia", "sydney", "au"}},
	{"印度", []string{"🇮🇳", "印度", "孟买", "india", "mumbai", "in"}},
	{"泰国", []string{"🇹🇭", "泰国", "曼谷", "thailand", "bangkok", "th"}},
	{"越南", []string{"🇻🇳", "越南", "vietnam", "vn"}},
	{"菲律宾", []string{"🇵🇭", "菲律宾", "马尼拉", "philippines", "manila", "ph"}},
	{"马来西亚", []string{"🇲🇾", "马来西亚", "吉隆坡", "malaysia", "my"}},
	{"印度尼西亚", []string{"🇮🇩", "印尼", "印度尼西亚", "雅加达", "indonesia", "jakarta", "id"}},
	{"俄罗斯", []string{"🇷🇺", "俄罗斯", "莫斯科", "russia", "moscow", "ru"}},
	{"巴西", []string{"🇧🇷", "巴西", "圣保罗", "brazil", "br"}},
	{"土耳其", []string{"🇹🇷", "土耳其", "伊斯坦布尔", "turkey", "tr"}},
	{"阿联酋", []string{"🇦🇪", "阿联酋", "迪拜", "dubai", "ae"}},
	{"中国", []string{"🇨🇳", "中国", "国内", "china", "cn"}},
}

// guessCountry 按节点名猜国家，猜不到返回空串。
func guessCountry(nodeName string) string {
	lower := strings.ToLower(nodeName)
	for _, ck := range countryKeywords {
		for _, k := range ck.keys {
			if len(k) <= 2 && isASCII(k) {
				// 两字母代码要独立成词，避免误伤（如 "us" 出现在别的名字里）。
				if containsWord(lower, k) {
					return ck.country
				}
				continue
			}
			if strings.Contains(lower, k) {
				return ck.country
			}
		}
	}
	return ""
}

func isASCII(s string) bool {
	for _, r := range s {
		if r > 127 {
			return false
		}
	}
	return true
}

func containsWord(s, w string) bool {
	for i := 0; i+len(w) <= len(s); i++ {
		if s[i:i+len(w)] != w {
			continue
		}
		beforeOK := i == 0 || !isWordByte(s[i-1])
		afterOK := i+len(w) == len(s) || !isWordByte(s[i+len(w)])
		if beforeOK && afterOK {
			return true
		}
	}
	return false
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func localeFor(country string) localeInfo {
	if li, ok := locales[country]; ok {
		return li
	}
	return localeInfo{"", "en-US", []string{"en-US", "en"}, "America/New_York", 300}
}

var screens = [][2]int{
	{1920, 1080}, {1920, 1080}, {1366, 768}, {1536, 864},
	{1440, 900}, {2560, 1440}, {1600, 900}, {1280, 720}, {1680, 1050},
}

var gpus = [][2]string{
	{"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
	{"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"},
	{"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER Direct3D11 vs_5_0 ps_5_0, D3D11)"},
	{"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
	{"Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"},
	{"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
}

func randInt(n int) int {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.LittleEndian.Uint32(b[:]) % uint32(n))
}

func pick[T any](list []T) T { return list[randInt(len(list))] }

// newFingerprint 为新环境生成一套固定指纹。语言/时区跟节点国家走。
func newFingerprint(country string) Fingerprint {
	li := localeFor(country)
	chromeVer := 128 + randInt(5) // 128-132
	scr := pick(screens)
	gpu := pick(gpus)
	return Fingerprint{
		UserAgent: fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36", chromeVer),
		Platform:  "Win32",
		ScreenW:   scr[0], ScreenH: scr[1],
		Language: li.Language, Languages: li.Languages,
		Timezone: li.Timezone, TZOffsetMin: li.TZOffset,
		CPUCores:    pick([]int{4, 6, 8, 8, 12, 16}),
		MemoryGB:    pick([]int{4, 8, 8, 16}),
		WebGLVendor: gpu[0], WebGLRenderer: gpu[1],
		CanvasSeed: 1 + randInt(1000000),
		AudioSeed:  1 + randInt(1000000),
	}
}

// exitLocCountry 把实测出口地区代码（Cloudflare trace 的 loc，如 HK）
// 换成中文国家/地区名。认不出的返回空串，提示里就只显示代码。
var exitLocCountry = map[string]string{
	"HK": "香港", "TW": "台湾", "CN": "中国", "JP": "日本", "KR": "韩国",
	"SG": "新加坡", "US": "美国", "GB": "英国", "DE": "德国", "FR": "法国",
	"NL": "荷兰", "CA": "加拿大", "AU": "澳大利亚", "IN": "印度", "TH": "泰国",
	"VN": "越南", "PH": "菲律宾", "MY": "马来西亚", "ID": "印度尼西亚",
	"RU": "俄罗斯", "BR": "巴西", "TR": "土耳其", "AE": "阿联酋",
}

func countryNameOfLoc(loc string) string {
	return exitLocCountry[strings.ToUpper(strings.TrimSpace(loc))]
}

// applyLocaleToFingerprint 把语言/时区改成某国家的，其余指纹不动。
// 只对从未成功打开过的环境用（按实测出口修正）；已用过的不擅自改。
func applyLocaleToFingerprint(fp *Fingerprint, country string) {
	li := localeFor(country)
	fp.Language = li.Language
	fp.Languages = li.Languages
	fp.Timezone = li.Timezone
	fp.TZOffsetMin = li.TZOffset
}
