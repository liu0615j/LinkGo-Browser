package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 登录状态标记：环境都关着时，面板也要能看出哪个环境登着账号。
//
// 检测依据：只读浏览器用户目录里 Cookies 数据库的活记录，
// 只看 host_key（域名）、name（Cookie 名）和 expires_utc
// （过期时间），绝不读、不记、不显示 Cookie 的值和密码。
// 命中下面名单里「域名 + 登录 Cookie 名」且没过期，就算
// 「有登录数据」。在网站里退出登录后，网站会清掉这些
// Cookie，标记跟着消失；重置环境删掉整个目录，标记立即消失。
//
// 名单（域名后缀 → 该站登录 Cookie 名；只打开过、没登录时
// 网站放的普通 Cookie 如 Google 的 NID/CONSENT、哔哩哔哩的
// buvid3 不在名单里，不会误标）：
//   - google.com / youtube.com：SID、HSID、SSID、APISID、
//     SAPISID、__Secure-1PSID、__Secure-3PSID、
//     __Secure-1PAPISID、__Secure-3PAPISID、LOGIN_INFO(YouTube)
//   - facebook.com：c_user、xs；instagram.com：sessionid、ds_user_id
//   - x.com / twitter.com：auth_token
//   - tiktok.com / douyin.com：sessionid、sessionid_ss、sid_tt、sid_guard
//   - github.com：user_session、__Host-user_session_same_site
//   - microsoftonline.com：ESTSAUTH、ESTSAUTHPERSISTENT
//   - apple.com：myacinfo；amazon.*：at-main、x-main
//   - netflix.com：NetflixId、SecureNetflixId；twitch.tv：auth-token
//   - baidu.com：BDUSS、STOKEN；bilibili.com：SESSDATA、DedeUserID
//   - weibo.com / weibo.cn：SUB、SUBP；zhihu.com：z_c0
//   - jd.com：pt_key、pin；taobao.com / tmall.com：tracknick、lgc
//   - xiaohongshu.com：web_session；kuaishou.com：passToken
//   - qq.com：p_skey、skey
//   - muse.ai：hatch_sess（会话 Cookie 也算，见下）
//   - claude.ai：sessionKey
//   - chatgpt.com：__Secure-next-auth.session-token（含分片 .0/.1）
//
// 微信网页版（wx.qq.com）故意不加：关浏览器就要重新扫码是
// 微信自身设计，标记「未登录」与实际一致，加了会假标有登录。
//
// 例外：muse.ai 的 hatch_sess 即使是会话 Cookie
// （expires_utc=0）也算有登录数据——tai 2026-12-24 真机
// 实测关浏览器再打开 Muse 不用重新登录，登录态实际留着，
// 按会话 Cookie 排除会漏标。退出登录后网站清掉该 Cookie，
// 标记照样消失。其余规则的会话 Cookie 仍不算。
//
// 边界（如实说）：登录态只存在 localStorage / IndexedDB 里、
// 不走 Cookie 的网站（比如 Discord、Telegram 网页版）检测
// 不到，会漏标「未登录」；名单外的网站同理。个别网站退出后
// 还留着登录 Cookie 的，标记会多留一会儿，点「重置」保证清干净。
//
// 实现：不引 SQLite 驱动（单文件、零依赖），自己只读解析
// SQLite 文件格式的表 B 树活记录——已删除记录残留在空闲页
// 里的旧字节不会被读到，所以退出登录后标记能消失。文件先
// 整个读进内存再解析（只读副本），不锁、不写 Cookies 文件；
// 环境开着时 Chrome 占着文件读不了，就退回上次已知状态。
// -wal 文件里还没合并的最新页一并覆盖解析，刚登录/刚退出
// 也能及时反映。检测结果只进面板状态接口，不进日志。

type loginCookieRule struct {
	hostSuffix string   // 域名后缀，如 "google.com"（匹配 .google.com、accounts.google.com）
	names      []string // 该域名下的登录 Cookie 名
	// allowSession 为 true 时，会话 Cookie（expires_utc=0）
	// 也算有登录数据。仅 muse.ai 一条（见文件头注释）。
	allowSession bool
}

var loginCookieRules = []loginCookieRule{
	{"google.com", []string{"SID", "HSID", "SSID", "APISID", "SAPISID",
		"__Secure-1PSID", "__Secure-3PSID", "__Secure-1PAPISID", "__Secure-3PAPISID"}, false},
	{"youtube.com", []string{"SID", "HSID", "SSID", "APISID", "SAPISID",
		"__Secure-1PSID", "__Secure-3PSID", "LOGIN_INFO"}, false},
	{"facebook.com", []string{"c_user", "xs"}, false},
	{"instagram.com", []string{"sessionid", "ds_user_id"}, false},
	{"x.com", []string{"auth_token"}, false},
	{"twitter.com", []string{"auth_token"}, false},
	{"tiktok.com", []string{"sessionid", "sessionid_ss", "sid_tt"}, false},
	{"douyin.com", []string{"sessionid", "sessionid_ss", "sid_guard"}, false},
	{"github.com", []string{"user_session", "__Host-user_session_same_site"}, false},
	{"microsoftonline.com", []string{"ESTSAUTH", "ESTSAUTHPERSISTENT"}, false},
	{"apple.com", []string{"myacinfo"}, false},
	{"amazon.com", []string{"at-main", "x-main"}, false},
	{"amazon.co.jp", []string{"at-main", "x-main"}, false},
	{"amazon.co.uk", []string{"at-main", "x-main"}, false},
	{"amazon.de", []string{"at-main", "x-main"}, false},
	{"netflix.com", []string{"NetflixId", "SecureNetflixId"}, false},
	{"twitch.tv", []string{"auth-token"}, false},
	{"baidu.com", []string{"BDUSS", "STOKEN"}, false},
	{"bilibili.com", []string{"SESSDATA", "DedeUserID"}, false},
	{"weibo.com", []string{"SUB", "SUBP"}, false},
	{"weibo.cn", []string{"SUB", "SUBP"}, false},
	{"zhihu.com", []string{"z_c0"}, false},
	{"jd.com", []string{"pt_key", "pin"}, false},
	{"taobao.com", []string{"tracknick", "lgc"}, false},
	{"tmall.com", []string{"tracknick", "lgc"}, false},
	{"xiaohongshu.com", []string{"web_session"}, false},
	{"kuaishou.com", []string{"passToken"}, false},
	{"qq.com", []string{"p_skey", "skey"}, false},
	{"muse.ai", []string{"hatch_sess"}, true},
	{"claude.ai", []string{"sessionKey"}, false},
	{"chatgpt.com", []string{"__Secure-next-auth.session-token",
		"__Secure-next-auth.session-token.0",
		"__Secure-next-auth.session-token.1"}, false},
}

// loginRuleFor 返回一条 Cookie 命中的登录规则，没命中返回 nil。
func loginRuleFor(hostKey, name string) *loginCookieRule {
	host := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(hostKey)), ".")
	if host == "" || name == "" {
		return nil
	}
	for i := range loginCookieRules {
		rule := &loginCookieRules[i]
		if host != rule.hostSuffix && !strings.HasSuffix(host, "."+rule.hostSuffix) {
			continue
		}
		for _, n := range rule.names {
			if name == n {
				return rule
			}
		}
	}
	return nil
}

// isLoginCookie 判断一条 Cookie（域名+名字）是不是名单里的登录 Cookie。
func isLoginCookie(hostKey, name string) bool {
	return loginRuleFor(hostKey, name) != nil
}

// cookiesFilePaths 是 Chrome/Edge 用户目录里 Cookies 数据库的
// 常见位置（新版在 Default/Network 下，旧版在 Default 下）。
func cookiesFilePaths(profileDir string) []string {
	return []string{
		filepath.Join(profileDir, "Default", "Network", "Cookies"),
		filepath.Join(profileDir, "Default", "Cookies"),
	}
}

// detectLoginData 检测一个环境目录里有没有登录数据。
// 返回 (有没有, 检测是否成功)：目录/Cookies 文件不存在算
// 检测成功且没有（刚建、重置后就是这样）；文件读不了或
// 损坏返回成功=false，调用方退回上次已知状态，不报错刷屏。
func detectLoginData(profileDir string) (bool, bool) {
	for _, path := range cookiesFilePaths(profileDir) {
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, false // 被 Chrome 占用等，退回上次已知
		}
		wal, _ := os.ReadFile(path + "-wal") // 读不到就只看主文件
		has, ok := cookiesDBHasLogin(data, wal, time.Now())
		if !ok {
			return false, false
		}
		return has, true
	}
	return false, true // 还没打开过/刚重置，没有 Cookies 文件
}

// loginCacheEntry 按 Cookies 文件指纹（路径+大小+修改时间，
// 含 -wal）缓存检测结果，面板频繁刷新不用反复解析数据库。
type loginCacheEntry struct {
	fingerprint string
	has         bool
}

type loginDetector struct {
	mu    sync.Mutex
	cache map[string]loginCacheEntry // envID -> 上次检测
}

func (d *loginDetector) forget(envID string) {
	d.mu.Lock()
	delete(d.cache, envID)
	d.mu.Unlock()
}

// detect 带缓存的检测；fallback 是上次已知状态（存数据文件），
// 检测失败时原样返回，面板不闪烁、不报错。
func (d *loginDetector) detect(envID, profileDir string, fallback bool) bool {
	fp := cookiesFingerprint(profileDir)
	d.mu.Lock()
	if ent, ok := d.cache[envID]; ok && fp != "" && ent.fingerprint == fp {
		d.mu.Unlock()
		return ent.has
	}
	d.mu.Unlock()
	has, ok := detectLoginData(profileDir)
	if !ok {
		return fallback
	}
	if fp != "" {
		d.mu.Lock()
		if d.cache == nil {
			d.cache = map[string]loginCacheEntry{}
		}
		d.cache[envID] = loginCacheEntry{fingerprint: fp, has: has}
		d.mu.Unlock()
	}
	return has
}

func cookiesFingerprint(profileDir string) string {
	for _, path := range cookiesFilePaths(profileDir) {
		st, err := os.Stat(path)
		if err != nil {
			continue
		}
		fp := path + "|" + st.ModTime().String() + "|" + itoa64(st.Size())
		if wst, werr := os.Stat(path + "-wal"); werr == nil {
			fp += "|" + wst.ModTime().String() + "|" + itoa64(wst.Size())
		}
		return fp
	}
	return ""
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// ---- 最小 SQLite 只读解析（只读表 B 树活记录的指定列）----

type sqliteDB struct {
	pageSize int
	reserved int // 每页尾部保留字节数
	pages    map[int][]byte
}

func openSQLite(data, wal []byte) (*sqliteDB, bool) {
	if len(data) < 100 || string(data[:16]) != "SQLite format 3\x00" {
		return nil, false
	}
	pageSize := int(binary.BigEndian.Uint16(data[16:18]))
	if pageSize == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || pageSize > 65536 || pageSize&(pageSize-1) != 0 {
		return nil, false
	}
	db := &sqliteDB{pageSize: pageSize, reserved: int(data[20]), pages: map[int][]byte{}}
	for i := 0; i+pageSize <= len(data); i += pageSize {
		db.pages[i/pageSize+1] = data[i : i+pageSize]
	}
	if len(db.pages) == 0 {
		return nil, false
	}
	db.applyWAL(wal)
	return db, true
}

// applyWAL 把 -wal 里已提交的页覆盖到主文件页上。
// WAL 头 32 字节，之后每帧 24 字节头 + 一页数据；
// 帧头第 5-8 字节非零表示该帧是提交帧，只应用到
// 最后一个提交帧为止，未提交的半截事务不算。
func (db *sqliteDB) applyWAL(wal []byte) {
	if len(wal) < 32 {
		return
	}
	magic := binary.BigEndian.Uint32(wal[0:4])
	if magic != 0x377f0682 && magic != 0x377f0683 {
		return
	}
	walPageSize := int(binary.BigEndian.Uint32(wal[8:12]))
	if walPageSize != db.pageSize {
		return
	}
	type frame struct {
		pageNo int
		data   []byte
		commit bool
	}
	var frames []frame
	lastCommit := -1
	for off := 32; off+24+db.pageSize <= len(wal); off += 24 + db.pageSize {
		pageNo := int(binary.BigEndian.Uint32(wal[off : off+4]))
		commit := binary.BigEndian.Uint32(wal[off+4:off+8]) != 0
		if pageNo <= 0 {
			break
		}
		frames = append(frames, frame{pageNo, wal[off+24 : off+24+db.pageSize], commit})
		if commit {
			lastCommit = len(frames) - 1
		}
	}
	for i := 0; i <= lastCommit; i++ {
		db.pages[frames[i].pageNo] = frames[i].data
	}
}

func sqliteVarint(b []byte, off int) (int64, int) {
	var v int64
	for i := 0; i < 9; i++ {
		if off+i >= len(b) {
			return 0, 0
		}
		c := b[off+i]
		if i == 8 {
			v = v<<8 | int64(c)
			return v, 9
		}
		v = v<<7 | int64(c&0x7f)
		if c&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}

// recordColumns 解析一条记录，只取 want 指定的列下标，
// 返回下标→文本值（整数列转成十进制文本）。其余列
// （含 Cookie 的 value/encrypted_value）不 materialize。
func recordColumns(payload []byte, want map[int]bool) map[int]string {
	hdrLen, n := sqliteVarint(payload, 0)
	if n == 0 || hdrLen < int64(n) || hdrLen > int64(len(payload)) {
		return nil
	}
	var serials []int64
	off := n
	for off < int(hdrLen) {
		s, m := sqliteVarint(payload, off)
		if m == 0 {
			return nil
		}
		serials = append(serials, s)
		off += m
	}
	out := map[int]string{}
	pos := int(hdrLen)
	for i, s := range serials {
		size := serialSize(s)
		if size < 0 || pos+size > len(payload) {
			return nil
		}
		if want[i] {
			out[i] = serialText(payload[pos:pos+size], s)
		}
		pos += size
	}
	return out
}

func serialSize(s int64) int {
	switch {
	case s == 0:
		return 0
	case s == 1:
		return 1
	case s == 2:
		return 2
	case s == 3:
		return 3
	case s == 4:
		return 4
	case s == 5:
		return 6
	case s == 6, s == 7:
		return 8
	case s == 8, s == 9:
		return 0
	case s >= 12 && s%2 == 0:
		return int((s - 12) / 2)
	case s >= 13:
		return int((s - 13) / 2)
	}
	return -1
}

func serialText(b []byte, s int64) string {
	switch {
	case s == 8:
		return "0"
	case s == 9:
		return "1"
	case s >= 1 && s <= 6:
		var v int64
		for _, c := range b {
			v = v<<8 | int64(c)
		}
		// 符号扩展
		if len(b) > 0 && len(b) < 8 && b[0]&0x80 != 0 {
			v |= -1 << (uint(len(b)) * 8)
		}
		return itoa64(v)
	case s >= 13 && s%2 == 1:
		return string(b)
	}
	return ""
}

// walkTable 遍历表 B 树活记录，对每条记录调用 fn（返回
// false 提前停）。只跟随活页指针，空闲页里的旧记录读不到。
func (db *sqliteDB) walkTable(rootPage int, want map[int]bool, fn func(cols map[int]string) bool) bool {
	visited := map[int]bool{}
	var walk func(pageNo int) bool
	walk = func(pageNo int) bool {
		if pageNo <= 0 || visited[pageNo] {
			return true
		}
		visited[pageNo] = true
		page, ok := db.pages[pageNo]
		if !ok || len(page) < 8 {
			return true
		}
		hdr := 0
		if pageNo == 1 {
			hdr = 100
		}
		if hdr+8 > len(page) {
			return true
		}
		pageType := page[hdr]
		cellCount := int(binary.BigEndian.Uint16(page[hdr+3 : hdr+5]))
		cellPtrOff := hdr + 8
		if pageType == 0x05 { // 内部页
			cellPtrOff = hdr + 12
		} else if pageType != 0x0d { // 不是表叶页（索引页等）不读
			return true
		}
		for i := 0; i < cellCount; i++ {
			if cellPtrOff+2*i+2 > len(page) {
				return true
			}
			cellOff := int(binary.BigEndian.Uint16(page[cellPtrOff+2*i : cellPtrOff+2*i+2]))
			if cellOff <= 0 || cellOff >= len(page) {
				continue
			}
			if pageType == 0x05 {
				child := int(binary.BigEndian.Uint32(page[cellOff : cellOff+4]))
				if !walk(child) {
					return false
				}
				continue
			}
			payload := db.cellPayload(page, cellOff)
			if payload == nil {
				continue
			}
			if cols := recordColumns(payload, want); cols != nil {
				if !fn(cols) {
					return false
				}
			}
		}
		if pageType == 0x05 && hdr+12 <= len(page) {
			rightmost := int(binary.BigEndian.Uint32(page[hdr+8 : hdr+12]))
			return walk(rightmost)
		}
		return true
	}
	return walk(rootPage)
}

// cellPayload 取叶页一条记录的完整 payload（含溢出页拼接）。
func (db *sqliteDB) cellPayload(page []byte, off int) []byte {
	payloadLen, n := sqliteVarint(page, off)
	if n == 0 {
		return nil
	}
	off += n
	_, m := sqliteVarint(page, off) // rowid，不用
	if m == 0 {
		return nil
	}
	off += m
	usable := db.pageSize - db.reserved
	if payloadLen <= int64(usable-35) {
		if off+int(payloadLen) > len(page) {
			return nil
		}
		return page[off : off+int(payloadLen)]
	}
	// 溢出：本地只存一部分，尾部 4 字节是第一个溢出页号。
	x := usable - 35
	mm := (usable-12)*32/255 - 23
	k := mm + int(payloadLen-int64(mm))%(usable-4)
	local := mm
	if k <= x {
		local = k
	}
	if off+local+4 > len(page) {
		return nil
	}
	out := append([]byte(nil), page[off:off+local]...)
	overflow := int(binary.BigEndian.Uint32(page[off+local : off+local+4]))
	seen := map[int]bool{}
	for overflow > 0 && int64(len(out)) < payloadLen && !seen[overflow] {
		seen[overflow] = true
		op, ok := db.pages[overflow]
		if !ok || len(op) < 4 {
			return nil
		}
		next := int(binary.BigEndian.Uint32(op[0:4]))
		chunk := op[4:]
		if remain := payloadLen - int64(len(out)); int64(len(chunk)) > remain {
			chunk = chunk[:remain]
		}
		out = append(out, chunk...)
		overflow = next
	}
	if int64(len(out)) != payloadLen {
		return nil
	}
	return out
}

// tableColumns 从 CREATE TABLE 语句里解析列名顺序。
func tableColumns(sql string) []string {
	start := strings.Index(sql, "(")
	if start < 0 {
		return nil
	}
	depth := 0
	end := -1
	inQuote := byte(0)
	for i := start; i < len(sql); i++ {
		c := sql[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			inQuote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				end = i
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		return nil
	}
	body := sql[start+1 : end]
	var parts []string
	depth = 0
	inQuote = 0
	last := 0
	for i := 0; i < len(body); i++ {
		c := body[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			inQuote = c
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, body[last:i])
				last = i + 1
			}
		}
	}
	parts = append(parts, body[last:])
	var cols []string
	for _, part := range parts {
		fields := strings.Fields(strings.TrimSpace(part))
		if len(fields) == 0 {
			continue
		}
		name := strings.Trim(fields[0], "\"`[]")
		switch strings.ToUpper(name) {
		case "PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "CONSTRAINT":
			continue
		}
		cols = append(cols, name)
	}
	return cols
}

// cookiesDBHasLogin 解析 Cookies 数据库字节，找有没有未过期的
// 登录 Cookie。返回 (有没有, 解析是否成功)。
func cookiesDBHasLogin(data, wal []byte, now time.Time) (bool, bool) {
	db, ok := openSQLite(data, wal)
	if !ok {
		return false, false
	}
	// sqlite_master 在第 1 页：列 type,name,tbl_name,rootpage,sql。
	rootPage := 0
	var createSQL string
	db.walkTable(1, map[int]bool{0: true, 1: true, 3: true, 4: true}, func(cols map[int]string) bool {
		if strings.EqualFold(cols[0], "table") && strings.EqualFold(cols[1], "cookies") {
			rootPage = atoiSafe(cols[3])
			createSQL = cols[4]
			return false
		}
		return true
	})
	if rootPage <= 0 || createSQL == "" {
		return false, false
	}
	cols := tableColumns(createSQL)
	hostIdx, nameIdx, expiresIdx := -1, -1, -1
	for i, c := range cols {
		switch strings.ToLower(c) {
		case "host_key":
			hostIdx = i
		case "name":
			nameIdx = i
		case "expires_utc":
			expiresIdx = i
		}
	}
	if hostIdx < 0 || nameIdx < 0 {
		return false, false
	}
	want := map[int]bool{hostIdx: true, nameIdx: true}
	if expiresIdx >= 0 {
		want[expiresIdx] = true
	}
	// Chrome 时间：1601-01-01 起的微秒。expires_utc=0 是
	// 会话 Cookie，一般不算登着；规则 allowSession 的
	// （muse.ai）例外，实测关浏览器再开仍登着。
	nowChrome := (now.Unix() + 11644473600) * 1000000
	has := false
	db.walkTable(rootPage, want, func(c map[int]string) bool {
		rule := loginRuleFor(c[hostIdx], c[nameIdx])
		if rule == nil {
			return true
		}
		if expiresIdx >= 0 {
			exp := atoi64Safe(c[expiresIdx])
			if exp == 0 && rule.allowSession {
				// 会话 Cookie 但登录态实际留着，算有登录数据。
			} else if exp <= nowChrome {
				return true // 已过期/会话 Cookie，不算登着
			}
		}
		has = true
		return false
	})
	return has, true
}

func atoiSafe(s string) int {
	return int(atoi64Safe(s))
}

func atoi64Safe(s string) int64 {
	var v int64
	neg := false
	for i, c := range []byte(s) {
		if i == 0 && c == '-' {
			neg = true
			continue
		}
		if c < '0' || c > '9' {
			return 0
		}
		v = v*10 + int64(c-'0')
	}
	if neg {
		return -v
	}
	return v
}
