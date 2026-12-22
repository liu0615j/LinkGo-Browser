package main

import (
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// findBrowser 在常见位置找 Chrome / Edge，找不到返回空串。
func findBrowser() (path, name string) {
	var candidates []struct{ path, name string }
	if runtime.GOOS == "windows" {
		roots := []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LOCALAPPDATA")}
		rels := []struct{ rel, name string }{
			{`Google\Chrome\Application\chrome.exe`, "Chrome"},
			{`Microsoft\Edge\Application\msedge.exe`, "Edge"},
		}
		for _, r := range rels {
			for _, root := range roots {
				if root != "" {
					candidates = append(candidates, struct{ path, name string }{filepath.Join(root, r.rel), r.name})
				}
			}
		}
	} else {
		for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"} {
			if p, err := exec.LookPath(n); err == nil {
				return p, n
			}
		}
	}
	for _, c := range candidates {
		if st, err := os.Stat(c.path); err == nil && !st.IsDir() {
			return c.path, c.name
		}
	}
	return "", ""
}

// writeFingerprintExtension 把指纹注入扩展写到环境专属目录。
// 扩展在页面最早期（document_start、主世界）改写指纹相关接口。
func writeFingerprintExtension(dir string, fp Fingerprint) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	manifest := `{
  "manifest_version": 3,
  "name": "LinkGo Browser Profile",
  "version": "1.0",
  "content_scripts": [{
    "matches": ["<all_urls>"],
    "js": ["content.js"],
    "run_at": "document_start",
    "all_frames": true,
    "world": "MAIN"
  }]
}
`
	fpJSON, _ := json.Marshal(fp)
	content := strings.Replace(contentJSTemplate, "__FP_JSON__", string(fpJSON), 1)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "content.js"), []byte(content), 0o600)
}

const contentJSTemplate = `(function(){
"use strict";
var FP = __FP_JSON__;
function def(obj, prop, val){
  try{ Object.defineProperty(obj, prop, {get:function(){return val;}, configurable:true}); }catch(e){}
}
// navigator 基础项
def(Navigator.prototype, "userAgent", FP.userAgent);
def(Navigator.prototype, "platform", FP.platform);
def(Navigator.prototype, "language", FP.language);
def(Navigator.prototype, "languages", Object.freeze(FP.languages.slice()));
def(Navigator.prototype, "hardwareConcurrency", FP.cpuCores);
def(Navigator.prototype, "deviceMemory", FP.memoryGB);
def(Navigator.prototype, "webdriver", undefined);
// 屏幕
def(Screen.prototype, "width", FP.screenW);
def(Screen.prototype, "height", FP.screenH);
def(Screen.prototype, "availWidth", FP.screenW);
def(Screen.prototype, "availHeight", FP.screenH - 40);
// 时区：Intl 与 Date 偏移一起改，保持一致
try{
  var origResolved = Intl.DateTimeFormat.prototype.resolvedOptions;
  Intl.DateTimeFormat.prototype.resolvedOptions = function(){
    var r = origResolved.call(this);
    r.timeZone = FP.timezone;
    r.locale = FP.language;
    return r;
  };
}catch(e){}
try{
  Date.prototype.getTimezoneOffset = function(){ return FP.tzOffsetMin; };
}catch(e){}
// WebGL 厂商/型号
try{
  function patchGL(proto){
    if(!proto) return;
    var orig = proto.getParameter;
    proto.getParameter = function(p){
      if(p === 37445) return FP.webglVendor;   // UNMASKED_VENDOR_WEBGL
      if(p === 37446) return FP.webglRenderer; // UNMASKED_RENDERER_WEBGL
      return orig.call(this, p);
    };
  }
  patchGL(window.WebGLRenderingContext && WebGLRenderingContext.prototype);
  patchGL(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype);
}catch(e){}
// Canvas 噪音：同一环境种子固定，每次读到的噪音一致
function seededRand(seed){
  var s = seed % 2147483647;
  if(s <= 0) s += 2147483646;
  return function(){ s = s * 16807 % 2147483647; return (s - 1) / 2147483646; };
}
try{
  var origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
  CanvasRenderingContext2D.prototype.getImageData = function(x, y, w, h){
    var img = origGetImageData.call(this, x, y, w, h);
    var rnd = seededRand(FP.canvasSeed);
    var d = img.data;
    for(var i = 0; i < d.length; i += 4){
      if(rnd() < 0.02){ d[i] = Math.max(0, Math.min(255, d[i] + (rnd() < 0.5 ? -1 : 1))); }
    }
    return img;
  };
  var origToDataURL = HTMLCanvasElement.prototype.toDataURL;
  HTMLCanvasElement.prototype.toDataURL = function(){
    try{
      var ctx = this.getContext("2d");
      if(ctx){
        var rnd = seededRand(FP.canvasSeed + 7);
        ctx.fillStyle = "rgba(" + Math.floor(rnd()*255) + "," + Math.floor(rnd()*255) + "," + Math.floor(rnd()*255) + ",0.01)";
        ctx.fillRect(0, 0, 1, 1);
      }
    }catch(e){}
    return origToDataURL.apply(this, arguments);
  };
}catch(e){}
// 音频噪音
try{
  var origGetChannelData = AudioBuffer.prototype.getChannelData;
  AudioBuffer.prototype.getChannelData = function(ch){
    var data = origGetChannelData.call(this, ch);
    var rnd = seededRand(FP.audioSeed);
    for(var i = 0; i < data.length; i += 100){
      data[i] = data[i] + (rnd() - 0.5) * 0.0000001;
    }
    return data;
  };
}catch(e){}
})();
`

// browserArgs 组装打开环境时的浏览器参数。startURL 为空时开空白页。
func browserArgs(env Env, profileDir, extDir string, proxyPort int, startURL string) []string {
	fp := env.Fingerprint
	h := fp.ScreenH - 40
	if h < 600 {
		h = 600
	}
	args := []string{
		"--user-data-dir=" + profileDir,
		"--user-agent=" + fp.UserAgent,
		"--lang=" + fp.Language,
		fmt.Sprintf("--window-size=%d,%d", fp.ScreenW, h),
		"--load-extension=" + extDir,
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-mode",
	}
	if env.Direct {
		args = append(args, "--no-proxy-server")
	} else {
		args = append(args,
			fmt.Sprintf("--proxy-server=socks5://127.0.0.1:%d", proxyPort),
			"--proxy-bypass-list=127.0.0.1;localhost;<local>",
		)
	}
	if startURL == "" {
		startURL = "about:blank"
	}
	args = append(args, startURL)
	return args
}

// killTreeCommand 构造 Windows 杀进程树命令。taskkill 是控制台程序，
// 本软件是无控制台的 GUI 程序，不隐藏的话每次关环境、自动换节点
// 都会闪一下黑色窗口，所以必须 hideConsole。
func killTreeCommand(pid int) *exec.Cmd {
	cmd := exec.Command("taskkill", "/PID", fmt.Sprint(pid), "/T", "/F")
	hideConsole(cmd)
	return cmd
}

func killTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if runtime.GOOS == "windows" {
		_ = killTreeCommand(cmd.Process.Pid).Run()
		return
	}
	_ = cmd.Process.Kill()
}

// startPageHTML 是打开环境时显示的本地起始页：写清环境名和打开前
// 实测的出口 IP/地区，用户一眼能确认走的是节点而不是自家 IP。
// 用本地文件而不是外网检测页：不依赖外网页面能不能打开，也不会
// 在确认出口之前先访问任何网站。页里留了 Cloudflare trace 链接，
// 想再验一次点开看 ip= 那行即可。
func startPageHTML(env Env, exitIP, exitLoc string) string {
	locName := countryNameOfLoc(exitLoc)
	locText := exitLoc
	if locName != "" {
		locText = locName + "（" + exitLoc + "）"
	}
	var body string
	if env.Direct {
		body = "<p class=\"warn\">这是<b>直连环境</b>，用的是你家宽带的 IP，没有走节点。</p>"
	} else {
		body = "<p>出口 IP：<b>" + html.EscapeString(exitIP) + "</b></p>" +
			"<p>出口地区：<b>" + html.EscapeString(locText) + "</b>（打开前实测，以这个为准）</p>" +
			"<p>用的节点：" + html.EscapeString(env.NodeName) + "</p>" +
			"<p class=\"small\">想再验一次，点这里看 ip= 那一行是不是上面的 IP：" +
			"<a href=\"https://www.cloudflare.com/cdn-cgi/trace\">打开检测页</a></p>"
	}
	return "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">" +
		"<title>" + html.EscapeString(env.Name) + " · 链行多开浏览器</title>" +
		"<style>body{font-family:'Microsoft YaHei',sans-serif;background:#f5f6f8;color:#222;" +
		"display:flex;justify-content:center;padding-top:8vh;margin:0}" +
		".card{background:#fff;border:1px solid #e3e6ea;border-radius:14px;padding:28px 34px;max-width:520px}" +
		"h1{font-size:22px;margin:0 0 14px}p{font-size:16px;line-height:1.7;margin:6px 0}" +
		".warn{color:#b25e00}.small{color:#666;font-size:13px}a{color:#1a56db}</style></head>" +
		"<body><div class=\"card\"><h1>" + html.EscapeString(env.Name) + "</h1>" + body +
		"<p class=\"small\">在地址栏输入网址就能开始用了。这个环境和别的环境登录状态互不影响。</p>" +
		"</div></body></html>"
}

// writeStartPage 把起始页写进环境目录，返回 file:// 地址。
func writeStartPage(profileDir string, env Env, exitIP, exitLoc string) (string, error) {
	path := filepath.Join(profileDir, "start.html")
	if err := os.WriteFile(path, []byte(startPageHTML(env, exitIP, exitLoc)), 0o600); err != nil {
		return "", err
	}
	return fileURL(path), nil
}

// fileURL 把本地路径转成浏览器能打开的 file:// 地址（兼容 Windows 盘符）。
func fileURL(path string) string {
	p := strings.ReplaceAll(filepath.ToSlash(path), "\\", "/")
	if len(p) >= 2 && p[1] == ':' { // C:/... -> /C:/...
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p}
	return u.String()
}
