package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"time"
)

//go:embed panel.html
var panelHTML []byte

// 正式图标（第 8 号：四个彩色窗口 + 白色链环），面板 favicon 与页眉共用。
//
//go:embed icon.png
var iconPNG []byte

//go:embed icon.ico
var iconICO []byte

// instanceAction 是发现已有实例在运行时该怎么做。
type instanceAction int

const (
	actionStartNew      instanceAction = iota // 没在运行，正常启动
	actionOpenPanel                           // 同版本已在运行，只打开面板
	actionPromptReplace                       // 旧版在运行，问用户是否关旧版开新版
)

func decideInstanceAction(runningVersion, currentVersion string, running bool) instanceAction {
	if !running {
		return actionStartNew
	}
	if runningVersion == currentVersion {
		return actionOpenPanel
	}
	return actionPromptReplace
}

func main() {
	portFlag := flag.Int("port", 18768, "面板端口")
	noOpen := flag.Bool("no-open", false, "不自动打开面板（测试用）")
	browserFlag := flag.Bool("browser", false, "改用系统浏览器打开面板（排查用）")
	flag.Parse()

	// 先看有没有旧版在运行，再读数据（换版时要等旧版退出后再读，
	// 免得读到旧版还没保存完的状态）。
	if ver, ok := pingInstance(*portFlag); ok {
		switch decideInstanceAction(ver, AppVersion, true) {
		case actionOpenPanel:
			if !*noOpen && !showInstance(*portFlag) {
				openURL(fmt.Sprintf("http://127.0.0.1:%d/?notice=running&v=%s", *portFlag, ver))
			}
			return
		case actionPromptReplace:
			msg := fmt.Sprintf("旧版 %s 还在运行（只关掉面板窗口不算退出）。\n\n点「是」：关闭旧版并打开新版 %s（已打开的环境窗口会一起关闭，登录状态不会丢）。\n点「否」：继续用旧版，只打开旧版面板。",
				ver, AppVersion)
			if !confirmBox(AppName+" 更新", msg) {
				if !*noOpen {
					openURL(fmt.Sprintf("http://127.0.0.1:%d/?notice=running&v=%s&new=%s", *portFlag, ver, AppVersion))
				}
				return
			}
			if !quitInstance(*portFlag, 6*time.Second) {
				fatalBox("旧版没能自动关闭。请打开旧版面板，点右上角「退出软件」，再双击新版。")
				if !*noOpen {
					openURL(fmt.Sprintf("http://127.0.0.1:%d/?notice=running&v=%s&new=%s", *portFlag, ver, AppVersion))
				}
				return
			}
			// 旧版已退出，继续往下启动新版。
		}
	}

	dir := dataDir()
	st, err := openStore(dir)
	if err != nil {
		fatalBox("数据目录打不开，请检查磁盘空间后重试")
		return
	}
	a := &app{st: st}

	ln, port, err := listenPanel(*portFlag)
	if err != nil {
		fatalBox("面板端口被占了，关掉占用端口的软件或重启电脑再试")
		return
	}
	logLine(dir, fmt.Sprintf("启动 %s v%s，面板端口 %d", AppName, AppVersion, port))
	srv := &http.Server{Handler: a.routes()}
	go func() {
		if err := srv.Serve(ln); err != nil {
			logLine(dir, "面板服务停止")
		}
	}()
	if *noOpen {
		select {}
	}
	panelURL := fmt.Sprintf("http://127.0.0.1:%d/", port)
	if *browserFlag {
		openURL(panelURL)
		select {}
	}
	// 独立窗口显示面板，不进 Edge；关窗只隐藏，环境继续运行。
	if err := runPanelWindow(panelURL, dir, func(show func()) { a.showWindow = show }); err != nil {
		logLine(dir, "独立窗口打开失败，改用浏览器："+err.Error())
		openURL(panelURL)
		select {}
	}
}

// quitInstance 让正在运行的旧版退出，并等它真的退出（端口释放）。
func quitInstance(port int, timeout time.Duration) bool {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Post(fmt.Sprintf("http://127.0.0.1:%d/api/quit", port),
		"application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		return false
	}
	resp.Body.Close()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, ok := pingInstance(port); !ok {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}

func pingInstance(port int) (string, bool) {
	client := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/api/ping", port))
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	var v struct {
		App     string `json:"app"`
		Version string `json:"version"`
	}
	if json.NewDecoder(resp.Body).Decode(&v) != nil || v.App != "linkgo-browser" {
		return "", false
	}
	return v.Version, true
}

func listenPanel(start int) (net.Listener, int, error) {
	for port := start; port < start+10; port++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return ln, port, nil
		}
	}
	return nil, 0, fmt.Errorf("no free port")
}

func openURL(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
		hideConsole(cmd)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func fatalBox(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	showMessageBox(AppName, msg)
}

// showInstance 让已在运行的同版本把独立面板窗口唤到前面。
func showInstance(port int) bool {
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/api/window/show", port))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
