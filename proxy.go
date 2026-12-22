package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"linkgobrowser/internal/configimport"
	"linkgobrowser/internal/singboxgen"
)

// embeddedFile 是内嵌进 exe 的引擎文件（sing-box 官方包，构建时放入）。
type embeddedFile struct {
	Name       string
	GzipData   []byte
	PlainData  []byte
	SHA256     string
	Executable bool
}

// ensureEngine 把内嵌 sing-box 释放到数据目录并校验哈希；
// 开发构建（无内嵌）则找 exe 旁边或 PATH 里的 sing-box。
func ensureEngine(dataDir string) (string, error) {
	engineDir := filepath.Join(dataDir, "engine")
	files := embeddedEngineFiles()
	if len(files) == 0 {
		if p := os.Getenv("LINKGO_BROWSER_SINGBOX"); p != "" {
			return p, nil
		}
		exe, _ := os.Executable()
		for _, cand := range []string{
			filepath.Join(filepath.Dir(exe), "sing-box.exe"),
			filepath.Join(filepath.Dir(exe), "sing-box"),
		} {
			if _, err := os.Stat(cand); err == nil {
				return cand, nil
			}
		}
		if p, err := exec.LookPath("sing-box"); err == nil {
			return p, nil
		}
		return "", fmt.Errorf("软件里的代理内核不见了，请重新下载安装包再试")
	}
	var enginePath string
	for _, f := range files {
		dst := filepath.Join(engineDir, f.Name)
		if f.SHA256 != "" {
			if sum, err := fileSHA256(dst); err == nil && sum == f.SHA256 {
				if f.Executable {
					enginePath = dst
				}
				continue
			}
		}
		plain, err := embeddedPlain(f)
		if err != nil {
			return "", fmt.Errorf("代理内核解压失败，请重新下载安装包再试")
		}
		if f.SHA256 != "" {
			sum := sha256.Sum256(plain)
			if hex.EncodeToString(sum[:]) != f.SHA256 {
				return "", fmt.Errorf("代理内核校验不对，可能下载损坏，请重新下载安装包")
			}
		}
		mode := os.FileMode(0o600)
		if f.Executable {
			mode = 0o700
		}
		tmp := dst + ".tmp"
		if err := os.WriteFile(tmp, plain, mode); err != nil {
			return "", fmt.Errorf("代理内核释放失败，请关掉软件重新打开再试")
		}
		if err := os.Rename(tmp, dst); err != nil {
			// 旧内核可能正在运行占着文件：已有文件就先用旧的。
			_ = os.Remove(tmp)
			if _, err := os.Stat(dst); err != nil {
				return "", fmt.Errorf("代理内核释放失败，请关掉软件重新打开再试")
			}
		}
		if f.Executable {
			enginePath = dst
		}
	}
	if enginePath == "" {
		return "", fmt.Errorf("软件里的代理内核不见了，请重新下载安装包再试")
	}
	return enginePath, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// runningEnv 是一个已打开环境占用的进程。
type runningEnv struct {
	EnvID     string
	Port      int
	CfgPath   string
	ExitIP    string
	ExitLoc   string
	Browser   *exec.Cmd
	SingBox   *exec.Cmd
	StartedAt time.Time
}

// startProxy 为一个节点起 sing-box（本地 mixed 端口），并真实测通：
// 经代理访问 Cloudflare trace 拿到出口 IP 才算通。测不通就杀掉进程报错，
// 调用方绝不能在测通前打开浏览器（防裸奔真实 IP）。
// testTimeout 是经代理测通的等待上限；自动换节点重试时传短一点，
// 免得一个死节点等太久。<=0 时默认 12 秒。
func startProxy(dataDir, enginePath string, node configimport.Node, testTimeout time.Duration) (cmd *exec.Cmd, port int, cfgPath, exitIP, exitLoc string, err error) {
	if testTimeout <= 0 {
		testTimeout = 12 * time.Second
	}
	for attempt := 0; attempt < 2; attempt++ {
		port, err = freePort()
		if err != nil {
			return nil, 0, "", "", "", fmt.Errorf("本机端口不够用了，关掉几个环境再试")
		}
		res, gerr := singboxgen.Generate([]configimport.Node{node}, genOptions(port))
		if gerr != nil {
			return nil, 0, "", "", "", fmt.Errorf("这个节点格式不支持，换一个节点再试")
		}
		cfgPath = filepath.Join(dataDir, "run", fmt.Sprintf("proxy-%d.json", port))
		if err := os.WriteFile(cfgPath, res.Config, 0o600); err != nil {
			return nil, 0, "", "", "", fmt.Errorf("写代理配置失败，请关掉软件重新打开再试")
		}
		cmd = exec.Command(enginePath, "run", "-c", cfgPath)
		hideConsole(cmd)
		logPath := filepath.Join(dataDir, "run", fmt.Sprintf("proxy-%d.log", port))
		if lf, lerr := os.Create(logPath); lerr == nil {
			cmd.Stdout = lf
			cmd.Stderr = lf
			defer lf.Close()
		}
		if err := cmd.Start(); err != nil {
			return nil, 0, "", "", "", fmt.Errorf("代理内核启动失败，请重新打开软件再试")
		}
		if !waitListen(port, 5*time.Second) {
			killTree(cmd)
			_ = cmd.Wait()
			_ = os.Remove(cfgPath)
			continue // 可能是端口被抢，换一个端口重试一次
		}
		exitIP, exitLoc, terr := testThroughProxy(port, testTimeout)
		if terr != nil {
			killTree(cmd)
			_ = cmd.Wait()
			_ = os.Remove(cfgPath)
			return nil, 0, "", "", "", terr
		}
		return cmd, port, cfgPath, exitIP, exitLoc, nil
	}
	return nil, 0, "", "", "", fmt.Errorf("本机端口被占了，关掉几个环境或重启软件再试")
}

func waitListen(port int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
		if err == nil {
			conn.Close()
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false
}

// testThroughProxy 经本地代理访问 trace 接口，确认流量真的走节点出去。
func testThroughProxy(port int, timeout time.Duration) (exitIP, loc string, err error) {
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://www.cloudflare.com/cdn-cgi/trace", nil)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("节点连不通，已经拦下没有打开（不会暴露你家 IP）。换个节点或稍后再试")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", "", fmt.Errorf("节点连不通（返回 %d），已经拦下没有打开。换个节点再试", resp.StatusCode)
	}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 8192))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "ip=") {
			exitIP = strings.TrimPrefix(line, "ip=")
		}
		if strings.HasPrefix(line, "loc=") {
			loc = strings.TrimPrefix(line, "loc=")
		}
	}
	if exitIP == "" {
		return "", "", fmt.Errorf("节点没测通，已经拦下没有打开。换个节点再试")
	}
	return exitIP, loc, nil
}

func embeddedPlain(f embeddedFile) ([]byte, error) {
	if len(f.PlainData) > 0 {
		return f.PlainData, nil
	}
	r, err := gzip.NewReader(bytes.NewReader(f.GzipData))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}
