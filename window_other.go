//go:build !windows

package main

// 非 Windows（开发测试用）：仍用系统浏览器打开面板并阻塞。
func runPanelWindow(url, dataDir string, registerShow func(func())) error {
	openURL(url)
	select {}
}
