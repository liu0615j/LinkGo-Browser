//go:build !windows

package configimport

// 非 Windows 不读系统代理：抓取行为与此前一致（只认环境变量，
// 无环境变量则直连）。安卓/iOS 的系统代理跟随不在本阶段范围。
func readSystemProxy() systemProxyState { return systemProxyState{} }
