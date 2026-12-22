//go:build !lgb_embed_engine

package main

// 普通构建（开发/测试）不内嵌引擎，运行时找 exe 旁或 PATH 里的 sing-box。
// Windows 单文件版由 packaging/build-windows.sh 以 -tags lgb_embed_engine
// 构建，官方 sing-box 内嵌在 exe 里，见 engine_payload_embed.go。
func embeddedEngineFiles() []embeddedFile { return nil }
