//go:build lgb_embed_engine

package main

import _ "embed"

// 内嵌官方 sing-box 1.14.9 Windows 二进制（gzip 存放，首次打开释放到
// 数据目录并校验哈希）。assets/ 由 packaging/build-windows.sh 构建时
// 生成（校验官方 zip SHA256 后压缩），构建完删除，不进源码。

//go:embed assets/sing-box.exe.gz
var embeddedSingBoxGz []byte

//go:embed assets/libcronet.dll.gz
var embeddedLibcronetGz []byte

//go:embed assets/LICENSE-sing-box.txt
var embeddedSingBoxLicense []byte

//go:embed assets/THIRD_PARTY_NOTICES.md
var embeddedNotices []byte

func embeddedEngineFiles() []embeddedFile {
	return []embeddedFile{
		{Name: "sing-box.exe", GzipData: embeddedSingBoxGz,
			SHA256: "3b05bed4dcbfcaf2cea3de786486d8bcc0354582b104a31db67c3a7c27ff9b2c", Executable: true},
		{Name: "libcronet.dll", GzipData: embeddedLibcronetGz,
			SHA256: "605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2"},
		{Name: "LICENSE-sing-box.txt", PlainData: embeddedSingBoxLicense},
		{Name: "THIRD_PARTY_NOTICES.md", PlainData: embeddedNotices},
	}
}
