# 第三方软件声明（THIRD_PARTY_NOTICES）

链行多开浏览器 LinkGo Browser 使用下列第三方软件。分发本软件时，本文件须随包提供；
各组件的许可证原文以其官方仓库/压缩包内 LICENSE 为准。

## sing-box（代理引擎，独立子进程）

- 项目：sing-box，作者 SagerNet / nekohasekai。
- 锁定版本：**1.14.9**（官方 release：https://github.com/SagerNet/sing-box/releases/tag/v1.14.9 ）。
- 许可证：**GNU General Public License v3.0 or later（GPL-3.0-or-later）**，
  并带上游附加条款（见官方仓库 LICENSE 全文）。
- 使用方式（Windows/桌面原型）：官方二进制以独立子进程运行，
  本程序经配置文件与本地端口与其通信；随包分发时附带官方二进制与 LICENSE。
- 对应源代码获取方式：官方仓库 https://github.com/SagerNet/sing-box
  的 `v1.14.9` 标签即该二进制的对应源码；也可从上述 release 页获取。
  本项目不修改 sing-box 源码；若将来修改，修改后的完整对应源码须按 GPL 提供。
- 命名条款：本产品名为「链行多开浏览器 LinkGo Browser」，不以 sing-box 名义命名、
  宣传或暗示与 SagerNet/sing-box 官方有关联；界面与文档中提及 sing-box
  仅为如实说明所用引擎及版本。
- 资产校验（2026-12-17 实测）：`sing-box-1.14.9-windows-amd64.zip`
  SHA256 `51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1`；
  `sing-box-1.14.9-linux-amd64.tar.gz`
  SHA256 `24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33`。
  升级锁定版本时同步更新本文件。

- Windows 单文件版：官方 Windows 压缩包内的
  `sing-box.exe` 与 `libcronet.dll` 原样（不修改）gzip 内嵌在主程序里，
  第一次打开释放到数据目录 `engine/` 并逐文件校验
  SHA256；官方 `LICENSE`（改名 `LICENSE-sing-box.txt`）与本声明一并
  内嵌释放到同一目录。`libcronet.dll` 是官方包内附的 Cronet 组件
  （上游为 Chromium 项目），随官方包原样分发，其许可证以 Chromium
  官方仓库为准；本项目不单独修改或再分发它的源码。
  打包脚本 `packaging/build-windows.sh` 下载官方包后先校验上表
  SHA256，不符即停，不使用来历不明的二进制。

## 本项目自有代码

- 导入解析、配置生成与面板为本项目自有代码（部分复用同作者链行
  LinkGo 的解析/配置生成代码）。本项目以 GNU General Public License
  v3.0 or later 开源、免费分发（见仓库根 LICENSE）。

## go-webview2 / go-winloader / golang.org/x/sys（独立窗口）

- 独立面板窗口用公开库 github.com/jchv/go-webview2（MIT）调用系统
  Microsoft WebView2 Runtime 显示面板；其依赖 github.com/jchv/go-winloader
  与 golang.org/x/sys（BSD-3-Clause）随源码 vendor/ 提供，许可证原文在
  vendor/ 各目录内。
