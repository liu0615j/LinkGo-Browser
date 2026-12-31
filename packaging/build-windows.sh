#!/usr/bin/env bash
# 链行多开浏览器 Windows 单文件版打包。
# 官方 sing-box 引擎 gzip 内嵌进 exe，第一次打开自动释放到数据目录
# 并校验哈希；用户只需一个 .exe 双击，不用解压。
# 用法：packaging/build-windows.sh
# 可调环境变量：GO / OUTPUT_DIR / SINGBOX_ZIP / SKIP_TESTS=1
set -euo pipefail

VERSION="0.1.16"
SINGBOX_VERSION="1.14.9"
SINGBOX_ASSET="sing-box-${SINGBOX_VERSION}-windows-amd64.zip"
SINGBOX_URL="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/${SINGBOX_ASSET}"
SINGBOX_SHA256="51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1"
SINGBOX_EXE_SHA256="3b05bed4dcbfcaf2cea3de786486d8bcc0354582b104a31db67c3a7c27ff9b2c"
LIBCRONET_SHA256="605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2"
EXE_NAME="LinkGo-Browser-Windows-${VERSION}.exe"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GO="${GO:-}"
if [ -z "$GO" ]; then
  if [ -x "$HOME/workspace/homeguardian-rewrite/tools/go/bin/go" ]; then
    GO="$HOME/workspace/homeguardian-rewrite/tools/go/bin/go"
  else
    GO="$(command -v go || true)"
  fi
fi
[ -n "$GO" ] && [ -x "$GO" ] || { echo "找不到 Go 工具链" >&2; exit 1; }

CACHE="$ROOT/.cache/packaging"
OUTPUT_DIR="${OUTPUT_DIR:-$HOME/workspace/your_files}"
mkdir -p "$CACHE/tmp" "$ROOT/.cache/tmp" "$OUTPUT_DIR"
export GOCACHE="$ROOT/.cache/go-build" GOPATH="$ROOT/.cache/gopath" \
  TMPDIR="$ROOT/.cache/tmp" GOTMPDIR="$ROOT/.cache/tmp" CGO_ENABLED=0
if [ -d "$ROOT/vendor" ]; then export GOPROXY=off; fi

sha256_of() { sha256sum "$1" | awk '{print $1}'; }

APP_VERSION="$(grep -o 'const AppVersion = "[^"]*"' store.go | head -1 | cut -d'"' -f2)"
[ "$APP_VERSION" = "$VERSION" ] || { echo "错误：AppVersion=$APP_VERSION 与打包 VERSION=$VERSION 不符" >&2; exit 1; }
[ ! -e "$OUTPUT_DIR/$EXE_NAME" ] || { echo "错误：成品已存在，不覆盖：$OUTPUT_DIR/$EXE_NAME" >&2; exit 1; }

# 官方 sing-box 包：优先用链行已缓存校验过的那份，否则下载；都校验哈希。
ZIP_PATH="${SINGBOX_ZIP:-}"
if [ -z "$ZIP_PATH" ]; then
  LINKGO_CACHE="$HOME/workspace/proxy-client/.cache/packaging/$SINGBOX_ASSET"
  if [ -f "$LINKGO_CACHE" ]; then
    ZIP_PATH="$LINKGO_CACHE"
  else
    ZIP_PATH="$CACHE/$SINGBOX_ASSET"
    if [ ! -f "$ZIP_PATH" ]; then
      echo "下载官方 sing-box ${SINGBOX_VERSION} Windows 包…"
      curl -fL --retry 3 -o "$ZIP_PATH.part" "$SINGBOX_URL"
      mv "$ZIP_PATH.part" "$ZIP_PATH"
    fi
  fi
fi
ACTUAL_SHA="$(sha256_of "$ZIP_PATH")"
[ "$ACTUAL_SHA" = "$SINGBOX_SHA256" ] || { echo "错误：官方包 SHA256 不符，停止打包" >&2; exit 1; }
echo "官方包 SHA256 校验通过"

EXTRACT_DIR="$CACHE/singbox-win"
rm -rf "$EXTRACT_DIR"; mkdir -p "$EXTRACT_DIR"
unzip -q -o "$ZIP_PATH" -d "$EXTRACT_DIR"
SINGBOX_DIR="$EXTRACT_DIR/sing-box-${SINGBOX_VERSION}-windows-amd64"
for f in sing-box.exe libcronet.dll LICENSE; do
  [ -f "$SINGBOX_DIR/$f" ] || { echo "错误：官方包里缺 $f" >&2; exit 1; }
done
[ "$(sha256_of "$SINGBOX_DIR/sing-box.exe")" = "$SINGBOX_EXE_SHA256" ] || { echo "错误：sing-box.exe 哈希不符" >&2; exit 1; }
[ "$(sha256_of "$SINGBOX_DIR/libcronet.dll")" = "$LIBCRONET_SHA256" ] || { echo "错误：libcronet.dll 哈希不符" >&2; exit 1; }
echo "引擎文件哈希校验通过"

ASSETS="$ROOT/assets"
cleanup_assets() { rm -rf "$ASSETS"; }
trap cleanup_assets EXIT
rm -rf "$ASSETS"; mkdir -p "$ASSETS"
gzip -9 -c "$SINGBOX_DIR/sing-box.exe" > "$ASSETS/sing-box.exe.gz"
gzip -9 -c "$SINGBOX_DIR/libcronet.dll" > "$ASSETS/libcronet.dll.gz"
cp "$SINGBOX_DIR/LICENSE" "$ASSETS/LICENSE-sing-box.txt"
cp THIRD_PARTY_NOTICES.md "$ASSETS/THIRD_PARTY_NOTICES.md"
gzip -dc "$ASSETS/sing-box.exe.gz" | sha256sum | grep -q "^$SINGBOX_EXE_SHA256" || { echo "错误：内嵌引擎解开哈希不符" >&2; exit 1; }

if [ "${SKIP_TESTS:-0}" != "1" ]; then
  echo "跑测试与 vet（Linux + Windows 交叉，含内嵌标签）…"
  "$GO" vet ./...
  "$GO" test ./... -count=1
  GOOS=windows GOARCH=amd64 "$GO" vet -tags lgb_embed_engine ./...
fi

EXE_OUT="$OUTPUT_DIR/$EXE_NAME"
echo "交叉编译单文件 $EXE_NAME（windows/amd64，引擎内嵌，无黑框）…"
GOOS=windows GOARCH=amd64 "$GO" build -trimpath -tags lgb_embed_engine \
  -ldflags "-s -w -H windowsgui" -o "$EXE_OUT.part" .
mv "$EXE_OUT.part" "$EXE_OUT"

echo
echo "打包完成：$EXE_OUT"
ls -l "$EXE_OUT"
echo "exe SHA256：$(sha256_of "$EXE_OUT")"
file "$EXE_OUT" || true
echo "提醒：未签名，SmartScreen 会弹「更多信息→仍要运行」。"
