#!/bin/sh
# 从 GitHub Release 下载 uu-tls-fix 二进制并安装到用户目录（或 --system 全局）。
set -eu

REPO="Hans-Kerman/campus-tls-fix-for-uur"
BIN="uu-tls-fix"
BIN_DIR="${HOME}/.local/bin"
RUN_INSTALL=0

usage() {
    cat <<'USAGE'
用法: install.sh [--system] [--run-install]

  --system       安装到 /usr/local/bin（需要 root 权限），默认安装到 ~/.local/bin
  --run-install  下载后直接执行 `uu-tls-fix install`（写 proxy_config.ini 并启用 systemd 用户服务）
  -h, --help     显示帮助
USAGE
}

for arg in "$@"; do
    case "$arg" in
        --system) BIN_DIR="/usr/local/bin" ;;
        --run-install) RUN_INSTALL=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "未知参数: $arg" >&2; usage >&2; exit 2 ;;
    esac
done

if [ "$(uname -s)" != "Linux" ]; then
    echo "只支持 Linux" >&2
    exit 1
fi

case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "不支持的架构: $(uname -m)（目前只发布 linux/amd64 与 linux/arm64）" >&2; exit 1 ;;
esac

URL="https://github.com/${REPO}/releases/latest/download/${BIN}_linux_${ARCH}"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT INT TERM

echo "下载 ${URL}"
if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 -o "$TMP" "$URL"
elif command -v wget >/dev/null 2>&1; then
    wget -O "$TMP" "$URL"
else
    echo "需要 curl 或 wget 下载二进制" >&2
    exit 1
fi
chmod 755 "$TMP"

if [ "$BIN_DIR" = "/usr/local/bin" ]; then
    if [ -w "$BIN_DIR" ]; then
        mkdir -p "$BIN_DIR"
        install -m 755 "$TMP" "$BIN_DIR/$BIN"
    else
        echo "需要 sudo 写入 $BIN_DIR"
        sudo mkdir -p "$BIN_DIR"
        sudo install -m 755 "$TMP" "$BIN_DIR/$BIN"
    fi
else
    mkdir -p "$BIN_DIR"
    install -m 755 "$TMP" "$BIN_DIR/$BIN"
fi
echo "已安装 $BIN_DIR/$BIN"

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) echo "提示：$BIN_DIR 不在 PATH 里，可以直接用完整路径调用，或把 export PATH=\"$BIN_DIR:\$PATH\" 写进 shell 配置。" ;;
esac

UNIT_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/uu-tls-fix.service"
if [ "$RUN_INSTALL" = "1" ]; then
    "$BIN_DIR/$BIN" install
elif [ -f "$UNIT_FILE" ]; then
    # 已经装过：重跑 install 会刷新配置并重启服务，让新二进制生效。
    echo "检测到已安装过 uu-tls-fix，自动执行 install 更新配置并重启服务"
    "$BIN_DIR/$BIN" install
else
    echo "下一步：运行 $BIN_DIR/$BIN install 写入 UU 配置并启用 systemd 用户服务"
    echo "之后用 $BIN_DIR/$BIN check 验证：直连超时、经代理成功即说明生效。"
fi
