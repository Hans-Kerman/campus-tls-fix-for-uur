// Package uu 处理 uur 托管的 Wine 前缀发现，以及 UU 客户端的 proxy_config.ini。
//
// UU 远程（Windows 客户端）启动时会读取 %ProgramData%\Netease\GameViewer\proxy_config.ini，
// 按 [Proxy] 段配置走本地 SOCKS5 代理。在这里把它指向 uu-tls-fix 的本地监听端口。
package uu

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	gameViewerDirRel = "drive_c/Program Files/Netease/GameViewer"
	proxyConfigRel   = "drive_c/ProgramData/Netease/GameViewer/proxy_config.ini"
)

// DiscoverPrefix 找到 uur 的 Wine 前缀目录。
//
// 顺序：显式传入的 --prefix > $XDG_DATA_HOME/uur/wine（默认 ~/.local/share/uur/wine）
// > $WINEPREFIX。候选项必须包含 UU 客户端安装目录（GameViewer）才算有效。
func DiscoverPrefix(explicit string) (string, error) {
	if explicit != "" {
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return "", fmt.Errorf("解析 --prefix 失败: %w", err)
		}
		if !HasGameViewer(abs) {
			return "", fmt.Errorf("--prefix %s 不像已安装 UU 客户端的 Wine 前缀（缺少 %s）；请先运行 uur setup 或检查路径", abs, gameViewerDirRel)
		}
		return abs, nil
	}
	for _, cand := range defaultPrefixCandidates() {
		if HasGameViewer(cand) {
			return cand, nil
		}
	}
	return "", fmt.Errorf("未找到 uur 的 Wine 前缀（默认 %s）；请先运行 uur setup，或用 --prefix 指定前缀目录",
		defaultUurPrefix())
}

func defaultPrefixCandidates() []string {
	cands := []string{defaultUurPrefix()}
	if wp := os.Getenv("WINEPREFIX"); wp != "" {
		cands = append(cands, wp)
	}
	return cands
}

func defaultUurPrefix() string {
	if dataHome := os.Getenv("XDG_DATA_HOME"); dataHome != "" {
		return filepath.Join(dataHome, "uur", "wine")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	return filepath.Join(home, ".local", "share", "uur", "wine")
}

// GameViewerDir 返回前缀内 UU 客户端的安装目录。
func GameViewerDir(prefix string) string {
	return filepath.Join(prefix, filepath.FromSlash(gameViewerDirRel))
}

// HasGameViewer 判断 prefix 是否安装了 UU 客户端。
func HasGameViewer(prefix string) bool {
	info, err := os.Stat(GameViewerDir(prefix))
	return err == nil && info.IsDir()
}

// ProxyConfigPath 返回前缀内 UU 客户端 proxy_config.ini 的路径。
func ProxyConfigPath(prefix string) string {
	return filepath.Join(prefix, filepath.FromSlash(proxyConfigRel))
}

// ProxyConfigContent 生成指向本地 SOCKS5 代理（no-auth）的 proxy_config.ini 内容。
// 字段顺序与上游 Windows 修复工具一致。
func ProxyConfigContent(port int) string {
	return fmt.Sprintf("[Proxy]\nsettingType=2\ntype=2\nhost=127.0.0.1\nport=%d\nusername=\nbypass=\npassword=\n", port)
}

// WriteResult 描述一次 WriteProxyConfig 的结果。
type WriteResult struct {
	Path    string // proxy_config.ini 路径
	Backup  string // 存在备份时的 .bak 路径，否则为空
	Changed bool   // 是否实际改写了 proxy_config.ini
}

// WriteProxyConfig 把 proxy_config.ini 写成指向本地代理的配置。
//
// 如果原文件存在且内容不同，会先把原内容另存为 proxy_config.ini.bak；已有 .bak 时保留
// 更早的备份不覆盖，避免把最初的原厂配置弄丢。
func WriteProxyConfig(prefix string, port int) (WriteResult, error) {
	path := ProxyConfigPath(prefix)
	res := WriteResult{Path: path}
	content := []byte(ProxyConfigContent(port))

	existing, err := os.ReadFile(path)
	switch {
	case err == nil:
		if string(existing) == string(content) {
			if _, statErr := os.Stat(path + ".bak"); statErr == nil {
				res.Backup = path + ".bak"
			}
			return res, nil
		}
		bak := path + ".bak"
		if _, statErr := os.Stat(bak); statErr != nil {
			if err := os.WriteFile(bak, existing, 0o644); err != nil {
				return res, fmt.Errorf("备份原有 proxy_config.ini 失败: %w", err)
			}
		}
		res.Backup = bak
	case errors.Is(err, os.ErrNotExist):
		// 全新写入，无需备份。
	default:
		return res, fmt.Errorf("读取 %s 失败: %w", path, err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return res, fmt.Errorf("创建 %s 失败: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		return res, fmt.Errorf("写入 %s 失败: %w", path, err)
	}
	res.Changed = true
	return res, nil
}

// RestoreAction 描述 RestoreProxyConfig 做了什么。
type RestoreAction string

const (
	RestoreFromBackup RestoreAction = "从 .bak 还原了原有 proxy_config.ini"
	RestoreRemoved    RestoreAction = "删除了 uu-tls-fix 写入的 proxy_config.ini"
	RestoreNoop       RestoreAction = "没有找到 proxy_config.ini，无需还原"
)

// RestoreProxyConfig 还原 install 对 proxy_config.ini 做的改动：
// 有 .bak 则还原并删掉 .bak，否则删除我们创建的 proxy_config.ini。
func RestoreProxyConfig(prefix string) (RestoreAction, error) {
	path := ProxyConfigPath(prefix)
	bak := path + ".bak"
	if _, err := os.Stat(bak); err == nil {
		if err := os.Rename(bak, path); err != nil {
			return "", fmt.Errorf("还原 %s 失败: %w", path, err)
		}
		return RestoreFromBackup, nil
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RestoreNoop, nil
		}
		return "", fmt.Errorf("删除 %s 失败: %w", path, err)
	}
	return RestoreRemoved, nil
}

// ConfigState 描述 proxy_config.ini 的当前状态。
type ConfigState string

const (
	ConfigOK        ConfigState = "ok"        // 已是期望的代理配置
	ConfigMissing   ConfigState = "missing"   // 文件不存在
	ConfigDifferent ConfigState = "different" // 存在但内容与期望不同
)

// CheckProxyConfig 检查 proxy_config.ini 是否已是端口为 port 的本地代理配置。
func CheckProxyConfig(prefix string, port int) (ConfigState, error) {
	data, err := os.ReadFile(ProxyConfigPath(prefix))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ConfigMissing, nil
		}
		return "", fmt.Errorf("读取 proxy_config.ini 失败: %w", err)
	}
	if strings.TrimRight(string(data), "\r\n") == strings.TrimRight(ProxyConfigContent(port), "\r\n") {
		return ConfigOK, nil
	}
	return ConfigDifferent, nil
}
