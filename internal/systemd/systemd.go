// Package systemd 管理 uu-tls-fix 的用户级 systemd 服务。
package systemd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// ServiceName 是用户级 unit 的名字。
const ServiceName = "uu-tls-fix.service"

// UnitDir 返回用户级 systemd unit 目录（$XDG_CONFIG_HOME/systemd/user 或 ~/.config/systemd/user）。
func UnitDir() (string, error) {
	if cfg := os.Getenv("XDG_CONFIG_HOME"); cfg != "" {
		return filepath.Join(cfg, "systemd", "user"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("无法确定用户主目录")
	}
	return filepath.Join(home, ".config", "systemd", "user"), nil
}

// UnitPath 返回 uu-tls-fix.service 的完整路径。
func UnitPath() (string, error) {
	dir, err := UnitDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, ServiceName), nil
}

// RenderUnit 生成 user unit 内容。listen 形如 127.0.0.1:17899。
func RenderUnit(exePath, listen string) string {
	return strings.Join([]string{
		"[Unit]",
		"Description=uu-tls-fix — 给 uur（UU 远程）用的校园网 SNI 分片代理",
		"After=network.target",
		"",
		"[Service]",
		"Type=simple",
		"ExecStart=" + quoteExec(exePath) + " run --listen " + listen,
		"Restart=on-failure",
		"RestartSec=2",
		"",
		"[Install]",
		"WantedBy=default.target",
		"",
	}, "\n")
}

func quoteExec(path string) string {
	if strings.ContainsAny(path, " \t\"'\\") {
		return strconv.Quote(path)
	}
	return path
}

// Result 是一次 Install / Uninstall 的结果。
type Result struct {
	UnitPath string
	// Warnings 是可忽略但需要告诉用户的问题（例如 systemctl --user 不可用）。
	Warnings []string
}

// Install 写入 user unit 并执行 daemon-reload + enable + restart（可重复执行，升级后能重启服务）。
// 文件写入失败才返回 error；systemctl 调用失败记入 Warnings，并给出手动命令提示。
func Install(exePath, listen string) (Result, error) {
	path, err := UnitPath()
	if err != nil {
		return Result{}, err
	}
	res := Result{UnitPath: path}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return res, fmt.Errorf("创建 %s 失败: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(RenderUnit(exePath, listen)), 0o644); err != nil {
		return res, fmt.Errorf("写入 %s 失败: %w", path, err)
	}
	res.Warnings = append(res.Warnings, runSystemctl("daemon-reload")...)
	// 先 enable 再 restart：新安装时 restart 会把服务拉起来；二次执行（升级二进制后重跑 install）
	// 时也能让新二进制生效，而 enable --now 在服务已 active 时不会重启。
	res.Warnings = append(res.Warnings, runSystemctl("enable", ServiceName)...)
	res.Warnings = append(res.Warnings, runSystemctl("restart", ServiceName)...)
	return res, nil
}

// Uninstall 停用并删除 user unit（以及 daemon-reload）。
func Uninstall() (Result, error) {
	path, err := UnitPath()
	if err != nil {
		return Result{}, err
	}
	res := Result{UnitPath: path}
	res.Warnings = append(res.Warnings, runSystemctl("disable", "--now", ServiceName)...)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return res, fmt.Errorf("删除 %s 失败: %w", path, err)
	}
	res.Warnings = append(res.Warnings, runSystemctl("daemon-reload")...)
	return res, nil
}

// ActiveState 返回 `systemctl --user is-active uu-tls-fix.service` 的结果
// （active / inactive / failed / activating / unknown 等）。
func ActiveState() (string, error) {
	cmd := exec.Command("systemctl", "--user", "is-active", ServiceName)
	out, err := cmd.Output()
	state := strings.TrimSpace(string(out))
	if state != "" {
		// is-active 在 inactive/failed 时退出码非 0，但仍返回状态词。
		return state, nil
	}
	if err != nil {
		return "", fmt.Errorf("systemctl --user is-active 不可用: %w", err)
	}
	return state, nil
}

// runSystemctl 运行一条 systemctl --user 命令；失败时返回一条含手动命令的警告。
func runSystemctl(args ...string) []string {
	cmd := exec.Command("systemctl", append([]string{"--user"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	detail := strings.TrimSpace(string(out))
	manual := "systemctl --user " + strings.Join(args, " ")
	if detail != "" {
		return []string{fmt.Sprintf("systemctl 执行失败（%v）：%s；请手动执行：%s", err, detail, manual)}
	}
	return []string{fmt.Sprintf("systemctl 执行失败（%v）；请手动执行：%s", err, manual)}
}
