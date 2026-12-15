package systemd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderUnit(t *testing.T) {
	unit := RenderUnit("/usr/local/bin/uu-tls-fix", "127.0.0.1:17899")
	for _, want := range []string{
		"[Unit]",
		"[Service]",
		"Type=simple",
		"ExecStart=/usr/local/bin/uu-tls-fix run --listen 127.0.0.1:17899",
		"Restart=on-failure",
		"[Install]",
		"WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit 缺少 %q:\n%s", want, unit)
		}
	}
	// 路径带空格时要加引号，避免 ExecStart 被拆成多个参数。
	quoted := RenderUnit("/home/a b/bin/uu-tls-fix", "127.0.0.1:17899")
	if !strings.Contains(quoted, `ExecStart="/home/a b/bin/uu-tls-fix" run --listen 127.0.0.1:17899`) {
		t.Errorf("带空格路径未加引号:\n%s", quoted)
	}
}

func TestUnitPath(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	got, err := UnitPath()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(cfg, "systemd", "user", ServiceName)
	if got != want {
		t.Errorf("UnitPath = %q，期望 %q", got, want)
	}

	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", cfg)
	got, err = UnitPath()
	if err != nil {
		t.Fatal(err)
	}
	want = filepath.Join(cfg, ".config", "systemd", "user", ServiceName)
	if got != want {
		t.Errorf("UnitPath = %q，期望 %q", got, want)
	}
}

// fakeSystemctl 在 PATH 最前面放一个假的 systemctl，记录参数并返回 exitCode。
func fakeSystemctl(t *testing.T, exitCode string) (logPath string) {
	t.Helper()
	binDir := t.TempDir()
	logPath = filepath.Join(t.TempDir(), "calls.log")
	script := "#!/bin/sh\necho \"$@\" >> \"" + logPath + "\"\n"
	if exitCode != "0" {
		script += "echo 'Failed to connect to bus: No medium found' >&2\n"
	}
	script += "exit " + exitCode + "\n"
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	return logPath
}

func TestInstallAndUninstall(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	calls := fakeSystemctl(t, "0")

	res, err := Install("/usr/local/bin/uu-tls-fix", "127.0.0.1:17899")
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("不应有警告: %v", res.Warnings)
	}
	unit, err := os.ReadFile(res.UnitPath)
	if err != nil {
		t.Fatalf("读 unit 失败: %v", err)
	}
	if !strings.Contains(string(unit), "ExecStart=/usr/local/bin/uu-tls-fix run --listen 127.0.0.1:17899") {
		t.Errorf("unit 内容不符:\n%s", unit)
	}
	logged, _ := os.ReadFile(calls)
	got := string(logged)
	for _, want := range []string{"--user daemon-reload", "--user enable " + ServiceName, "--user restart " + ServiceName} {
		if !strings.Contains(got, want) {
			t.Errorf("systemctl 调用缺少 %q，实际记录:\n%s", want, got)
		}
	}

	res, err = Uninstall()
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("不应有警告: %v", res.Warnings)
	}
	if _, err := os.Stat(res.UnitPath); !os.IsNotExist(err) {
		t.Error("卸载后 unit 文件应被删除")
	}
	logged, _ = os.ReadFile(calls)
	if !strings.Contains(string(logged), "--user disable --now "+ServiceName) {
		t.Errorf("卸载未调用 disable --now:\n%s", logged)
	}
}

func TestInstallWarnsWhenSystemctlFails(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	fakeSystemctl(t, "1")
	res, err := Install("/usr/local/bin/uu-tls-fix", "127.0.0.1:17899")
	if err != nil {
		t.Fatalf("Install 不应因 systemctl 失败而报错: %v", err)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("应给出 systemctl 失败警告")
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "手动执行") || !strings.Contains(joined, "systemctl --user enable "+ServiceName) || !strings.Contains(joined, "systemctl --user restart "+ServiceName) {
		t.Errorf("警告应包含手动命令提示:\n%s", joined)
	}
	if _, err := os.Stat(res.UnitPath); err != nil {
		t.Errorf("unit 文件仍应写出: %v", err)
	}
}
