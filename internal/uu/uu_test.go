package uu

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakePrefix(t *testing.T) string {
	t.Helper()
	prefix := t.TempDir()
	if err := os.MkdirAll(GameViewerDir(prefix), 0o755); err != nil {
		t.Fatal(err)
	}
	return prefix
}

func TestProxyConfigContent(t *testing.T) {
	want := "[Proxy]\nsettingType=2\ntype=2\nhost=127.0.0.1\nport=17899\nusername=\nbypass=\npassword=\n"
	if got := ProxyConfigContent(17899); got != want {
		t.Errorf("ProxyConfigContent = %q，期望 %q", got, want)
	}
}

func TestDiscoverPrefixExplicit(t *testing.T) {
	prefix := fakePrefix(t)
	got, err := DiscoverPrefix(prefix)
	if err != nil {
		t.Fatalf("DiscoverPrefix(explicit) = %v", err)
	}
	if got != prefix {
		t.Errorf("返回 %q，期望 %q", got, prefix)
	}

	empty := t.TempDir()
	if _, err := DiscoverPrefix(empty); err == nil {
		t.Error("没有 GameViewer 目录的前缀应报错")
	} else if !strings.Contains(err.Error(), "GameViewer") {
		t.Errorf("错误信息应提示缺少 GameViewer: %v", err)
	}
}

func TestDiscoverPrefixEnv(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("WINEPREFIX", "")

	// 默认位置 ~/.local/share/uur/wine
	defaultPrefix := filepath.Join(home, ".local", "share", "uur", "wine")
	if err := os.MkdirAll(GameViewerDir(defaultPrefix), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := DiscoverPrefix("")
	if err != nil || got != defaultPrefix {
		t.Fatalf("DiscoverPrefix = (%q, %v)，期望默认 uur 前缀", got, err)
	}

	// XDG_DATA_HOME 优先于 ~/.local/share
	xdg := t.TempDir()
	xdgPrefix := filepath.Join(xdg, "uur", "wine")
	if err := os.MkdirAll(GameViewerDir(xdgPrefix), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_DATA_HOME", xdg)
	got, err = DiscoverPrefix("")
	if err != nil || got != xdgPrefix {
		t.Fatalf("DiscoverPrefix = (%q, %v)，期望 XDG_DATA_HOME 下的前缀", got, err)
	}

	// 都没有时退到 WINEPREFIX
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	wp := fakePrefix(t)
	t.Setenv("WINEPREFIX", wp)
	got, err = DiscoverPrefix("")
	if err != nil || got != wp {
		t.Fatalf("DiscoverPrefix = (%q, %v)，期望 WINEPREFIX", got, err)
	}

	// 找不到任何有效前缀
	t.Setenv("WINEPREFIX", "")
	if _, err := DiscoverPrefix(""); err == nil {
		t.Error("应报未找到前缀")
	} else if !strings.Contains(err.Error(), "uur setup") {
		t.Errorf("错误信息应提示 uur setup: %v", err)
	}
}

func TestWriteProxyConfigFreshAndRestore(t *testing.T) {
	prefix := fakePrefix(t)
	res, err := WriteProxyConfig(prefix, 17899)
	if err != nil {
		t.Fatalf("WriteProxyConfig: %v", err)
	}
	if !res.Changed || res.Backup != "" {
		t.Errorf("全新写入结果异常: %+v", res)
	}
	data, err := os.ReadFile(ProxyConfigPath(prefix))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != ProxyConfigContent(17899) {
		t.Errorf("写入内容不符:\n%s", data)
	}
	if state, err := CheckProxyConfig(prefix, 17899); err != nil || state != ConfigOK {
		t.Errorf("CheckProxyConfig = (%q, %v)，期望 ok", state, err)
	}
	// 端口不匹配时视为不同
	if state, _ := CheckProxyConfig(prefix, 18000); state != ConfigDifferent {
		t.Errorf("CheckProxyConfig(18000) = %q，期望 different", state)
	}

	action, err := RestoreProxyConfig(prefix)
	if err != nil || action != RestoreRemoved {
		t.Fatalf("RestoreProxyConfig = (%q, %v)，期望删除", action, err)
	}
	if _, err := os.Stat(ProxyConfigPath(prefix)); !os.IsNotExist(err) {
		t.Error("还原后 proxy_config.ini 应被删除")
	}
	if state, _ := CheckProxyConfig(prefix, 17899); state != ConfigMissing {
		t.Errorf("还原后状态应为 missing，得到 %q", state)
	}
}

func TestWriteProxyConfigBackupExisting(t *testing.T) {
	prefix := fakePrefix(t)
	path := ProxyConfigPath(prefix)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	original := "[Proxy]\nsettingType=0\ntype=0\nhost=\nport=0\n"
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := WriteProxyConfig(prefix, 17899)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || res.Backup != path+".bak" {
		t.Errorf("首次写入结果异常: %+v", res)
	}
	bak, err := os.ReadFile(path + ".bak")
	if err != nil || string(bak) != original {
		t.Fatalf("备份内容不符: %q, %v", bak, err)
	}

	// 重复写入：内容一致，不改文件也不覆盖备份。
	res, err = WriteProxyConfig(prefix, 17899)
	if err != nil {
		t.Fatal(err)
	}
	if res.Changed {
		t.Error("相同内容重复写入不应标记 Changed")
	}
	if bak2, _ := os.ReadFile(path + ".bak"); string(bak2) != original {
		t.Error("重复写入不应修改备份")
	}

	// 换端口：覆盖配置，但保留最早的备份。
	res, err = WriteProxyConfig(prefix, 18000)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed {
		t.Error("端口变化应标记 Changed")
	}
	if bak3, _ := os.ReadFile(path + ".bak"); string(bak3) != original {
		t.Error("换端口写入不应覆盖最早的备份")
	}

	// 还原：恢复最初内容并清掉 .bak。
	action, err := RestoreProxyConfig(prefix)
	if err != nil || action != RestoreFromBackup {
		t.Fatalf("RestoreProxyConfig = (%q, %v)，期望从备份还原", action, err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != original {
		t.Errorf("还原内容 = %q，期望 %q", got, original)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Error("还原后 .bak 应被移除")
	}
}

func TestRestoreProxyConfigNoop(t *testing.T) {
	prefix := fakePrefix(t)
	action, err := RestoreProxyConfig(prefix)
	if err != nil || action != RestoreNoop {
		t.Fatalf("RestoreProxyConfig = (%q, %v)，期望 noop", action, err)
	}
}
