// uu-tls-fix 给 uur（Wine 里的网易 UU 远程）提供本地 SOCKS5 + TLS ClientHello 分片代理，
// 绕过校园网对 *.nrd.nie.163.com 的 SNI 丢包阻断。
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/Hans-Kerman/campus-tls-fix-for-uur/internal/proxy"
	"github.com/Hans-Kerman/campus-tls-fix-for-uur/internal/systemd"
	"github.com/Hans-Kerman/campus-tls-fix-for-uur/internal/uu"
)

// Version 可在构建时用 -ldflags "-X main.Version=..." 覆盖。
var Version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:])
	case "install":
		return cmdInstall(args[1:])
	case "uninstall":
		return cmdUninstall(args[1:])
	case "check":
		return cmdCheck(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "version", "--version", "-v":
		fmt.Println("uu-tls-fix", Version)
		return 0
	case "help", "-h", "--help":
		usage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n\n", args[0])
		usage(os.Stderr)
		return 2
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `uu-tls-fix — 给 uur（UU 远程）用的校园网 SNI 分片代理

用法:
  uu-tls-fix run       [--listen 127.0.0.1:17899]
      前台运行本地 SOCKS5 代理（systemd 服务调用的就是它）。
  uu-tls-fix install   [--prefix DIR] [--listen ADDR] [--no-service]
      写入 UU 的 proxy_config.ini，并安装/启动 systemd 用户服务 uu-tls-fix.service。
  uu-tls-fix uninstall [--prefix DIR] [--no-service]
      停用并删除 systemd 用户服务，还原 proxy_config.ini。
  uu-tls-fix check     [--listen ADDR]
      对 6 个 *.nrd.nie.163.com 端点对比「直连」与「经本地代理」的 TLS 握手。
  uu-tls-fix status    [--prefix DIR] [--listen ADDR]
      查看服务状态、本地端口和 proxy_config.ini 是否就位。
  uu-tls-fix version
      打印版本。

前缀发现顺序：--prefix > $XDG_DATA_HOME/uur/wine（默认 ~/.local/share/uur/wine）> $WINEPREFIX
`)
}

// portOf 从 listen 地址（host:port）里取端口。
func portOf(listen string) (int, error) {
	_, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return 0, fmt.Errorf("监听地址 %q 非法: %w", listen, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("监听地址 %q 的端口非法", listen)
	}
	return port, nil
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	listen := fs.String("listen", proxy.DefaultListen, "本地 SOCKS5 代理监听地址")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	srv, err := proxy.Listen(*listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "监听 %s 失败: %v\n", *listen, err)
		return 1
	}
	srv.Logger = log.New(os.Stderr, "uu-tls-fix ", log.LstdFlags)
	fmt.Fprintf(os.Stderr, "uu-tls-fix 代理已监听 %s\n", srv.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := srv.Serve(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "代理异常退出: %v\n", err)
		return 1
	}
	fmt.Fprintln(os.Stderr, "uu-tls-fix 已停止")
	return 0
}

func cmdInstall(args []string) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	prefixFlag := fs.String("prefix", "", "uur 的 Wine 前缀目录（默认自动发现）")
	listen := fs.String("listen", proxy.DefaultListen, "本地 SOCKS5 代理监听地址")
	noService := fs.Bool("no-service", false, "只写 proxy_config.ini，不安装 systemd 服务")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	port, err := portOf(*listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	prefix, err := uu.DiscoverPrefix(*prefixFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("前缀: %s\n", prefix)

	res, err := uu.WriteProxyConfig(prefix, port)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if res.Changed {
		fmt.Printf("已写入 %s（本地 SOCKS5 代理 127.0.0.1:%d，无认证）\n", res.Path, port)
	} else {
		fmt.Printf("%s 已是目标配置，无需修改\n", res.Path)
	}
	if res.Backup != "" {
		fmt.Printf("原有配置已备份到 %s\n", res.Backup)
	}

	if !*noService {
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "无法确定当前二进制路径: %v\n", err)
			return 1
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		unit, err := systemd.Install(exe, *listen)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("已写入 systemd 用户单元 %s\n", unit.UnitPath)
		if len(unit.Warnings) == 0 {
			fmt.Println("已启用 uu-tls-fix.service 并启动/重启服务")
		} else {
			for _, w := range unit.Warnings {
				fmt.Fprintf(os.Stderr, "警告: %s\n", w)
			}
		}
	}

	fmt.Println("下一步：重新运行 `uur run` 启动 UU 远程；用 `uu-tls-fix check` 可验证代理是否生效。")
	return 0
}

func cmdUninstall(args []string) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	prefixFlag := fs.String("prefix", "", "uur 的 Wine 前缀目录（默认自动发现）")
	noService := fs.Bool("no-service", false, "不处理 systemd 服务，只还原 proxy_config.ini")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	code := 0
	if !*noService {
		res, err := systemd.Uninstall()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			code = 1
		} else {
			fmt.Printf("已停用并删除 systemd 用户单元 %s\n", res.UnitPath)
			for _, w := range res.Warnings {
				fmt.Fprintf(os.Stderr, "警告: %s\n", w)
			}
		}
	}
	prefix, err := uu.DiscoverPrefix(*prefixFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "跳过 proxy_config.ini 还原: %v\n", err)
		return code
	}
	action, err := uu.RestoreProxyConfig(prefix)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("%s（前缀 %s）\n", action, prefix)
	return code
}

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	prefixFlag := fs.String("prefix", "", "uur 的 Wine 前缀目录（默认自动发现）")
	listen := fs.String("listen", proxy.DefaultListen, "本地 SOCKS5 代理监听地址")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	port, err := portOf(*listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	if state, err := systemd.ActiveState(); err != nil {
		fmt.Printf("systemd 服务: 无法查询（%v）\n", err)
	} else {
		fmt.Printf("systemd 服务: %s（%s）\n", state, systemd.ServiceName)
	}

	conn, err := net.DialTimeout("tcp", *listen, time.Second)
	if err != nil {
		fmt.Printf("本地代理: %s 不可连接（%v）\n", *listen, err)
	} else {
		_ = conn.Close()
		fmt.Printf("本地代理: %s 可连接\n", *listen)
	}

	prefix, err := uu.DiscoverPrefix(*prefixFlag)
	if err != nil {
		fmt.Printf("Wine 前缀: 未找到（%v）\n", err)
		return 0
	}
	state, err := uu.CheckProxyConfig(prefix, port)
	if err != nil {
		fmt.Printf("Wine 前缀: %s（检查配置失败: %v）\n", prefix, err)
		return 0
	}
	switch state {
	case uu.ConfigOK:
		fmt.Printf("UU 配置: 已就位（%s）\n", uu.ProxyConfigPath(prefix))
	case uu.ConfigMissing:
		fmt.Printf("UU 配置: 未配置（缺少 %s，运行 uu-tls-fix install）\n", uu.ProxyConfigPath(prefix))
	default:
		fmt.Printf("UU 配置: 存在但不是 uu-tls-fix 的配置（%s，运行 uu-tls-fix install 覆盖）\n", uu.ProxyConfigPath(prefix))
	}
	return 0
}
