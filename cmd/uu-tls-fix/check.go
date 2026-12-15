package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Hans-Kerman/campus-tls-fix-for-uur/internal/proxy"
)

const (
	directProbeTimeout = 3 * time.Second
	proxyProbeTimeout  = 5 * time.Second
	// 经代理的探测会重试：校园网对 sig-* 的境外备用节点随机丢包，单次失败不代表代理有问题。
	proxyProbeAttempts = 3
)

// endpoints 是 UU 远程客户端依赖的 *.nrd.nie.163.com 端点（与上游 Windows 修复工具一致）。
var endpoints = []string{
	"api.nrd.nie.163.com",
	"api-dcdn.nrd.nie.163.com",
	"api-event.nrd.nie.163.com",
	"api-ipv4.nrd.nie.163.com",
	"sig-3303-d.nrd.nie.163.com",
	"relay-mg-3303-d.nrd.nie.163.com",
}

type probeResult struct {
	ok       bool
	dur      time.Duration
	err      error
	timeout  bool
	attempts int
}

func (r probeResult) String() string {
	if r.ok {
		if r.attempts > 1 {
			return fmt.Sprintf("成功 %dms（第 %d 次尝试）", r.dur.Milliseconds(), r.attempts)
		}
		return fmt.Sprintf("成功 %dms", r.dur.Milliseconds())
	}
	if r.timeout {
		return fmt.Sprintf("超时 (%.1fs)", r.dur.Seconds())
	}
	if r.err != nil {
		return "失败: " + shortErr(r.err)
	}
	return "失败"
}

func shortErr(err error) string {
	msg := err.Error()
	if len(msg) > 60 {
		msg = msg[:60] + "…"
	}
	return strings.ReplaceAll(msg, "\n", " ")
}

func errorsIsTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// probeTLS 通过 dial 建立到 host:443 的连接并完成 TLS 握手（只验证握手，不校验证书）。
func probeTLS(dial func(ctx context.Context) (net.Conn, error), host string, timeout time.Duration) probeResult {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := dial(ctx)
	if err != nil {
		return probeResult{err: err, dur: time.Since(start), timeout: errorsIsTimeout(err)}
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return probeResult{err: err, dur: time.Since(start), timeout: errorsIsTimeout(err)}
	}
	return probeResult{ok: true, dur: time.Since(start)}
}

func directProbe(host string) probeResult {
	return probeTLS(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", net.JoinHostPort(host, "443"))
	}, host, directProbeTimeout)
}

func proxyProbe(listen, host string) probeResult {
	var last probeResult
	for attempt := 1; attempt <= proxyProbeAttempts; attempt++ {
		r := probeTLS(func(ctx context.Context) (net.Conn, error) {
			return proxy.DialSocks5(ctx, listen, net.JoinHostPort(host, "443"), proxyProbeTimeout)
		}, host, proxyProbeTimeout)
		if r.ok {
			r.attempts = attempt
			return r
		}
		last = r
	}
	last.attempts = proxyProbeAttempts
	return last
}

func cmdCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	listen := fs.String("listen", proxy.DefaultListen, "本地 SOCKS5 代理监听地址")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "端点\t直连\t经本地代理")
	directOK, proxyOK := 0, 0
	for _, host := range endpoints {
		d := directProbe(host)
		p := proxyProbe(*listen, host)
		if d.ok {
			directOK++
		}
		if p.ok {
			proxyOK++
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", host, d, p)
	}
	_ = w.Flush()

	fmt.Printf("\n直连成功 %d/%d，经代理成功 %d/%d\n", directOK, len(endpoints), proxyOK, len(endpoints))
	if directOK == len(endpoints) {
		fmt.Println("提示：当前网络直连全部成功，可能没有 SNI 阻断；本工具保持开启也不影响使用。")
	}
	if proxyOK == len(endpoints) {
		return 0
	}
	fmt.Printf("经代理测试未全部成功：请确认 uu-tls-fix 服务在运行（uu-tls-fix status），或监听地址 %s 是否正确。\n", *listen)
	return 1
}
