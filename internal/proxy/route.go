package proxy

import (
	"context"
	"net"
	"strings"
	"time"
)

// 部分校园网除了 SNI 丢包，还把这些域名当前解析到的 IP 在 TCP 层就丢掉了。
// 这里沿用上游 Windows 修复工具（campus-tls-fix）踩过的备用节点：
//   - api.nrd.nie.163.com / api-ipv4.nrd.nie.163.com：123.58.184.232 → 112.13.123.98
//   - sig-*.nrd.nie.163.com：223.252.194.149 → 34.95.122.33
//
// 这些备用 IP 仍然是同一套网易服务（TLS SNI 不变），只是被阻断的 IP 之外的可用入口。
const (
	preferredAPIIP = "112.13.123.98"
	preferredSigIP = "34.95.122.33"
)

// 备用节点（例如 sig-* 的 34.95.122.33）在校园网里经常丢 SYN，
// 单次连接失败率不低，所以每个备用 IP 多试几次再退回系统解析。
const (
	preferredDialAttempts = 3
	preferredDialTimeout  = 2 * time.Second
)

// preferredIP 返回域名应改连的备用 IP；没有特殊处理时返回 false。
func preferredIP(host string) (string, bool) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	switch {
	case h == "api.nrd.nie.163.com", h == "api-ipv4.nrd.nie.163.com":
		return preferredAPIIP, true
	case strings.HasPrefix(h, "sig-") && strings.HasSuffix(h, ".nrd.nie.163.com"):
		return preferredSigIP, true
	}
	return "", false
}

// dialUpstream 连接 SOCKS5 CONNECT 的目标。
// 对需要备用 IP 的域名会先重试备用 IP；全部失败再退回正常解析结果，避免把连接彻底掐死。
func (s *Server) dialUpstream(ctx context.Context, target string) (conn net.Conn, dialed string, err error) {
	host, port, splitErr := net.SplitHostPort(target)
	if splitErr == nil {
		if ip, ok := preferredIP(host); ok {
			alt := net.JoinHostPort(ip, port)
			var lastErr error
			for attempt := 1; attempt <= preferredDialAttempts; attempt++ {
				d := &net.Dialer{Timeout: preferredDialTimeout}
				c, altErr := d.DialContext(ctx, "tcp", alt)
				if altErr == nil {
					return c, alt, nil
				}
				lastErr = altErr
				if ctx.Err() != nil {
					break
				}
			}
			s.logf("备用节点连接失败 upstream=%s 尝试 %d 次 err=%v，退回系统解析", alt, preferredDialAttempts, lastErr)
		}
	}
	d := &net.Dialer{Timeout: s.dialTimeout()}
	c, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, target, err
	}
	return c, target, nil
}
