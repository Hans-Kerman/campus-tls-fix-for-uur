package proxy

import (
	"context"
	"net"
	"strings"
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
// 对需要备用 IP 的域名优先连备用 IP；失败再退回正常解析结果，避免把连接彻底掐死。
func (s *Server) dialUpstream(ctx context.Context, target string) (conn net.Conn, dialed string, err error) {
	dialer := &net.Dialer{Timeout: s.dialTimeout()}
	host, port, splitErr := net.SplitHostPort(target)
	if splitErr == nil {
		if ip, ok := preferredIP(host); ok {
			alt := net.JoinHostPort(ip, port)
			if c, altErr := dialer.DialContext(ctx, "tcp", alt); altErr == nil {
				return c, alt, nil
			}
			// 备用 IP 不可用时退回正常地址。
		}
	}
	c, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, target, err
	}
	return c, target, nil
}
