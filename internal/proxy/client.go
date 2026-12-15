package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// DialSocks5 通过 proxyAddr 上的本地 SOCKS5 代理（no-auth，CONNECT）连到 target（host:port）。
// 供 check 子命令与测试使用。
func DialSocks5(ctx context.Context, proxyAddr, target string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("目标地址非法: %w", err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("目标端口非法: %w", err)
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write([]byte{socksVersion, 0x01, methodNoAuth}); err != nil {
		return nil, err
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return nil, err
	}
	if greeting[0] != socksVersion || greeting[1] != methodNoAuth {
		return nil, fmt.Errorf("代理拒绝认证方式: % x", greeting)
	}

	req := []byte{socksVersion, cmdConnect, 0x00}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			req = append(req, atypIPv4)
			req = append(req, ip.AsSlice()...)
		} else {
			req = append(req, atypIPv6)
			req = append(req, ip.AsSlice()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("域名过长")
		}
		req = append(req, atypDomain, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	if head[0] != socksVersion {
		return nil, fmt.Errorf("代理回复非法: % x", head)
	}
	if head[1] != repSuccess {
		return nil, fmt.Errorf("代理 CONNECT 失败 (rep=0x%02x)", head[1])
	}
	var skip int
	switch head[3] {
	case atypIPv4:
		skip = 4
	case atypIPv6:
		skip = 16
	case atypDomain:
		n, err := readByte(conn)
		if err != nil {
			return nil, err
		}
		skip = int(n)
	default:
		return nil, fmt.Errorf("代理回复地址类型非法: 0x%02x", head[3])
	}
	tail := make([]byte, skip+2)
	if _, err := io.ReadFull(conn, tail); err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}
