// Package proxy 实现 uu-tls-fix 的本地 SOCKS5 代理。
//
// 只支持无需认证的 CONNECT；对目标连接里 SNI 命中白名单（默认 *.nrd.nie.163.com）
// 的 TLS ClientHello 做拆帧，其余流量原样转发。
package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Hans-Kerman/campus-tls-fix-for-uur/internal/tlsfrag"
)

// DefaultListen 是代理默认监听地址，与上游 Windows 工具保持一致。
const DefaultListen = "127.0.0.1:17899"

// DefaultPort 是 DefaultListen 的端口。
const DefaultPort = 17899

const (
	socksVersion = 0x05

	methodNoAuth       = 0x00
	methodNoAcceptable = 0xff

	cmdConnect      = 0x01
	cmdUnsupported  = 0x07
	atypIPv4        = 0x01
	atypDomain      = 0x03
	atypIPv6        = 0x04
	repSuccess      = 0x00
	repGeneralFail  = 0x01
	repHostUnreach  = 0x04
	repConnRefused  = 0x05
	maxInitialBytes = 16 * 1024
)

// DefaultInitialReadTimeout 是等待 ClientHello 完整到达的累积窗口，超时则原样透传。
const DefaultInitialReadTimeout = 500 * time.Millisecond

// Server 是本地 SOCKS5 + TLS 分片代理。
type Server struct {
	// ListenAddr 是监听地址，传给 Listen。
	ListenAddr string
	// Match 判断某 SNI 是否需要分片，nil 时用 tlsfrag.MatchHost。
	Match func(host string) bool
	// DialTimeout 是连接上游的超时，默认 10s。
	DialTimeout time.Duration
	// InitialReadTimeout 是等待完整 ClientHello 的时间，默认 500ms。
	InitialReadTimeout time.Duration
	// Logger 记录每个连接的转发情况，nil 时不记录。
	Logger *log.Logger

	listener net.Listener

	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

// Listen 绑定监听地址并返回已就绪的 Server。
func Listen(addr string) (*Server, error) {
	s := &Server{ListenAddr: addr, conns: make(map[net.Conn]struct{})}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s.listener = ln
	return s, nil
}

// Addr 返回实际监听地址（Listen 使用 :0 时可用于拿到真实端口）。
func (s *Server) Addr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

func (s *Server) match(host string) bool {
	if s.Match != nil {
		return s.Match(host)
	}
	return tlsfrag.MatchHost(host)
}

func (s *Server) dialTimeout() time.Duration {
	if s.DialTimeout > 0 {
		return s.DialTimeout
	}
	return 10 * time.Second
}

func (s *Server) initialReadTimeout() time.Duration {
	if s.InitialReadTimeout > 0 {
		return s.InitialReadTimeout
	}
	return DefaultInitialReadTimeout
}

func (s *Server) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

// Serve 接受连接直到 ctx 被取消或服务被关闭；正常关闭返回 nil。
func (s *Server) Serve(ctx context.Context) error {
	if s.listener == nil {
		return errors.New("proxy: 未监听")
	}
	stop := context.AfterFunc(ctx, func() {
		_ = s.Close()
	})
	defer stop()

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.track(conn, true)
		go func() {
			defer s.track(conn, false)
			s.handle(ctx, conn)
		}()
	}
}

func (s *Server) track(conn net.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		s.conns[conn] = struct{}{}
		return
	}
	delete(s.conns, conn)
}

// Close 关闭监听和所有活跃连接。
func (s *Server) Close() error {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

func (s *Server) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	target, err := readSocksRequest(conn)
	if err != nil {
		return
	}
	remote, dialed, err := s.dialUpstream(ctx, target)
	if err != nil {
		rep := byte(repHostUnreach)
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			rep = repConnRefused
		}
		_ = writeSocksReply(conn, rep)
		s.logf("连接上游失败 target=%s err=%v", target, err)
		return
	}
	defer remote.Close()
	if err := writeSocksReply(conn, repSuccess); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	s.relay(conn, remote, target, dialed)
}

// readSocksRequest 完成 SOCKS5 握手并返回目标地址（host:port）。
// 不支持的客户端直接关闭连接。
func readSocksRequest(conn net.Conn) (string, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", err
	}
	if head[0] != socksVersion {
		return "", errors.New("不是 SOCKS5 请求")
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", err
	}
	noAuth := false
	for _, m := range methods {
		if m == methodNoAuth {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = conn.Write([]byte{socksVersion, methodNoAcceptable})
		return "", errors.New("客户端不支持 no-auth")
	}
	if _, err := conn.Write([]byte{socksVersion, methodNoAuth}); err != nil {
		return "", err
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return "", err
	}
	if req[0] != socksVersion {
		return "", errors.New("非法的 SOCKS5 请求头")
	}
	if req[1] != cmdConnect {
		_ = writeSocksReply(conn, cmdUnsupported)
		return "", errors.New("仅支持 CONNECT")
	}
	var host string
	switch req[3] {
	case atypIPv4:
		addr := make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", err
		}
		host = net.IP(addr).String()
	case atypIPv6:
		addr := make([]byte, 16)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", err
		}
		host = net.IP(addr).String()
	case atypDomain:
		length, err := readByte(conn)
		if err != nil {
			return "", err
		}
		name := make([]byte, int(length))
		if _, err := io.ReadFull(conn, name); err != nil {
			return "", err
		}
		host = string(name)
	default:
		_ = writeSocksReply(conn, repGeneralFail)
		return "", errors.New("未知的地址类型")
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return "", err
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(portBuf)))
	return net.JoinHostPort(host, port), nil
}

func readByte(r io.Reader) (byte, error) {
	b := make([]byte, 1)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, err
	}
	return b[0], nil
}

func writeSocksReply(conn net.Conn, rep byte) error {
	// 绑定地址固定填 0.0.0.0:0。
	_, err := conn.Write([]byte{socksVersion, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// relay 读取客户端首个数据块并按需拆帧，然后双向转发。
func (s *Server) relay(conn, remote net.Conn, target, dialed string) {
	initial, err := s.readInitial(conn)
	if err != nil {
		return
	}
	payload := initial
	fragmented := false
	sni := ""
	host, fragOut, ok := tryFragment(initial)
	if ok && s.match(host) {
		payload = fragOut
		fragmented = true
		sni = host
	}
	if _, err := remote.Write(payload); err != nil {
		return
	}
	s.logf("转发 target=%s upstream=%s sni=%s fragmented=%t", target, dialed, sni, fragmented)

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(conn, remote)
		closeWrite(conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(remote, conn)
		closeWrite(remote)
		done <- struct{}{}
	}()
	<-done
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = conn.Close()
		_ = remote.Close()
		<-done
	}
}

// readInitial 尝试读到一条完整 TLS Handshake Record，或在超时/非 TLS 时返回
// 已读到的原始字节（用于原样透传）。
func (s *Server) readInitial(conn net.Conn) ([]byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(s.initialReadTimeout()))
	defer conn.SetReadDeadline(time.Time{})

	buf := make([]byte, 0, 2048)
	tmp := make([]byte, 2048)
	for len(buf) < maxInitialBytes {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if len(buf) >= 5 {
			total, isTLS := tlsfrag.FirstRecordLen(buf)
			switch {
			case !isTLS:
				// 不是 TLS ClientHello（HTTP 等），原样透传。
				return buf, nil
			case len(buf) >= total && total > 0:
				return buf, nil
			}
		}
		if err != nil {
			if len(buf) > 0 {
				// 超时或对端半关闭：把已收到的部分原样转发。
				return buf, nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				// 对端还没发数据（服务器先说话的协议）：不阻塞，直接进入双向透传。
				return buf, nil
			}
			return nil, err
		}
	}
	return buf, nil
}

// tryFragment 判断 data 开头是否为完整的 ClientHello Record 并尝试拆帧。
func tryFragment(data []byte) (host string, out []byte, ok bool) {
	total, isTLS := tlsfrag.FirstRecordLen(data)
	if !isTLS || len(data) < total {
		return "", nil, false
	}
	frag, host, ok := tlsfrag.SplitClientHello(data[:total])
	if !ok {
		return "", nil, false
	}
	out = make([]byte, 0, len(data)+5)
	out = append(out, frag...)
	out = append(out, data[total:]...)
	return host, out, true
}

func closeWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
