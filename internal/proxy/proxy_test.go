package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Hans-Kerman/campus-tls-fix-for-uur/internal/tlsfrag"
)

// recordingConn 记录服务端收到的前若干字节，用来断言代理发出的 ClientHello 形态。
type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if len(c.buf) < 8192 {
			c.buf = append(c.buf, p[:n]...)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordingConn) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf...)
}

func startProxy(t *testing.T) string {
	t.Helper()
	s, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve 返回错误: %v", err)
		}
	})
	return s.Addr()
}

func testTLSConfig(t *testing.T, host string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// startTLSUpstream 起一个本地 TLS 服务，记录客户端发来的原始字节，并把握手结果发到 errCh。
func startTLSUpstream(t *testing.T, serverName string) (addr string, recorded func() []byte, errCh chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	rec := make(chan *recordingConn, 1)
	errCh = make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		rc := &recordingConn{Conn: conn}
		rec <- rc
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		tlsConn := tls.Server(rc, testTLSConfig(t, serverName))
		defer tlsConn.Close()
		if err := tlsConn.Handshake(); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
		_, _ = io.Copy(io.Discard, tlsConn)
	}()

	var once sync.Once
	var rc *recordingConn
	recorded = func() []byte {
		once.Do(func() { rc = <-rec })
		return rc.Bytes()
	}
	return ln.Addr().String(), recorded, errCh
}

func handshakeThroughProxy(t *testing.T, proxyAddr, upstreamAddr, sni string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialSocks5(ctx, proxyAddr, upstreamAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("DialSocks5: %v", err)
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
	_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS 握手失败: %v", err)
	}
}

func TestWhitelistedSNIIsSplit(t *testing.T) {
	proxyAddr := startProxy(t)
	upAddr, recorded, errCh := startTLSUpstream(t, "api.nrd.nie.163.com")
	handshakeThroughProxy(t, proxyAddr, upAddr, "api.nrd.nie.163.com")
	if err := <-errCh; err != nil {
		t.Fatalf("上游 TLS 握手失败: %v", err)
	}
	data := recorded()
	host := []byte("api.nrd.nie.163.com")
	l1, ok := tlsfrag.FirstRecordLen(data)
	if !ok || l1 >= len(data) {
		t.Fatalf("第一帧长度异常: l1=%d len=%d", l1, len(data))
	}
	second := data[l1:]
	l2, ok := tlsfrag.FirstRecordLen(second)
	if !ok || l1+l2 > len(data) {
		t.Fatalf("第二帧长度异常: l2=%d", l2)
	}
	if bytes.Contains(data[:l1], host) {
		t.Error("第一条 Record 仍包含完整 SNI")
	}
	if bytes.Contains(second[:l2], host) {
		t.Error("第二条 Record 仍包含完整 SNI")
	}
	reassembled := append(append([]byte{}, data[5:l1]...), second[5:l2]...)
	if !bytes.Contains(reassembled, host) {
		t.Error("两条 Record 重组后找不到 SNI，handshake 可能被破坏")
	}
}

func TestOtherSNIPassesThrough(t *testing.T) {
	proxyAddr := startProxy(t)
	upAddr, recorded, errCh := startTLSUpstream(t, "www.example.com")
	handshakeThroughProxy(t, proxyAddr, upAddr, "www.example.com")
	if err := <-errCh; err != nil {
		t.Fatalf("上游 TLS 握手失败: %v", err)
	}
	data := recorded()
	host := []byte("www.example.com")
	l1, ok := tlsfrag.FirstRecordLen(data)
	if !ok {
		t.Fatal("第一帧不是 TLS Handshake Record")
	}
	if !bytes.Contains(data[:l1], host) {
		t.Error("非白名单域名的 ClientHello 应原样转发（完整 SNI 留在第一条 Record）")
	}
}

func TestPlainTCPPassthrough(t *testing.T) {
	proxyAddr := startProxy(t)
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echoLn.Close() })
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialSocks5(ctx, proxyAddr, echoLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("DialSocks5: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello uu")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("hello uu"))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("读回显失败: %v", err)
	}
	if string(buf) != "hello uu" {
		t.Errorf("回显 = %q", buf)
	}
}

func TestSocks5RejectsUDPAssociate(t *testing.T) {
	proxyAddr := startProxy(t)
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[1] != 0x00 {
		t.Fatalf("认证回复异常: % x, %v", resp, err)
	}
	// CMD=0x03 (UDP ASSOCIATE)
	req := []byte{0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x35}
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil {
		t.Fatal(err)
	}
	if rep[0] != 0x05 || rep[1] != 0x07 {
		t.Errorf("UDP ASSOCIATE 回复 = % x，期望 rep=0x07", rep)
	}
}

func TestSocks5RejectsNonNoAuth(t *testing.T) {
	proxyAddr := startProxy(t)
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatal(err)
	}
	if resp[0] != 0x05 || resp[1] != 0xff {
		t.Errorf("回复 = % x，期望 05 ff", resp)
	}
}

func TestDialSocks5ConnectFailure(t *testing.T) {
	proxyAddr := startProxy(t)
	// 先占一个端口再关掉，得到一个大概率拒绝连接的地址。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := DialSocks5(ctx, proxyAddr, dead, 3*time.Second); err == nil {
		t.Error("连接已关闭端口应失败")
	}
}
