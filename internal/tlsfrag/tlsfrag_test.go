package tlsfrag

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// captureClientHello 借助 crypto/tls 客户端抓一条真实的 ClientHello Record。
// sni 为空时不发送 SNI 扩展。
func captureClientHello(t *testing.T, sni string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c2.Close()
	cfg := &tls.Config{InsecureSkipVerify: true, ServerName: sni}
	client := tls.Client(c1, cfg)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = client.Handshake()
		_ = client.Close()
	}()

	var buf []byte
	tmp := make([]byte, 8192)
	deadline := time.Now().Add(3 * time.Second)
	for {
		_ = c2.SetReadDeadline(deadline)
		n, err := c2.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if total, ok := FirstRecordLen(buf); ok && len(buf) >= total {
			_ = c2.Close()
			<-done
			return buf[:total]
		}
		if err != nil {
			t.Fatalf("读取 ClientHello 失败: %v（已读 %d 字节）", err, len(buf))
		}
	}
}

func TestMatchHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"api.nrd.nie.163.com", true},
		{"api-dcdn.nrd.nie.163.com", true},
		{"api-event.nrd.nie.163.com", true},
		{"api-ipv4.nrd.nie.163.com", true},
		{"sig-3303-d.nrd.nie.163.com", true},
		{"relay-mg-3303-d.nrd.nie.163.com", true},
		{"nrd.nie.163.com", true},
		{"API.NRD.NIE.163.COM", true},
		{"api.nrd.nie.163.com.", true},
		{"evilnrd.nie.163.com", false},
		{"nrd.nie.163.com.evil.com", false},
		{"www.example.com", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := MatchHost(tc.host); got != tc.want {
			t.Errorf("MatchHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestParseSNIFindsHostname(t *testing.T) {
	record := captureClientHello(t, "api.nrd.nie.163.com")
	total, ok := FirstRecordLen(record)
	if !ok || total != len(record) {
		t.Fatalf("FirstRecordLen = (%d, %v)，record 长度 %d", total, ok, len(record))
	}
	host, start, end, ok := ParseSNI(record)
	if !ok {
		t.Fatal("ParseSNI 未识别出 ClientHello SNI")
	}
	if host != "api.nrd.nie.163.com" {
		t.Errorf("SNI = %q，期望 api.nrd.nie.163.com", host)
	}
	if start <= recordHeaderLen || end > len(record) || end-start != len(host) {
		t.Errorf("SNI 位置 [%d,%d) 不合理（record 长度 %d，host 长度 %d）", start, end, len(record), len(host))
	}
	if got := string(record[start:end]); got != host {
		t.Errorf("record[start:end] = %q，期望 %q", got, host)
	}
}

func TestSplitClientHelloProducesTwoValidRecords(t *testing.T) {
	record := captureClientHello(t, "relay-mg-3303-d.nrd.nie.163.com")
	origPayload := record[recordHeaderLen:]

	out, host, ok := SplitClientHello(record)
	if !ok {
		t.Fatal("SplitClientHello 失败")
	}
	if host != "relay-mg-3303-d.nrd.nie.163.com" {
		t.Errorf("host = %q", host)
	}
	if len(out) != len(record)+recordHeaderLen {
		t.Fatalf("拆帧后长度 %d，期望 %d", len(out), len(record)+recordHeaderLen)
	}
	firstLen, ok := FirstRecordLen(out)
	if !ok || firstLen >= len(out) {
		t.Fatalf("拆帧后第一条 Record 长度异常: %d, ok=%v, total=%d", firstLen, ok, len(out))
	}
	secondLen, ok := FirstRecordLen(out[firstLen:])
	if !ok {
		t.Fatalf("拆帧后第二条 Record 头非法: % x", out[firstLen:firstLen+5])
	}
	if firstLen+secondLen != len(out) {
		t.Errorf("两条 Record 总长 %d 与切片长度 %d 不一致", firstLen+secondLen, len(out))
	}
	p1 := out[recordHeaderLen:firstLen]
	p2 := out[firstLen+recordHeaderLen : firstLen+secondLen]
	if len(p1) == 0 || len(p2) == 0 {
		t.Fatal("出现空 Record")
	}
	if !bytes.Equal(append(append([]byte{}, p1...), p2...), origPayload) {
		t.Error("重组后的 handshake 载荷与原始载荷不一致")
	}
	// 切点在 hostname 中间：两条 Record 各自都不能包含完整域名。
	hostBytes := []byte(host)
	if bytes.Contains(p1, hostBytes) || bytes.Contains(p2, hostBytes) {
		t.Error("拆分后仍有一条 Record 包含完整 SNI")
	}
	if out[1] != record[1] || out[2] != record[2] {
		t.Error("Record 版本字节应保持原样")
	}
}

func TestSplitClientHelloAnyHostname(t *testing.T) {
	// SplitClientHello 不判断白名单（由调用方决定），任意 SNI 都能拆。
	record := captureClientHello(t, "www.example.com")
	out, host, ok := SplitClientHello(record)
	if !ok || host != "www.example.com" {
		t.Fatalf("SplitClientHello = (ok=%v, host=%q)", ok, host)
	}
	if len(out) != len(record)+recordHeaderLen {
		t.Fatalf("拆帧后长度 %d", len(out))
	}
}

func TestParseSNINonClientHello(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"handshake 但不是 ClientHello", []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}},
		{"明文 HTTP", []byte("GET / HTTP/1.1\r\nHost: api.nrd.nie.163.com\r\n\r\n")},
		{"空数据", nil},
		{"长度为零的 record", []byte{0x16, 0x03, 0x01, 0x00, 0x00}},
		{"record 长度超上限", []byte{0x16, 0x03, 0x01, 0x7f, 0xff}},
		{"被截断的 record", []byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, ok := ParseSNI(tc.data); ok {
				t.Error("不应识别为带 SNI 的 ClientHello")
			}
			if _, _, ok := SplitClientHello(tc.data); ok {
				t.Error("SplitClientHello 不应成功")
			}
		})
	}
}

func TestParseSNIWithoutSNIExtension(t *testing.T) {
	record := captureClientHello(t, "")
	if _, _, _, ok := ParseSNI(record); ok {
		t.Error("没有 SNI 扩展时不应返回 ok")
	}
}
