// Package tlsfrag 解析 TLS ClientHello 并按 SNI 位置把首个 TLS Record 拆成两个标准 Record。
//
// 校园网出口常对 TLS ClientHello 里的明文 SNI 做丢包阻断。把首个 Record 的
// handshake 载荷在 SNI 字段中间切成两条合法 Record 后，服务端能正常重组
// handshake，而只认“单条 Record 内完整 SNI”的检测设备看不到完整域名。
package tlsfrag

import (
	"encoding/binary"
	"strings"
)

const (
	recordTypeHandshake      = 0x16
	handshakeTypeClientHello = 0x01
	recordHeaderLen          = 5
	maxRecordLen             = 16384
	extServerName            = 0x0000
	sniNameTypeHost          = 0x00
)

// MatchHost 判断 host 是否需要分片：nrd.nie.163.com 本身或其任意子域。
func MatchHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return h == "nrd.nie.163.com" || strings.HasSuffix(h, ".nrd.nie.163.com")
}

// FirstRecordLen 返回 data 开头那条 TLS Record 的总长度（含 5 字节头）。
// 只有 handshake 类型且长度合法的 Record 才返回 ok。数据不足以判断时也返回 false，
// 调用方应继续累积再判断。
func FirstRecordLen(data []byte) (total int, ok bool) {
	if len(data) < recordHeaderLen {
		return 0, false
	}
	if data[0] != recordTypeHandshake {
		return 0, false
	}
	if data[1] != 0x03 || data[2] > 0x04 {
		return 0, false
	}
	length := int(binary.BigEndian.Uint16(data[3:5]))
	if length == 0 || length > maxRecordLen {
		return 0, false
	}
	return recordHeaderLen + length, true
}

// ParseSNI 解析一条完整 TLS Record 中的 ClientHello，返回 SNI hostname 以及
// hostname 在 record 字节切片中的 [start, end) 下标。不是 ClientHello、
// 不含 SNI 或格式不合法时 ok 为 false。
func ParseSNI(record []byte) (host string, start, end int, ok bool) {
	total, ok := FirstRecordLen(record)
	if !ok || len(record) < total {
		return "", 0, 0, false
	}
	payload := record[recordHeaderLen:total]
	if len(payload) < 4 || payload[0] != handshakeTypeClientHello {
		return "", 0, 0, false
	}
	hsLen := uint24(payload[1:4])
	// handshake 可以跨多条 Record，这里只处理完整的单条 handshake。
	if 4+hsLen != len(payload) {
		return "", 0, 0, false
	}
	hs := payload[4:]
	const hsBase = recordHeaderLen + 4 // handshake 正文在 record 中的起始下标

	// legacy_version(2) + random(32)
	if len(hs) < 34 {
		return "", 0, 0, false
	}
	c := cursor{pos: 34}
	// session_id
	sidLen, good := c.u8(hs)
	if !good {
		return "", 0, 0, false
	}
	if !c.need(hs, sidLen) {
		return "", 0, 0, false
	}
	c.pos += sidLen
	// cipher_suites
	suitesLen, good := c.u16(hs)
	if !good || !c.need(hs, suitesLen) {
		return "", 0, 0, false
	}
	c.pos += suitesLen
	// compression_methods
	compLen, good := c.u8(hs)
	if !good || !c.need(hs, compLen) {
		return "", 0, 0, false
	}
	c.pos += compLen
	// 没有扩展（老式 ClientHello）就没有 SNI
	if c.pos == len(hs) {
		return "", 0, 0, false
	}
	// extensions
	extTotal, good := c.u16(hs)
	if !good || !c.need(hs, extTotal) {
		return "", 0, 0, false
	}
	extEnd := c.pos + extTotal
	for c.pos+4 <= extEnd {
		extType, _ := c.u16(hs)
		extLen, _ := c.u16(hs)
		if !c.need(hs, extLen) || c.pos+extLen > extEnd {
			return "", 0, 0, false
		}
		if extType == extServerName {
			extPos := c.pos
			ext := hs[c.pos : c.pos+extLen]
			c.pos += extLen
			host, relStart, relEnd, ok := parseServerNameExt(ext)
			if !ok {
				return "", 0, 0, false
			}
			return host, hsBase + extPos + relStart, hsBase + extPos + relEnd, true
		}
		c.pos += extLen
	}
	return "", 0, 0, false
}

// parseServerNameExt 解析 server_name 扩展，返回 hostname 及其在 ext 内的相对位置。
func parseServerNameExt(ext []byte) (host string, start, end int, ok bool) {
	if len(ext) < 2 {
		return "", 0, 0, false
	}
	listLen := int(binary.BigEndian.Uint16(ext[0:2]))
	if 2+listLen > len(ext) {
		return "", 0, 0, false
	}
	p := 2
	for p+3 <= 2+listLen {
		nameType := ext[p]
		nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
		p += 3
		if p+nameLen > 2+listLen {
			return "", 0, 0, false
		}
		if nameType == sniNameTypeHost {
			if nameLen == 0 {
				return "", 0, 0, false
			}
			return string(ext[p : p+nameLen]), p, p + nameLen, true
		}
		p += nameLen
	}
	return "", 0, 0, false
}

// SplitClientHello 把一条完整的 ClientHello Record 改写为两条标准 TLS Record，
// 切点位于 SNI hostname 字节中间（保证两段都非空）。record 必须恰好是该 Record
// 的完整字节（可用 FirstRecordLen 判定）。成功时返回新的字节切片与 SNI。
func SplitClientHello(record []byte) (out []byte, host string, ok bool) {
	host, start, end, ok := ParseSNI(record)
	if !ok {
		return nil, "", false
	}
	split := start + (end-start)/2
	if split <= start || split >= end {
		return nil, "", false
	}
	payload := record[recordHeaderLen:]
	first := payload[:split-recordHeaderLen]
	second := payload[split-recordHeaderLen:]
	if len(first) == 0 || len(second) == 0 || len(first) > maxRecordLen || len(second) > maxRecordLen {
		return nil, "", false
	}
	out = make([]byte, 0, len(record)+recordHeaderLen)
	out = appendRecord(out, record[1], record[2], first)
	out = appendRecord(out, record[1], record[2], second)
	return out, host, true
}

func appendRecord(dst []byte, major, minor byte, payload []byte) []byte {
	dst = append(dst, recordTypeHandshake, major, minor, byte(len(payload)>>8), byte(len(payload)))
	return append(dst, payload...)
}

type cursor struct {
	pos int
}

func (c *cursor) need(data []byte, n int) bool {
	return n >= 0 && c.pos+n <= len(data)
}

func (c *cursor) u8(data []byte) (int, bool) {
	if !c.need(data, 1) {
		return 0, false
	}
	v := int(data[c.pos])
	c.pos++
	return v, true
}

func (c *cursor) u16(data []byte) (int, bool) {
	if !c.need(data, 2) {
		return 0, false
	}
	v := int(binary.BigEndian.Uint16(data[c.pos : c.pos+2]))
	c.pos += 2
	return v, true
}

func uint24(b []byte) int {
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}
