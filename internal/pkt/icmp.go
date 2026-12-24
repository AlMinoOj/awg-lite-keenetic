// Package pkt builds and parses the minimal IPv4/ICMP packets used for probing.
package pkt

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// Checksum is the Internet checksum (RFC 1071).
func Checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

// ICMPEcho builds an ICMP echo request (no IP header).
func ICMPEcho(id, seq uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	b[0] = 8 // echo request
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[8:], payload)
	binary.BigEndian.PutUint16(b[2:], Checksum(b))
	return b
}

// IPv4ICMPEcho builds a full IPv4 packet carrying an ICMP echo request.
func IPv4ICMPEcho(src, dst netip.Addr, id, seq uint16, payload []byte) []byte {
	icmp := ICMPEcho(id, seq, payload)
	b := make([]byte, 20+len(icmp))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	binary.BigEndian.PutUint16(b[4:], seq)
	b[8] = 64 // TTL
	b[9] = 1  // ICMP
	s, d := src.As4(), dst.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	binary.BigEndian.PutUint16(b[10:], Checksum(b[:20]))
	copy(b[20:], icmp)
	return b
}

// ParseEchoReply parses an IPv4 packet (withIP=true) or a bare ICMP message
// and reports an echo reply's id/seq and source.
func ParseEchoReply(b []byte, withIP bool) (src netip.Addr, id, seq uint16, ok bool) {
	if withIP {
		if len(b) < 20 || b[0]>>4 != 4 || b[9] != 1 {
			return src, 0, 0, false
		}
		ihl := int(b[0]&0x0f) * 4
		if len(b) < ihl+8 {
			return src, 0, 0, false
		}
		src = netip.AddrFrom4([4]byte(b[12:16]))
		b = b[ihl:]
	}
	if len(b) < 8 || b[0] != 0 { // echo reply
		return src, 0, 0, false
	}
	return src, binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:]), true
}

// PingResult summarises a ping series.
type PingResult struct {
	Sent int
	Recv int
	RTTs []time.Duration
}

// Loss returns the loss fraction 0..1.
func (r PingResult) Loss() float64 {
	if r.Sent == 0 {
		return 1
	}
	return 1 - float64(r.Recv)/float64(r.Sent)
}

// AvgRTT returns the mean RTT of received replies.
func (r PingResult) AvgRTT() time.Duration {
	if len(r.RTTs) == 0 {
		return 0
	}
	var s time.Duration
	for _, d := range r.RTTs {
		s += d
	}
	return s / time.Duration(len(r.RTTs))
}
