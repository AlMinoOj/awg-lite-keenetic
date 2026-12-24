package pkt

import (
	"net/netip"
	"testing"
)

func TestEchoRoundtrip(t *testing.T) {
	src, dst := netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("1.1.1.1")
	p := IPv4ICMPEcho(src, dst, 77, 3, []byte("hello"))
	if Checksum(p[:20]) != 0 || Checksum(p[20:]) != 0 {
		t.Fatal("bad checksum")
	}
	// turn into a reply from dst
	r := append([]byte(nil), p...)
	copy(r[12:16], p[16:20])
	copy(r[16:20], p[12:16])
	r[20] = 0
	from, id, seq, ok := ParseEchoReply(r, true)
	if !ok || id != 77 || seq != 3 || from != dst {
		t.Fatalf("%v %d %d %v", ok, id, seq, from)
	}
}
