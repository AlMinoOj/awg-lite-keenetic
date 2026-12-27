package memtun

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestPingIPv6DoesNotPanic(t *testing.T) {
	tun := New(1280)
	defer tun.Close()
	v4, v6 := netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("2606:4700:4700::1111")
	for _, a := range [][2]netip.Addr{{v4, v6}, {v6, v4}, {netip.Addr{}, v4}} {
		if r := tun.Ping(context.Background(), a[0], a[1], 1, time.Millisecond, time.Millisecond); r.Sent != 0 || r.Loss() != 1 {
			t.Fatalf("%v: %+v", a, r)
		}
	}
}
