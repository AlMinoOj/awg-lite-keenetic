package engine

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestPingViaIPv6DoesNotPanic(t *testing.T) {
	if _, err := PingVia(context.Background(), "lo", netip.Addr{}, netip.MustParseAddr("::1"), 1, time.Millisecond, time.Millisecond); err == nil {
		t.Fatal("IPv6 target accepted")
	}
}
