package engine

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestDefaultRoute(t *testing.T) {
	const head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	for want, table := range map[string]string{
		"":     "br0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n",
		"ppp0": "br0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\nppp0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n",
		"eth3": "lte0\t00000000\t0100000A\t0003\t0\t0\t700\t00000000\t0\t0\t0\neth3\t00000000\t0100000A\t0003\t0\t0\t10\t00000000\t0\t0\t0\n",
		"usb0": "eth3\t00000000\t0100000A\t0002\t0\t0\t10\t00000000\t0\t0\t0\nusb0\t00000000\t0100000A\t0003\t0\t0\t700\t00000000\t0\t0\t0\n",
	} {
		if got := defaultRoute(strings.NewReader(head + table)); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestAnyAnswers(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	const silent = "192.0.2.1:9" // TEST-NET-1: nobody is there
	if !anyAnswers(context.Background(), 0, []string{silent, l.Addr().String()}, 2*time.Second) {
		t.Error("one answer is enough")
	}
	began := time.Now()
	if anyAnswers(context.Background(), 0, []string{silent}, 100*time.Millisecond) || time.Since(began) > time.Second {
		t.Errorf("silence after %v", time.Since(began))
	}
}
