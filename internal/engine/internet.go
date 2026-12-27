package engine

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Well-known servers of different owners, some of them reachable even where
// only domestic sites are. One answer is enough.
var landmarks = []string{"77.88.8.8:53", "1.1.1.1:443", "8.8.8.8:53", "9.9.9.9:53"}

// Online tells whether the provider's connection works. The question takes the
// way the tunnels' own packets take, with the same fwmark, and uses TCP: ping
// is blocked more often. It lasts up to 3 s when nothing answers.
func Online(ctx context.Context, mark uint32) bool {
	return anyAnswers(ctx, mark, landmarks, 3*time.Second)
}

func anyAnswers(ctx context.Context, mark uint32, addrs []string, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := net.Dialer{Control: markControl(mark)}
	answers := make(chan bool, len(addrs))
	for _, a := range addrs {
		go func() {
			c, err := d.DialContext(ctx, "tcp4", a)
			if err == nil {
				c.Close()
			}
			// a refusal is an answer too
			answers <- err == nil || errors.Is(err, syscall.ECONNREFUSED)
		}()
	}
	for range addrs {
		if <-answers {
			return true
		}
	}
	return false
}

// defaultRoute finds the interface of the default route in the format of
// /proc/net/route; "" means that there is none.
func defaultRoute(r io.Reader) (iface string) {
	best := int64(-1)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err1 := strconv.ParseUint(f[3], 16, 32)
		metric, err2 := strconv.ParseInt(f[6], 10, 64)
		if up := flags&1 != 0; err1 != nil || err2 != nil || !up || best >= 0 && metric >= best {
			continue
		}
		iface, best = f[0], metric
	}
	return iface
}
