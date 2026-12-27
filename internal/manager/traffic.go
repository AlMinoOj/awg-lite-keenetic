package manager

import (
	"time"
)

const (
	trafficStep   = 5 * time.Second
	trafficPoints = 120 // ten minutes
)

// TrafficPoint is the speed at a moment: unix time in seconds, then bytes per
// second received and sent. It is an array to keep the panel's polls short.
type TrafficPoint [3]int64

// countTraffic records the tunnel's speed until s ends. It does not depend on
// monitoring, and the points of earlier sessions stay on the chart.
func (r *runner) countTraffic(s *session) {
	tick := time.NewTicker(r.m.time.traffic)
	defer tick.Stop()
	var rx, tx uint64
	last := time.Now()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		}
		peers, err := s.dev.Stats()
		if err != nil {
			continue
		}
		var nrx, ntx uint64
		for _, p := range peers {
			nrx, ntx = nrx+p.RxBytes, ntx+p.TxBytes
		}
		now := time.Now()
		sec := now.Sub(last).Seconds()
		p := TrafficPoint{now.Unix(), rate(rx, nrx, sec), rate(tx, ntx, sec)}
		rx, tx, last = nrx, ntx, now
		r.with(s, func() {
			r.traffic = append(r.traffic, p)
			if n := len(r.traffic) - trafficPoints; n > 0 {
				r.traffic = append(r.traffic[:0], r.traffic[n:]...)
			}
		})
	}
}

// rate is the speed between two counter values. The counter starts again from
// zero whenever the connection is replaced.
func rate(before, now uint64, sec float64) int64 {
	if now < before {
		before = 0
	}
	if sec <= 0 {
		return 0
	}
	return int64(float64(now-before) / sec)
}
