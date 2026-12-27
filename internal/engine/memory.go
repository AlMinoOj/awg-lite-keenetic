package engine

import (
	"os"
	"runtime/debug"
	"sync"
)

// The soft memory limit has to grow with the number of tunnels. On Linux
// amneziawg-go gives every device 3 batches of 128 buffers of 64 KB, 24 MB in
// all, and up to maxBuffers under load. They are mostly never touched, so they
// cost little real memory, but the Go runtime counts them. With a fixed limit
// of 48 MB two tunnels were already over it, and the garbage collector ran
// over a thousand times a second with nothing to free: on a router with three
// tunnels that was half of the CPU time awg-lite used.
const (
	baseMemory   = 48 << 20
	tunnelMemory = maxBuffers * 64 << 10
)

var memory struct {
	sync.Mutex
	managed bool
	tunnels int
}

// ManageMemory keeps the memory limit in step with the running tunnels. A
// GOMEMLIMIT set by the user wins.
func ManageMemory() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	memory.Lock()
	memory.managed = true
	memory.Unlock()
	countTunnels(0)
}

func countTunnels(change int) {
	memory.Lock()
	defer memory.Unlock()
	memory.tunnels += change
	if memory.managed {
		debug.SetMemoryLimit(baseMemory + int64(memory.tunnels)*tunnelMemory)
	}
}
