package engine

import (
	"log"
	"os"
	"reflect"
	"sync"
	"time"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// A tunnel keeps packets in 64 KB buffers. amneziawg-go limits their number
// on Android and iOS only; on Linux traffic faster than the router can encrypt
// or decrypt piles up in queues of tens of thousands of packets. Measured with
// an upload that never stops, that took 228 MB of real memory, against 18 MB
// with these limits.
const (
	// maxBuffers is the library's own limit for both directions together.
	// When it is reached, receiving waits, and the kernel drops packets.
	maxBuffers = 1536
	// maxSending is how many of them may hold packets to send before no more
	// are read from the TUN. It has to be well below maxBuffers: with a dead
	// server packets to send never leave, and if they took every buffer, the
	// receiver would wait for one forever, for instance after a change of the
	// local port. 128 are always in use for the next read, and 256 for the
	// two receivers.
	maxSending = 640
)

// newDevice is device.NewDevice with the limits in place.
func newDevice(t tun.Device, bind conn.Bind, logger *device.Logger) *device.Device {
	q := &queuedTun{Device: t, ready: make(chan struct{}), closed: make(chan struct{})}
	d := device.NewDevice(q, bind, logger)
	if q.sending = limitBuffers(d); q.sending == nil {
		log.Print("очереди пакетов не ограничены: библиотека AmneziaWG изменилась")
	}
	close(q.ready)
	return d
}

// queuedTun holds packets back while too many are on their way. The kernel
// then drops new ones, and TCP slows down.
//
// It also holds back the device itself while the limits are being set: a
// buffer taken before that would not be counted, and giving it back later
// would spoil the count for good. The device's goroutines begin with
// BatchSize (the reader) and Events (which brings the receivers up).
type queuedTun struct {
	tun.Device
	ready   chan struct{}
	closed  chan struct{}
	once    sync.Once
	sending func() uint32 // buffers with packets to send; nil if unknown
}

func (t *queuedTun) BatchSize() int {
	<-t.ready
	return t.Device.BatchSize()
}

func (t *queuedTun) Events() <-chan tun.Event {
	<-t.ready
	return t.Device.Events()
}

func (t *queuedTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	// Polling is enough: a full queue takes tens of milliseconds to drain.
	for t.sending != nil && t.sending() > maxSending {
		select {
		case <-t.closed:
			return 0, os.ErrClosed
		case <-time.After(time.Millisecond):
		}
	}
	return t.Device.Read(bufs, sizes, offset)
}

func (t *queuedTun) Close() error {
	t.once.Do(func() { close(t.closed) })
	return t.Device.Close()
}

// limitBuffers sets the limit of the device's buffer pool and returns a
// function that counts the packets to send. It reaches into unexported fields,
// so it first checks that they are what it expects, and returns nil and changes
// nothing if not.
func limitBuffers(d *device.Device) (sending func() uint32) {
	all, out := poolOf(d, "messageBuffers"), poolOf(d, "outboundElements")
	if all == nil || out == nil {
		return nil
	}
	*all.max = maxBuffers
	*out.max = 1 << 30 // never reached, but a pool counts only if it has one
	return func() uint32 {
		out.lock.Lock()
		defer out.lock.Unlock()
		return *out.count
	}
}

// pool gives access to a device.WaitPool.
type pool struct {
	lock       *sync.Mutex
	count, max *uint32
}

func poolOf(d *device.Device, name string) *pool {
	pools := reflect.ValueOf(d).Elem().FieldByName("pool")
	if !pools.IsValid() || pools.Kind() != reflect.Struct {
		return nil
	}
	p := pools.FieldByName(name)
	if !p.IsValid() || p.Type() != reflect.TypeFor[*device.WaitPool]() || p.IsNil() {
		return nil
	}
	lock, count, limit := p.Elem().FieldByName("lock"), p.Elem().FieldByName("count"), p.Elem().FieldByName("max")
	if !lock.IsValid() || lock.Type() != reflect.TypeFor[sync.Mutex]() ||
		!count.IsValid() || count.Kind() != reflect.Uint32 ||
		!limit.IsValid() || limit.Kind() != reflect.Uint32 {
		return nil
	}
	return &pool{
		lock:  (*sync.Mutex)(unsafe.Pointer(lock.UnsafeAddr())),
		count: (*uint32)(unsafe.Pointer(count.UnsafeAddr())),
		max:   (*uint32)(unsafe.Pointer(limit.UnsafeAddr())),
	}
}
