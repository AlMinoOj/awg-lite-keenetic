package engine

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/crypto/curve25519"

	"awg-lite/internal/awgconf"
)

// floodTun gives out packets as fast as they are taken and counts what comes
// from the other end.
type floodTun struct {
	flood  bool
	taken  atomic.Int64
	got    atomic.Int64
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
}

func newFloodTun(flood bool) *floodTun {
	t := &floodTun{flood: flood, events: make(chan tun.Event, 1), closed: make(chan struct{})}
	t.events <- tun.EventUp
	return t
}

func (t *floodTun) File() *os.File           { return nil }
func (t *floodTun) MTU() (int, error)        { return 1280, nil }
func (t *floodTun) Name() (string, error)    { return "flood", nil }
func (t *floodTun) Events() <-chan tun.Event { return t.events }
func (t *floodTun) BatchSize() int           { return 128 }
func (t *floodTun) Close() error {
	t.once.Do(func() { close(t.closed); close(t.events) })
	return nil
}
func (t *floodTun) Write(b [][]byte, _ int) (int, error) {
	t.got.Add(int64(len(b)))
	return len(b), nil
}
func (t *floodTun) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	if !t.flood {
		<-t.closed
	}
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
	}
	const n, size = 45, 1200 // what a large TCP segment is split into
	for i := range n {
		p := bufs[i][off : off+size]
		clear(p)
		p[0], p[2], p[3], p[8], p[9] = 0x45, size>>8, size&255, 64, 17
		copy(p[12:], []byte{10, 0, 0, 2, 10, 0, 0, 1})
		sizes[i] = size
	}
	t.taken.Add(n)
	return n, nil
}

func keyPair(t *testing.T, seed byte) (priv, pub string) {
	t.Helper()
	k := make([]byte, 32)
	k[1], k[31] = seed, 64
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(p)
}

func hexKey(s string) string {
	b, _ := base64.StdEncoding.DecodeString(s)
	return hex.EncodeToString(b)
}

// waitFull waits until the device takes no more packets.
func waitFull(t *testing.T, tn *floodTun) {
	t.Helper()
	for range 50 {
		n := tn.taken.Load()
		if time.Sleep(100 * time.Millisecond); n > 0 && tn.taken.Load() == n {
			return
		}
	}
	t.Fatal("packets for a dead server are queued without end")
}

func floodDead(t *testing.T) (*Device, *floodTun, *awgconf.Config) {
	t.Helper()
	priv, _ := keyPair(t, 1)
	_, pub := keyPair(t, 2)
	cfg := &awgconf.Config{Peers: []awgconf.Peer{{PublicKey: pub, Endpoint: "127.0.0.1:9", AllowedIPs: []string{"0.0.0.0/0"}, PersistentKeepalive: "1"}}}
	cfg.Interface.PrivateKey = priv
	tn := newFloodTun(true)
	d, err := OpenBind("flood", tn, NewLiteBind(), cfg, 0, map[int]string{0: cfg.Peers[0].Endpoint}, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	waitFull(t, tn)
	return d, tn, cfg
}

func TestCloseWithFullQueue(t *testing.T) {
	d, _, _ := floodDead(t)
	done := make(chan struct{})
	go func() { d.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a tunnel with a full queue cannot be stopped")
	}
}

// The worst case for the limit: the server does not answer while packets keep
// coming, so every buffer is taken. The queue must stop growing, and once the
// server is there, the handshake must still get through and traffic flow.
func TestFullQueueRecovers(t *testing.T) {
	_, aPub := keyPair(t, 1)
	bPriv, _ := keyPair(t, 2)
	far := newFloodTun(false)
	quiet := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	srv := newDevice(far, NewLiteBind(), quiet)
	defer srv.Close()
	if err := srv.IpcSet("private_key=" + hexKey(bPriv) + "\npublic_key=" + hexKey(aPub) + "\nallowed_ip=10.0.0.2/32\n"); err != nil {
		t.Fatal(err)
	}
	if err := srv.Up(); err != nil {
		t.Fatal(err)
	}
	st, _ := srv.IpcGet()
	_, port, _ := strings.Cut(st, "listen_port=")
	port, _, _ = strings.Cut(port, "\n")

	d, _, cfg := floodDead(t)
	cfg.Peers[0].Endpoint = "127.0.0.1:" + port
	if err := d.Apply(cfg, 0, map[int]string{0: cfg.Peers[0].Endpoint}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(15 * time.Second); far.got.Load() < 5000; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d packets arrived after the server came back", far.got.Load())
		}
	}
}

// A dead server, a full queue, and then a new local port, as healing does it:
// the receiver has to get its buffers although packets keep coming.
func TestRebindWithFullQueue(t *testing.T) {
	d, _, _ := floodDead(t)
	for range 20 {
		if err := d.Rebind(); err != nil {
			t.Fatal(err)
		}
	}
	TestCloseWithFullQueue(t)
}

// inUse is the number of buffers taken from the pool.
func inUse(d *device.Device) uint32 {
	p := poolOf(d, "messageBuffers")
	p.lock.Lock()
	defer p.lock.Unlock()
	return *p.count
}

// Every start must count from the very first buffer. The TUN reports that it
// is up before the device exists, as on the router, so the receivers start at
// once; a buffer they took too early would break the count at the next rebind.
func TestCountIsExact(t *testing.T) {
	quiet := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	for i := range 200 {
		d := newDevice(newFloodTun(false), &twoReceivers{LiteBind: NewLiteBind()}, quiet)
		if poolOf(d, "outboundElements") == nil {
			t.Fatal("amneziawg-go has changed: limitBuffers needs a look")
		}
		want := func(n uint32, when string) {
			t.Helper()
			for end := time.Now().Add(3 * time.Second); inUse(d) != n; time.Sleep(time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("start %d, %s: %d buffers in use, want %d", i, when, inUse(d), n)
				}
			}
		}
		if err := d.Up(); err != nil {
			t.Fatal(err)
		}
		want(3*128, "at rest")
		if err := d.IpcSet("listen_port=0\n"); err != nil {
			t.Fatal(err)
		}
		want(3*128, "after a rebind")
		d.Close()
		want(0, "closed")
	}
}

// twoReceivers is shaped like the library's bind on Linux.
type twoReceivers struct {
	*LiteBind
	stop chan struct{}
}

func (b *twoReceivers) BatchSize() int { return 128 }
func (b *twoReceivers) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, port, err := b.LiteBind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	stop := make(chan struct{})
	b.stop = stop
	return append(fns, func([][]byte, []int, []conn.Endpoint) (int, error) { <-stop; return 0, net.ErrClosed }), port, nil
}
func (b *twoReceivers) Close() error {
	if b.stop != nil {
		close(b.stop)
		b.stop = nil
	}
	return b.LiteBind.Close()
}

// slowTun is a router that cannot keep up with what arrives.
type slowTun struct{ *floodTun }

func (t slowTun) Write(b [][]byte, off int) (int, error) {
	time.Sleep(2 * time.Millisecond)
	return t.floodTun.Write(b, off)
}

// Too much download must neither pile up nor stop the upload.
func TestDownloadOverloadLeavesUpload(t *testing.T) {
	aPriv, aPub := keyPair(t, 1)
	bPriv, bPub := keyPair(t, 2)
	quiet := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	up := func(tn tun.Device, priv, pub, more string) (*device.Device, string) {
		d := newDevice(tn, &twoReceivers{LiteBind: NewLiteBind()}, quiet)
		t.Cleanup(d.Close)
		if err := d.IpcSet("private_key=" + hexKey(priv) + "\npublic_key=" + hexKey(pub) + "\nallowed_ip=0.0.0.0/0\n" + more); err != nil {
			t.Fatal(err)
		}
		if err := d.Up(); err != nil {
			t.Fatal(err)
		}
		st, _ := d.IpcGet()
		_, port, _ := strings.Cut(st, "listen_port=")
		port, _, _ = strings.Cut(port, "\n")
		return d, port
	}
	far := newFloodTun(true)
	_, port := up(far, bPriv, aPub, "")
	near := newFloodTun(true)
	router, _ := up(slowTun{near}, aPriv, bPub, "endpoint=127.0.0.1:"+port+"\n")
	time.Sleep(time.Second)
	for range 4 {
		up0, down0 := far.got.Load(), near.got.Load()
		time.Sleep(500 * time.Millisecond)
		if n := inUse(router); n > maxBuffers {
			t.Fatalf("%d buffers in use", n)
		}
		// how many depends on the machine; the fault this guards against gave 0
		if far.got.Load()-up0 < 5 || near.got.Load()-down0 < 5 {
			t.Fatalf("in half a second %d packets went up and %d down", far.got.Load()-up0, near.got.Load()-down0)
		}
	}
}
