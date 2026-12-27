package warp

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"awg-lite/internal/memtun"
	"awg-lite/internal/pkt"
)

// echoTun is the far end of a tunnel: it answers every ping until mute.
type echoTun struct {
	*memtun.Tun
	out  chan []byte
	done chan struct{}
	once sync.Once
	mute func() bool
}

func (t *echoTun) Close() error {
	t.once.Do(func() { close(t.done) })
	return t.Tun.Close()
}

func (t *echoTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-t.out:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-t.done:
		return t.Tun.Read(bufs, sizes, offset) // reports that it is closed
	}
}

func (t *echoTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := append([]byte(nil), b[offset:]...)
		if len(p) < 28 || p[9] != 1 || p[20] != 8 || t.mute() {
			continue
		}
		src := [4]byte(p[12:16])
		copy(p[12:16], p[16:20])
		copy(p[16:20], src[:])
		p[20], p[22], p[23] = 0, 0, 0 // echo reply; sum below, the IP one is unchanged
		n := int(p[2])<<8 | int(p[3])
		sum := pkt.Checksum(p[20:n])
		p[22], p[23] = byte(sum>>8), byte(sum)
		select {
		case t.out <- p:
		default:
		}
	}
	return len(bufs), nil
}

// plainServer starts a WireGuard server without any AmneziaWG params, which
// is what WARP is, and returns its endpoint.
func plainServer(t *testing.T, clientPub string, mute func() bool) (id Identity, endpoint string) {
	t.Helper()
	hexKey := func(b64 string) string { b, _ := base64.StdEncoding.DecodeString(b64); return hex.EncodeToString(b) }
	priv, pub, err := GenKey()
	if err != nil {
		t.Fatal(err)
	}
	tun := &echoTun{Tun: memtun.New(1280), out: make(chan []byte, 64), done: make(chan struct{}), mute: mute}
	dev := device.NewDevice(tun, conn.NewStdNetBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=172.16.0.2/32\n", hexKey(priv), hexKey(clientPub))); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	st, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(st, "\n") {
		if port, ok := strings.CutPrefix(l, "listen_port="); ok {
			endpoint = "127.0.0.1:" + port
		}
	}
	return Identity{PeerKey: pub, AddrV4: "172.16.0.2"}, endpoint
}

// Real devices on both ends: every offered recipe must get through a plain
// WireGuard server, and a flow cut after a few seconds must be noticed.
func TestScanRealServer(t *testing.T) {
	priv, pub, err := GenKey()
	if err != nil {
		t.Fatal(err)
	}
	opt := ScanOptions{Timeout: 3 * time.Second, PingTarget: netip.MustParseAddr("1.1.1.1"), Hold: 100 * time.Millisecond}
	for _, profile := range ProfileNames() {
		for _, mode := range []string{MaskQUIC, MaskWebRTC} {
			t.Run(profile+" "+mode, func(t *testing.T) {
				t.Parallel()
				id, ep := plainServer(t, pub, func() bool { return false })
				id.PrivateKey = priv
				r := mustRecipe(t, profile, mode, nil)
				res := Scan(context.Background(), id, r.Candidates([]string{"127.0.0.1:1", ep}, nil), opt)
				if len(res) != 2 || !res[0].OK || res[0].Endpoint != ep || res[0].Loss != 0 || res[1].OK {
					t.Fatalf("%+v", res)
				}
			})
		}
	}
	t.Run("cut", func(t *testing.T) {
		t.Parallel()
		start := time.Now()
		id, ep := plainServer(t, pub, func() bool { return time.Since(start) > 1500*time.Millisecond })
		id.PrivateKey = priv
		o := opt
		o.Hold = 2 * time.Second
		res := Scan(context.Background(), id, mustRecipe(t, DefaultProfile, MaskQUIC, nil).Candidates([]string{ep}, nil), o)
		if res[0].OK || !strings.Contains(res[0].Err, "обрыв") {
			t.Fatalf("%+v", res[0])
		}
	})
}
