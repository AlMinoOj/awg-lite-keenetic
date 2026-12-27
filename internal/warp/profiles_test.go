package warp

import (
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"awg-lite/internal/memtun"
)

// Every profile must be accepted by the real amneziawg-go UAPI parser, and
// switching profiles on a live device must work in any order.
func TestProfilesApplyToDevice(t *testing.T) {
	priv, _, err := GenKey()
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{PrivateKey: priv, PeerKey: PeerPublicKey, AddrV4: "172.16.0.2"}
	mt := memtun.New(1280)
	dev := device.NewDevice(mt, conn.NewStdNetBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: t.Logf})
	defer dev.Close()
	for round := 0; round < 2; round++ {
		for i, p := range append(Profiles(), Profiles()...) {
			mode := MaskQUIC
			if i >= len(Profiles()) {
				mode = MaskWebRTC
			}
			r, err := NewRecipe(p.Name, mode, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			cfg := buildConfig(id, "162.159.192.1:2408", r.Params, r.Keepalive, 1280)
			if dropped := cfg.DropServerSide(); len(dropped) != 0 {
				t.Fatalf("%s: profile contains server-side params %v", p.Name, dropped)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("%s: %v", p.Name, err)
			}
			d, err := cfg.DeviceUAPI(0)
			if err != nil {
				t.Fatal(err)
			}
			pp, err := cfg.PeerUAPI(map[int]string{0: "162.159.192.1:2408"})
			if err != nil {
				t.Fatal(err)
			}
			if err := dev.IpcSet(d + pp); err != nil {
				t.Fatalf("%s: IpcSet: %v\n%s", p.Name, err, d+pp)
			}
		}
	}
}

func TestRandomEndpoints(t *testing.T) {
	eps := RandomEndpoints(2, PrimaryPorts)
	if len(eps) != len(Pools)*2*len(PrimaryPorts) {
		t.Fatalf("got %d", len(eps))
	}
}

func TestRotation(t *testing.T) {
	all := []string{"wg", "awg1.0", "awg1.5-quic", "awg1.5-stun", "awg2.0", "awg3.0", "awg3.1"}
	o := RotationOrder("wg", all)
	if len(o) != 2 || o[0] != "awg3.1" || o[1] != "awg3.0" {
		t.Fatalf("legacy profiles must not rotate: %v", o)
	}
	if n := ProfileNames(); len(n) != 2 {
		t.Fatalf("only awg3.0/3.1 are offered: %v", n)
	}
	if _, ok := GetProfile("awg1.5-quic"); !ok || !IsLegacy("awg1.5-quic") {
		t.Fatal("legacy profiles must still resolve for old tunnels")
	}
}
