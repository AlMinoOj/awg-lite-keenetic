package awgconf

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

const sample = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.8.1.2/32, fd00::2/128
DNS = 1.1.1.1
MTU = 1376
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 68
S3 = 20
S4 = 12
H1 = 100000-200000
H2 = 300000-400000
H3 = 500000
H4 = 600000
I1 = <b 0xc300000001><r 16>
ContentPaddingAddition = 10-100
RekeyAfterTime = 100-120
RandomTrailers = true
PostUp = iptables -A FORWARD
Table = off

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
PresharedKey = /UwcSPg38hW/D9Y3tcS1FOV0K1wuURMbS0sesJEP5ak=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 20-30
`

func TestParseRender(t *testing.T) {
	cfg, warns, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 0 {
		t.Fatalf("warns: %v", warns)
	}
	if cfg.Interface.MTU != 1376 || len(cfg.Interface.Address) != 2 {
		t.Fatalf("interface: %+v", cfg.Interface)
	}
	if cfg.Interface.AWG["h1"] != "100000-200000" || cfg.Interface.AWG["i1"] != "<b 0xc300000001><r 16>" {
		t.Fatalf("awg: %v", cfg.Interface.AWG)
	}
	if v := cfg.Version(); v != "3.1" {
		t.Fatalf("version %s", v)
	}
	again, _, err := Parse(cfg.Render())
	if err != nil {
		t.Fatal(err)
	}
	if again.Render() != cfg.Render() {
		t.Fatal("render not stable")
	}
	ss := cfg.ServerSideParams()
	want := "H1,H2,H3,H4,RandomTrailers,S1,S2,S3,S4"
	if strings.Join(ss, ",") != want {
		t.Fatalf("server-side %v", ss)
	}
}

func TestUAPI(t *testing.T) {
	cfg, _, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	d, err := cfg.DeviceUAPI(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"jc=4\n", "h1=100000-200000\n", "i1=<b 0xc300000001><r 16>\n", "i2=\n", "random_trailers=true\n", "disable_cookies=false\n", "header_protection_key=" + strings.Repeat("0", 64)} {
		if !strings.Contains(d, s) {
			t.Fatalf("missing %q in\n%s", s, d)
		}
	}
	p, err := cfg.PeerUAPI(map[int]string{0: "1.2.3.4:51820"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"replace_peers=true\n", "endpoint=1.2.3.4:51820\n", "persistent_keepalive_interval=20-30\n", "allowed_ip=0.0.0.0/0\n"} {
		if !strings.Contains(p, s) {
			t.Fatalf("missing %q in\n%s", s, p)
		}
	}
}

func TestNeutralHeaders(t *testing.T) {
	cfg, _, _ := Parse(strings.Replace(sample, "H1 = 100000-200000", "H1 = 1", 1))
	cfg.DropServerSide()
	d, _ := cfg.DeviceUAPI(0)
	for _, s := range []string{"h1=1\n", "h2=2\n", "h3=3\n", "h4=4\n", "s1=0\n"} {
		if !strings.Contains(d, s) {
			t.Fatalf("missing %q in\n%s", s, d)
		}
	}
}

func TestVPNLink(t *testing.T) {
	conf := strings.Replace(sample, "DNS = 1.1.1.1", "DNS = $PRIMARY_DNS, $SECONDARY_DNS", 1)
	last, _ := json.Marshal(map[string]any{"config": conf, "hostName": "vpn.example.com"})
	root, _ := json.Marshal(map[string]any{
		"containers": []any{map[string]any{"container": "amnezia-awg", "awg": map[string]any{"last_config": string(last)}}},
		"dns1":       "9.9.9.9", "dns2": "8.8.8.8",
	})
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write(root)
	w.Close()
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, uint32(len(root)))
	payload = append(payload, z.Bytes()...)
	link := "vpn://" + base64.RawURLEncoding.EncodeToString(payload)
	cfg, _, err := ParseAny(link)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.Interface.DNS, ",") != "9.9.9.9,8.8.8.8" {
		t.Fatalf("dns %v", cfg.Interface.DNS)
	}
	if cfg.Peers[0].Endpoint != "vpn.example.com:51820" {
		t.Fatalf("peer %+v", cfg.Peers[0])
	}
}

func TestBadConfigs(t *testing.T) {
	for _, s := range []string{
		"[Interface]\nPrivateKey = abc\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n",
		"[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n",
		strings.Replace(sample, "Jc = 4", "Jc = x", 1),
		strings.Replace(sample, "H3 = 500000", "H3 = 9-1", 1),
	} {
		if _, _, err := Parse(s); err == nil {
			t.Fatalf("expected error for:\n%s", s)
		}
	}
}
