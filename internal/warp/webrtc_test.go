package warp

import (
	"encoding/hex"
	"strings"
	"testing"
)

// An ICE check from a community config that carries video through WARP.
const iceVector = "<b 0x000100b42112a442b474ef2f780f2724aad23aba8022000b7477696c696f2d737274700000060016313834393036343131323a78784d314b57776c6331670000002400046be057e2802a00084c8966956b31b8c60025000000260064447c11968d31a7c3a944c0558277a9f0bd5d44f882f17631b60b527fd1ccb97ad0ae904bbc4ca8bb8e313a1aaad4bccba1950d51e3a11e9e6475c9d3a62a8964921f683017846da723819d157ed5c4a158812facb59a85402f671eb652274016722f0dd080280004ce6e19ad>"

func TestICEVector(t *testing.T) {
	if MaskKind(iceVector) != MaskWebRTC || MaskLabel(iceVector) != "WebRTC" {
		t.Fatal("reference ICE check not recognised")
	}
	if MaskKind(SigSTUN) != "" {
		t.Fatal("bare STUN header is not a WebRTC mask")
	}
}

func TestWebRTCSignatures(t *testing.T) {
	s := WebRTCSignatures(2)
	if s[0] == s[1] {
		t.Fatal("two checks must have different transaction IDs")
	}
	a, _ := hex.DecodeString(s[0][5 : len(s[0])-1])
	b, _ := hex.DecodeString(s[1][5 : len(s[1])-1])
	ref, _ := hex.DecodeString(iceVector[5 : len(iceVector)-1])
	if len(a) != len(ref) {
		t.Fatalf("size %d, reference %d", len(a), len(ref))
	}
	// same session: same USERNAME (offset 40, 22 bytes), different txid
	if string(a[40:62]) != string(b[40:62]) || !strings.Contains(string(a[40:62]), ":") {
		t.Fatalf("username %q / %q", a[40:62], b[40:62])
	}
	for _, x := range s {
		if MaskKind(x) != MaskWebRTC {
			t.Fatalf("not recognised: %s", x)
		}
	}
	// a broken fingerprint is rejected
	bad := s[0][:len(s[0])-3] + "00>"
	if MaskKind(bad) == MaskWebRTC && bad != s[0] {
		t.Fatal("bad fingerprint accepted")
	}
}

func TestApplyMaskMode(t *testing.T) {
	p, _ := GetProfile("awg3.1")
	base := p.Params()
	if MaskKind(base["i1"]) != MaskQUIC {
		t.Fatal("awg3.1 must carry a QUIC I1 by default")
	}
	w := ApplyMaskMode(base, MaskWebRTC)
	if MaskKind(w["i1"]) != MaskWebRTC || MaskKind(w["i2"]) != MaskWebRTC || w["jc"] != base["jc"] {
		t.Fatalf("webrtc: %v", w)
	}
	if MaskKind(base["i1"]) != MaskQUIC {
		t.Fatal("input must not be modified")
	}
	q := ApplyMaskMode(w, MaskQUIC)
	if MaskKind(q["i1"]) != MaskQUIC || q["i2"] != "" {
		t.Fatalf("quic after webrtc: %v", q)
	}
	if f := WithFreshMask(w, false); MaskKind(f["i1"]) != MaskWebRTC || f["i1"] == w["i1"] {
		t.Fatal("fresh WebRTC mask must be a new ICE check")
	}
	if ApplyMaskMode(base, MaskAuto)["i1"] != base["i1"] {
		t.Fatal("auto keeps params")
	}
}
