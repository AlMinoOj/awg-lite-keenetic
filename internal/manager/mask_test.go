package manager

import (
	"testing"

	"awg-lite/internal/warp"
)

func TestMaskVariants(t *testing.T) {
	p, _ := warp.GetProfile("awg3.1")
	quic := p.Params()
	if warp.MaskKind(quic["i1"]) != warp.MaskQUIC {
		t.Fatal("awg3.1 should carry a QUIC i1")
	}

	// auto: current disguise first, then the other one
	vs := maskVariants(quic, warp.MaskAuto, "awg3.1", false)
	if len(vs) != 2 || warp.MaskKind(vs[0]["i1"]) != warp.MaskQUIC || warp.MaskKind(vs[1]["i1"]) != warp.MaskWebRTC || warp.MaskKind(vs[1]["i2"]) != warp.MaskWebRTC {
		t.Fatalf("auto from QUIC: %d variants", len(vs))
	}
	rtc := vs[1]
	vs = maskVariants(rtc, warp.MaskAuto, "awg3.1", false)
	if len(vs) != 2 || warp.MaskKind(vs[0]["i1"]) != warp.MaskWebRTC || warp.MaskKind(vs[1]["i1"]) != warp.MaskQUIC || vs[1]["i2"] != "" {
		t.Fatal("auto from WebRTC must fall back to QUIC without the WebRTC i2")
	}

	// a single set: fixed mode, user-set i1, imported config
	for name, n := range map[string]int{
		"fixed":    len(maskVariants(quic, warp.MaskQUIC, "awg3.1", false)),
		"override": len(maskVariants(quic, warp.MaskAuto, "awg3.1", true)),
		"imported": len(maskVariants(quic, warp.MaskAuto, "imported", false)),
	} {
		if n != 1 {
			t.Fatalf("%s: %d variants", name, n)
		}
	}
	if maskStage("x", rtc, 2) != "x (WebRTC)" || maskStage("x", quic, 2) != "x (QUIC)" || maskStage("x", quic, 1) != "x" {
		t.Fatal("stage labels")
	}
}
