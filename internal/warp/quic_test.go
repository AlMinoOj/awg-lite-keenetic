package warp

import (
	"os"
	"strings"
	"testing"
)

func TestQUICInitialRoundTrip(t *testing.T) {
	for _, d := range DefaultMaskDomains() {
		p, err := QUICInitial(d)
		if err != nil {
			t.Fatal(d, err)
		}
		if len(p) < 1200 || len(p) > 1250 {
			t.Fatalf("%s: size %d", d, len(p))
		}
		if p[0]&0xf0 != 0xc0 {
			t.Fatalf("%s: not a long-header Initial: %#x", d, p[0])
		}
		sig, _ := QUICSignature(d)
		if got := MaskSNI(sig); got != d {
			t.Fatalf("MaskSNI = %q, want %q", got, d)
		}
	}
}

func TestQUICInitialIsFresh(t *testing.T) {
	a, _ := QUICSignature("4pda.to")
	b, _ := QUICSignature("4pda.to")
	if a == b {
		t.Fatal("two Initials for one SNI must differ (random DCID, key share, order)")
	}
}

// A mask from a third-party generator (nellimonix/warp-config-generator,
// MIT) that works in the field: our decoder must read it the same way.
func TestMaskSNIExternalVector(t *testing.T) {
	b, err := os.ReadFile("testdata/i1_nellimonix_apteka.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got := MaskSNI(strings.TrimSpace(string(b))); got != "apteka.ru" {
		t.Fatalf("got %q", got)
	}
}

// A "cut" ClientHello (only the pieces around the SNI, with gaps), as made
// by the same generator's domain mode; it also works in the field.
func TestMaskSNICutHello(t *testing.T) {
	b, err := os.ReadFile("testdata/i1_cut_sourceforge.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got := MaskSNI(strings.TrimSpace(string(b))); got != "sourceforge.net" {
		t.Fatalf("got %q", got)
	}
}

func TestMaskSNINotQUIC(t *testing.T) {
	for _, s := range []string{SigSTUN, SigDNS, "<b 0xc300000001><b 0x08><r 8>", "<b 0xc3000000010800>", ""} {
		if got := MaskSNI(s); got != "" {
			t.Fatalf("%q -> %q", s, got)
		}
	}
}

func TestWithFreshMask(t *testing.T) {
	p, _ := GetProfile("awg1.5-quic")
	base := p.Params()
	if MaskSNI(base["i1"]) == "" {
		t.Fatal("awg1.5-quic must carry a real QUIC I1")
	}
	fresh := WithFreshMask(base, false)
	if fresh["i1"] == base["i1"] || fresh["jc"] != base["jc"] {
		t.Fatal("fresh mask must replace only i1")
	}
	if WithFreshMask(base, true)["i1"] != base["i1"] {
		t.Fatal("overridden i1 must be kept")
	}
	stun, _ := GetProfile("awg1.5-stun")
	sp := stun.Params()
	if WithFreshMask(sp, false)["i1"] != sp["i1"] {
		t.Fatal("non-QUIC i1 must be kept")
	}
}

func TestSetMaskDomains(t *testing.T) {
	defer SetMaskDomains(nil)
	SetMaskDomains([]string{" https://Example.COM/ ", "bad", "example.com", "a b.c"})
	if got := MaskDomains(); len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("%v", got)
	}
	SetMaskDomains(nil)
	if len(MaskDomains()) != len(DefaultMaskDomains()) {
		t.Fatal("empty list must restore the built-in pool")
	}
}
