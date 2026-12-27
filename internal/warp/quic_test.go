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

func TestCleanDomains(t *testing.T) {
	got, bad := CleanDomains([]string{" https://Example.COM/ ", "bad", "example.com", "a b.c", ""})
	if len(got) != 1 || got[0] != "example.com" || len(bad) != 2 {
		t.Fatalf("%v, bad %v", got, bad)
	}
	for range 5 {
		if sni := MaskSNI(got.QUICSignature()); sni != "example.com" {
			t.Fatalf("SNI %q is not from the pool", sni)
		}
	}
	if got, _ := CleanDomains(DefaultMaskDomains()); got != nil {
		t.Fatal("the built-in list must be stored as empty")
	}
	if MaskSNI(Domains(nil).QUICSignature()) == "" {
		t.Fatal("an empty pool must fall back to the built-in one")
	}
}
