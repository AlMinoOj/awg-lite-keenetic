package warp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// network is a scripted Cloudflare: works decides which candidates pass.
type network struct {
	works     func(Identity, Candidate) bool
	answers   string // this endpoint completes a handshake but passes no traffic
	slow      bool
	regErr    error
	registers int
	scans     [][]Candidate
}

func (n *network) finder() *Finder {
	return &Finder{
		Scan: func(_ context.Context, id Identity, cs []Candidate, o ScanOptions) []Result {
			n.scans = append(n.scans, cs)
			var out []Result
			for _, c := range cs {
				r := Result{Candidate: c, Loss: 1, Err: "нет рукопожатия"}
				if c.Endpoint == n.answers {
					r.Handshake = 20
				}
				if n.works != nil && n.works(id, c) {
					r = Result{Candidate: c, OK: true, Slow: n.slow, Handshake: 20, RTT: 30}
				}
				out = append(out, r)
			}
			slices.SortStableFunc(out, func(a, b Result) int {
				if Better(a, b) {
					return -1
				}
				return 1
			})
			o.Progress(len(cs), len(cs), 0)
			return out
		},
		Register: func(context.Context, APIOptions, func(string, ...any)) (*Account, error) {
			n.registers++
			if n.regErr != nil {
				return nil, n.regErr
			}
			return &Account{ID: fmt.Sprint("new", n.registers), PrivateKey: "new", Created: time.Now()}, nil
		},
	}
}

func healSearch(t *testing.T) Search {
	return Search{
		Account: &Account{ID: "old", PrivateKey: "old"}, Recipe: mustRecipe(t, "awg3.1", MaskAuto, nil),
		Current: "10.0.0.1:500", Good: []string{"10.0.0.2:500", "10.0.0.1:500"},
		Rotate: ProfileNames(), Reregister: true, PerPool: 1, Ports: PrimaryPorts,
	}
}

func has(cs []Candidate, ep string) bool {
	return slices.ContainsFunc(cs, func(c Candidate) bool { return c.Endpoint == ep })
}

func TestFindOrder(t *testing.T) {
	n := &network{answers: "10.0.0.2:500"}
	if _, err := n.finder().Find(context.Background(), healSearch(t)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err %v", err)
	}
	type step struct{ profile, mask string }
	var got []step
	for _, cs := range n.scans {
		got = append(got, step{cs[0].Profile, MaskKind(cs[0].Recipe.Params["i1"])})
	}
	want := []step{{"awg3.1", MaskQUIC}, {"awg3.1", MaskWebRTC}, {"awg3.0", MaskQUIC}, {"awg3.0", MaskWebRTC}, {"awg3.1", MaskQUIC}, {"awg3.1", MaskWebRTC}}
	if !slices.Equal(got, want) || n.registers != 1 {
		t.Fatalf("%v, %d registrations", got, n.registers)
	}
	if has(n.scans[0], "10.0.0.1:500") {
		t.Fatal("the endpoint that has just failed was tried again with the same recipe")
	}
	if !has(n.scans[1], "10.0.0.1:500") {
		t.Fatal("with another disguise the old endpoint may work")
	}
	for i, cs := range n.scans {
		if cs[0].Endpoint != "10.0.0.2:500" {
			t.Fatalf("scan %d starts with %s, not with the endpoint that answers", i, cs[0].Endpoint)
		}
	}
}

func TestFindReturnsTestedRecipe(t *testing.T) {
	var winner Candidate
	n := &network{works: func(_ Identity, c Candidate) bool {
		if c.Mask == "WebRTC" && c.Endpoint == "10.0.0.2:500" {
			winner = c
			return true
		}
		return false
	}}
	s := healSearch(t)
	s.Recipe = s.Recipe.WithOverrides(map[string]string{"i2": SigSIP}, nil)
	var shown []Result
	s.Results = func(r []Result) { shown = r }
	f, err := n.finder().Find(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := winner.Recipe.Effective()
	b, _ := f.Recipe.Effective()
	if a["i1"] != b["i1"] || b["i2"] != SigSIP || f.Endpoint != "10.0.0.2:500" || f.Account.ID != "old" {
		t.Fatalf("found %+v", f)
	}
	if f.Good[0] != "10.0.0.2:500" || len(f.Good) != 2 || len(shown) != maxShown || !shown[0].OK {
		t.Fatalf("good %v, %d results shown", f.Good, len(shown))
	}
}

func TestFindReregisters(t *testing.T) {
	n := &network{works: func(id Identity, _ Candidate) bool { return id.PrivateKey == "new" }}
	s := healSearch(t)
	s.Recipe.Profile = ProfileImported
	f, err := n.finder().Find(context.Background(), s)
	if err != nil || f.Account.ID != "new1" || f.Recipe.Profile != DefaultProfile {
		t.Fatalf("%+v, err %v", f, err)
	}
	s.Reregister = false
	n.registers = 0
	if _, err := n.finder().Find(context.Background(), s); !errors.Is(err, ErrNotFound) || n.registers != 0 {
		t.Fatalf("err %v, %d registrations although they are off", err, n.registers)
	}
}

// A new tunnel registers first and does not burn a second account.
func TestFindForNewTunnel(t *testing.T) {
	n := &network{}
	s := Search{Recipe: mustRecipe(t, "awg3.1", MaskQUIC, nil), Rotate: ProfileNames(), Reregister: true, PerPool: 1, Ports: PrimaryPorts}
	if _, err := n.finder().Find(context.Background(), s); !errors.Is(err, ErrNotFound) || n.registers != 1 || len(n.scans) != 2 {
		t.Fatalf("err %v, %d registrations, %d scans", err, n.registers, len(n.scans))
	}
	n = &network{regErr: errors.New("blocked")}
	if _, err := n.finder().Find(context.Background(), s); err == nil || len(n.scans) != 0 {
		t.Fatalf("err %v, %d scans without an account", err, len(n.scans))
	}
}

func TestFindCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := &network{works: func(Identity, Candidate) bool { cancel(); return true }}
	if f, err := n.finder().Find(ctx, healSearch(t)); f != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("%+v, err %v", f, err)
	}
	if len(n.scans) != 1 {
		t.Fatal("the search went on after it was cancelled")
	}
}

func TestUnusedAccountIsKept(t *testing.T) {
	n := &network{}
	f := n.finder()
	ctx := context.Background()
	for range 5 {
		if _, err := f.Find(ctx, healSearch(t)); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
	}
	if n.registers != 1 {
		t.Fatalf("%d accounts registered for five failed searches", n.registers)
	}
	n.works = func(id Identity, _ Candidate) bool { return id.PrivateKey == "new" }
	for _, want := range []string{"new1", "new2"} { // found: the account belongs to a tunnel now
		if got, err := f.Find(ctx, healSearch(t)); err != nil || got.Account.ID != want {
			t.Fatalf("%+v, %v; want %s", got, err, want)
		}
	}
	// a search that did not need another account must not lose or keep one
	n.works = func(Identity, Candidate) bool { return true }
	if got, err := f.Find(ctx, healSearch(t)); err != nil || got.Account.ID != "old" || len(f.spare) != 0 {
		t.Fatalf("%+v, %v, %d spare", got, err, len(f.spare))
	}
	f.spare = []*Account{{ID: "stale", Created: time.Now().Add(-2 * spareLife)}}
	n.works = nil
	if _, _ = f.Find(ctx, healSearch(t)); n.registers != 3 || len(f.spare) != 1 || f.spare[0].ID != "new3" {
		t.Fatalf("a day-old account was offered again: %d registrations, %d spare", n.registers, len(f.spare))
	}
}

func TestOnlySlowConnections(t *testing.T) {
	n := &network{works: func(Identity, Candidate) bool { return true }, slow: true}
	s := healSearch(t)
	if got, err := n.finder().Find(context.Background(), s); err != nil || !got.Slow {
		t.Fatalf("a slow connection is better than none: %+v, %v", got, err)
	}
	s.NoSlow = true
	n.scans = nil
	if _, err := n.finder().Find(context.Background(), s); !errors.Is(err, ErrOnlySlow) || len(n.scans) != 1 || n.registers != 0 {
		t.Fatalf("err %v, %d scans, %d registrations", err, len(n.scans), n.registers)
	}
}

// New tunnels that fail must not register without end either, but a spare
// account that is itself bad must not block them for a day.
func TestSparesForNewTunnels(t *testing.T) {
	n := &network{}
	f := n.finder()
	s := Search{Recipe: mustRecipe(t, "awg3.1", MaskQUIC, nil), Reregister: true, PerPool: 1, Ports: PrimaryPorts}
	for range 5 {
		if _, err := f.Find(context.Background(), s); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
	}
	if n.registers != 2 || len(f.spare) != 2 || f.spare[0] == f.spare[1] {
		t.Fatalf("%d registrations, %d spare", n.registers, len(f.spare))
	}
	n.works = func(Identity, Candidate) bool { return true }
	a, _ := f.Find(context.Background(), s)
	b, _ := f.Find(context.Background(), s)
	if a.Account == b.Account || len(f.spare) != 0 {
		t.Fatal("one account in two tunnels")
	}
}
