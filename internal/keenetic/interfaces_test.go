package keenetic

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// devices are the router's network devices.
type devices struct {
	mu     sync.Mutex
	exist  map[string]bool
	addrs  map[string]int // how often an address was set
	refuse error
}

func (d *devices) exists(dev string) bool { d.mu.Lock(); defer d.mu.Unlock(); return d.exist[dev] }
func (d *devices) set(dev string, _ []netip.Prefix) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.addrs[dev]++
	return d.refuse
}
func (d *devices) count(dev string) int { d.mu.Lock(); defer d.mu.Unlock(); return d.addrs[dev] }

func (f *fakeRCI) saves() (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.posts {
		if strings.Contains(p, `"save"`) {
			n++
		}
	}
	return n
}

func newInterfaces(t *testing.T, off bool) (*Interfaces, *fakeRCI, *devices) {
	f, c := newFake(t)
	d := &devices{exist: map[string]bool{"opkgtun1": true, "opkgtun2": true}, addrs: map[string]int{}}
	i := open(context.Background(), c, off, System{Exists: d.exists, SetAddrs: d.set}, func(_, msg string) { t.Log(msg) })
	i.time = timing{device: 30 * time.Millisecond, poll: time.Millisecond, addr: 20 * time.Millisecond, save: 20 * time.Millisecond, patient: 50 * time.Millisecond, probes: []time.Duration{time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}}
	i.release = func(dev string) error { delete(d.exist, dev); return nil }
	return i, f, d
}

var tun1 = Tunnel{Iface: "opkgtun1", Name: "one", MTU: 1280, Addrs: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}}

func TestAddressIsPutBack(t *testing.T) {
	i, _, d := newInterfaces(t, false)
	ctx := context.Background()
	if err := i.Up(ctx, tun1); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if d.count("opkgtun1") != 1 {
		t.Fatalf("set %d times", d.count("opkgtun1"))
	}
	if err := i.Up(ctx, tun1); err != nil { // nothing changed, nothing was lost
		t.Fatal(err)
	}
	tun2 := tun1
	tun2.Iface = "opkgtun2"
	if err := i.Up(ctx, tun2); err != nil {
		t.Fatal(err)
	}
	if err := i.Down(ctx, "opkgtun2"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if d.count("opkgtun1") != 1 || d.count("opkgtun2") != 0 {
		t.Fatalf("%v: a stopped interface was raised again", d.addrs)
	}
}

// A second look at an unchanged record must not cancel the restore that the
// change before it has made necessary.
func TestRestoreSurvivesUnchangedUpdate(t *testing.T) {
	i, _, d := newInterfaces(t, false)
	ctx := context.Background()
	if err := i.Up(ctx, tun1); err != nil {
		t.Fatal(err)
	}
	if err := i.Update(ctx, tun1, true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if d.count("opkgtun1") != 1 {
		t.Fatalf("the address was put back %d times", d.count("opkgtun1"))
	}
}

func TestSavesAreCollected(t *testing.T) {
	i, f, _ := newInterfaces(t, false)
	ctx := context.Background()
	for _, name := range []string{"a", "b", "c"} {
		tun := tun1
		tun.Name = name
		if err := i.Up(ctx, tun); err != nil {
			t.Fatal(err)
		}
	}
	if f.saves() != 0 {
		t.Fatal("saved at once")
	}
	time.Sleep(80 * time.Millisecond)
	if f.saves() != 1 {
		t.Fatalf("%d saves for one batch", f.saves())
	}
	i.Close()
	if f.saves() != 1 {
		t.Fatal("saved again without a change")
	}
	tun := tun1
	tun.Name = "last"
	if err := i.Update(ctx, tun, true); err != nil {
		t.Fatal(err)
	}
	i.Close()
	if f.saves() != 2 {
		t.Fatal("the last change was lost on exit")
	}
}

func TestUpReportsMissingDevice(t *testing.T) {
	i, _, _ := newInterfaces(t, false)
	tun := tun1
	tun.Iface = "opkgtun7"
	if err := i.Up(context.Background(), tun); err == nil || !strings.Contains(err.Error(), "opkgtun7") {
		t.Fatalf("err %v", err)
	}
}

func TestRemoveReleasesLeftDevice(t *testing.T) {
	i, f, d := newInterfaces(t, false)
	ctx := context.Background()
	if err := i.Up(ctx, tun1); err != nil {
		t.Fatal(err)
	}
	if removed, err := i.Remove(ctx, "opkgtun1"); err != nil || !removed || f.ifs["OpkgTun1"] != nil || d.exist["opkgtun1"] {
		t.Fatalf("%v %v, records %v", removed, err, f.ifs)
	}
	if removed, err := i.Remove(ctx, "opkgtun1"); err != nil || removed {
		t.Fatalf("a second time: %v %v", removed, err)
	}
	i.Close()
}

func TestAllocate(t *testing.T) {
	i, f, _ := newInterfaces(t, false)
	f.ifs["OpkgTun0"] = map[string]any{"description": "firc:x"}
	// 0 has a record, 1 and 2 are devices, 3 is a tunnel of ours
	if dev, err := i.Allocate(context.Background(), []string{"opkgtun3", "awg0"}); err != nil || dev != "opkgtun4" {
		t.Fatalf("%s %v", dev, err)
	}
	for n := range MaxIndex + 1 {
		f.ifs[RecName(n)] = map[string]any{}
	}
	if _, err := i.Allocate(context.Background(), nil); err == nil {
		t.Fatal("no free number, no error")
	}
}

func TestSwitchedOffOrAbsent(t *testing.T) {
	off, f, d := newInterfaces(t, true)
	f.ifs["OpkgTun1"] = map[string]any{"description": "one"}
	ctx := context.Background()
	for name, i := range map[string]*Interfaces{"off": off, "nil": nil} {
		if i.Enabled() || i.Record("opkgtun1") != "" || i.Wants("awg0") || i.Up(ctx, tun1) != nil || i.Update(ctx, tun1, true) != nil || i.Down(ctx, "opkgtun1") != nil {
			t.Errorf("%s: not idle", name)
		}
	}
	if len(f.posts) != 0 || len(d.addrs) != 0 {
		t.Fatalf("%v", f.posts)
	}
	if !off.Available() {
		t.Fatal("the router is still a Keenetic")
	}
	if removed, err := off.Remove(ctx, "opkgtun1"); err != nil || !removed {
		t.Fatalf("a record from before must go with its tunnel: %v %v", removed, err)
	}
	off.Close()
	(*Interfaces)(nil).Close()
	if removed, err := (*Interfaces)(nil).Remove(ctx, "opkgtun1"); removed || err != nil {
		t.Fatal("nil")
	}
	if _, err := off.Allocate(ctx, nil); errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// At boot awg-lite may be faster than the firmware.
func TestFirmwareAnswersLate(t *testing.T) {
	f, c := newFake(t)
	f.silent = true
	d := &devices{exist: map[string]bool{"opkgtun1": true}, addrs: map[string]int{}}
	var warned []string
	i := open(context.Background(), c, false, System{Exists: d.exists, SetAddrs: d.set}, func(_, msg string) { warned = append(warned, msg) })
	i.time.probes = []time.Duration{time.Millisecond, 20 * time.Millisecond, 20 * time.Millisecond, 20 * time.Millisecond}
	if i.Available() || i.Enabled() {
		t.Fatal("nobody has answered")
	}
	f.ifs["OpkgTun2"] = map[string]any{"description": "deleted at boot"}
	if removed, err := i.Remove(context.Background(), "opkgtun2"); removed || err != nil {
		t.Fatalf("%v %v", removed, err)
	}
	late := make(chan struct{})
	i.Watch(context.Background(), func() { close(late) })
	began := time.Now()
	_ = i.Await(context.Background(), "awg0") // not the firmware's: no reason to wait
	if time.Since(began) > 10*time.Millisecond {
		t.Fatal("a tunnel of our own had to wait")
	}
	time.AfterFunc(15*time.Millisecond, func() { f.mu.Lock(); f.silent = false; f.mu.Unlock() })
	_ = i.Await(context.Background(), "opkgtun1")
	if !i.Enabled() || i.Record("opkgtun1") != "OpkgTun1" || len(warned) != 0 {
		t.Fatalf("enabled %v, warnings %v", i.Enabled(), warned)
	}
	select {
	case <-late:
	case <-time.After(time.Second):
		t.Fatal("nobody was told")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ifs["OpkgTun2"] != nil {
		t.Fatal("the record of a deleted tunnel was left behind")
	}
}

func TestFirmwareNeverAnswers(t *testing.T) {
	f, c := newFake(t)
	f.silent = true
	var warned []string
	i := open(context.Background(), c, false, System{}, func(_, msg string) { warned = append(warned, msg) })
	i.time.patient = 20 * time.Millisecond
	_ = i.Await(context.Background(), "opkgtun1")
	if len(warned) != 1 || !strings.Contains(warned[0], "opkgtun1") {
		t.Fatalf("warnings %v", warned)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	i.time.patient = time.Hour
	if err := i.Await(ctx, "opkgtun1"); err == nil || len(warned) != 1 { // switched off meanwhile
		t.Fatalf("warnings %v", warned)
	}
	i.off = true
	if _ = i.Await(context.Background(), "opkgtun1"); len(warned) != 1 {
		t.Fatalf("switched off in the settings: %v", warned)
	}
	_ = (*Interfaces)(nil).Await(context.Background(), "opkgtun1")
	(*Interfaces)(nil).Watch(context.Background(), nil)
}
