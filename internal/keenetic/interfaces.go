package keenetic

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"time"
)

// Tunnel is what the firmware should know about a tunnel.
type Tunnel struct {
	Iface string // device name; only opkgtun<N> have a record
	Name  string // shown as the interface name
	MTU   int
	DNS   []string       // IPv4 name servers bound to the interface
	Addrs []netip.Prefix // kernel addresses awg-lite puts on the device
}

// System is how this package reaches the router's network devices.
type System struct {
	Exists   func(dev string) bool
	SetAddrs func(dev string, addrs []netip.Prefix) error
}

// timing holds the waits that tests shorten.
type timing struct {
	device  time.Duration // for a device to appear or disappear
	poll    time.Duration
	addr    time.Duration   // before the kernel address is put back
	save    time.Duration   // after the last change
	patient time.Duration   // for the firmware to answer, before a tunnel starts without it
	probes  []time.Duration // pauses between questions to a firmware that is silent
}

var defaultTiming = timing{device: 5 * time.Second, poll: 200 * time.Millisecond, addr: 2 * time.Second, save: 3 * time.Second,
	patient: 30 * time.Second, probes: probes()}

// probes asks every second at first, as the router may be booting, and gives
// up after about ten minutes: this is not a Keenetic then.
func probes() (out []time.Duration) {
	for range 40 {
		out = append(out, time.Second)
	}
	for range 56 {
		out = append(out, 10*time.Second)
	}
	return out
}

// Interfaces keeps the tunnels' OpkgTun records in the firmware. It knows the
// firmware's habits, so that its callers do not have to:
//   - records marked by firc are never touched;
//   - the device's kernel address is lost when a record is changed, and is put
//     back a moment later;
//   - every save writes to flash, so saves are collected.
//
// On anything but a Keenetic, with the integration switched off, or on a nil
// *Interfaces, the methods do nothing.
type Interfaces struct {
	rci     *Client
	sys     System
	off     bool                     // the user's setting
	warn    func(tunnel, msg string) // for what goes wrong later on
	time    timing
	release func(dev string) error

	opened time.Time
	found  chan struct{} // closed once the firmware has answered

	mu      sync.Mutex
	addrs   map[string]*time.Timer // pending address restores by device
	save    *time.Timer
	unsaved bool

	orphans []string // devices of tunnels deleted before the firmware answered

	saving sync.Mutex // held while the config is written
	turn   sync.Mutex // held while a record is changed: at boot all tunnels come at once
}

// Open looks for the firmware. off is the user's setting; it is read only
// here, so that a tunnel is taken down the same way it was set up.
func Open(ctx context.Context, off bool, sys System, warn func(tunnel, msg string)) *Interfaces {
	return open(ctx, New(), off, sys, warn)
}

// OpenAt is Open for a firmware at another address, enabled. For tests.
func OpenAt(ctx context.Context, base string, sys System) *Interfaces {
	return open(ctx, &Client{Base: base, HC: http.DefaultClient}, false, sys, func(string, string) {})
}

func open(ctx context.Context, rci *Client, off bool, sys System, warn func(tunnel, msg string)) *Interfaces {
	f := &Interfaces{rci: rci, sys: sys, off: off, warn: warn, time: defaultTiming, release: unpersist,
		opened: time.Now(), found: make(chan struct{}), addrs: map[string]*time.Timer{}}
	if rci.Available(ctx) {
		close(f.found)
	}
	return f
}

// Watch goes on asking for a firmware that has not answered yet: when the
// router boots, awg-lite may be faster. late is called if it turns up; tunnels
// that did not wait for it can be registered then. Call it once.
func (f *Interfaces) Watch(ctx context.Context, late func()) {
	if f == nil || f.Available() {
		return
	}
	go func() {
		for _, pause := range f.time.probes {
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
			if f.rci.Available(ctx) {
				f.mu.Lock()
				close(f.found)
				orphans := f.orphans
				f.orphans = nil
				f.mu.Unlock()
				for _, iface := range orphans {
					if _, err := f.Remove(ctx, iface); err != nil {
						f.warn("", err.Error())
					}
				}
				if !f.off {
					late()
				}
				return
			}
		}
	}()
}

// Await gives a firmware that is still starting some time to answer before a
// tunnel of its own is started. Without the firmware nobody could tell whether
// the device is ours. The error is that of ctx, if it ended the wait.
func (f *Interfaces) Await(ctx context.Context, iface string) error {
	if f == nil || f.off || f.Available() || !Provides(iface) {
		return nil
	}
	left := time.NewTimer(f.time.patient - time.Since(f.opened))
	defer left.Stop()
	select {
	case <-f.found:
	case <-ctx.Done():
		return ctx.Err()
	case <-left.C:
		f.warn("", "прошивка не отвечает, "+iface+" запускается без регистрации")
	}
	return nil
}

// Provides reports whether a device name is one of the firmware's.
func Provides(iface string) bool { return RecOf(iface) != "" }

// Available reports whether this is a Keenetic router, as far as is known.
func (f *Interfaces) Available() bool {
	if f == nil {
		return false
	}
	select {
	case <-f.found:
		return true
	default:
		return false
	}
}

// Enabled reports whether tunnels are registered in the firmware.
func (f *Interfaces) Enabled() bool { return f.Available() && !f.off }

// Record is the firmware's name for a tunnel's interface, "" if it has none.
func (f *Interfaces) Record(iface string) string {
	if !f.Enabled() {
		return ""
	}
	return RecOf(iface)
}

// Up makes the firmware provide the tunnel's device and waits for it. After
// ErrForeign the device must not be opened: it is somebody else's. Other
// errors leave a device that may still work.
func (f *Interfaces) Up(ctx context.Context, t Tunnel) error {
	if f.Record(t.Iface) == "" {
		return nil
	}
	err := f.ensure(ctx, t, true)
	if errors.Is(err, ErrForeign) {
		return err
	}
	if f.wait(ctx, t.Iface, true) != nil {
		err = errors.Join(err, fmt.Errorf("прошивка не создала устройство %s", t.Iface))
	}
	return err
}

// Update brings the record of a running or stopped tunnel up to date.
func (f *Interfaces) Update(ctx context.Context, t Tunnel, running bool) error {
	return f.ensure(ctx, t, running)
}

func (f *Interfaces) ensure(ctx context.Context, t Tunnel, up bool) error {
	rec := f.Record(t.Iface)
	if rec == "" {
		return nil
	}
	f.turn.Lock()
	defer f.turn.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if !up {
		f.dropRestore(t.Iface)
	}
	// No address in the firmware config: every WARP account has the same
	// 172.16.0.2/32 and the firmware refuses a network used twice. It still
	// sees the kernel address, and the interface is connected.
	changed, err := f.rci.Ensure(ctx, Want{Name: rec, Desc: t.Name, MTU: t.MTU, Up: up, DNS: t.DNS})
	if changed {
		f.saveSoon()
		if up {
			f.restoreSoon(t)
		}
	}
	return err
}

// Down tells the firmware that a tunnel has been switched off.
func (f *Interfaces) Down(ctx context.Context, iface string) error {
	rec := f.Record(iface)
	if rec == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	f.dropRestore(iface)
	return f.rci.SetUp(ctx, rec, false)
}

// Remove deletes the record and the device of a deleted tunnel. This is done
// with the integration switched off too: the record may be left from before.
func (f *Interfaces) Remove(ctx context.Context, iface string) (removed bool, err error) {
	rec := RecOf(iface)
	if rec == "" || f == nil {
		return false, nil
	}
	f.mu.Lock()
	silent := !f.Available()
	if silent { // it will be done when the firmware answers
		f.orphans = append(f.orphans, iface)
	}
	f.mu.Unlock()
	if silent {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	f.dropRestore(iface)
	recs, err := f.rci.Records(ctx)
	if err != nil {
		return false, err
	}
	if r, ok := recs[rec]; !ok || r.Foreign() {
		return false, nil
	}
	if err := f.rci.Remove(ctx, rec); err != nil {
		return false, err
	}
	f.saveSoon()
	if f.wait(ctx, iface, false) != nil {
		return true, f.release(iface) // left behind by the firmware
	}
	return true, nil
}

var automatic = regexp.MustCompile(`^awg[0-9]+$`)

// Wants reports whether a tunnel should move to a device of the firmware: it
// still has an automatic name from before the integration.
func (f *Interfaces) Wants(iface string) bool { return f.Enabled() && automatic.MatchString(iface) }

// Allocate picks the device for a new tunnel: the lowest opkgtun<N> that has
// no record and no device and is not among used.
func (f *Interfaces) Allocate(ctx context.Context, used []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	recs, err := f.rci.Records(ctx)
	if err != nil {
		return "", err
	}
	for n := 0; n <= MaxIndex; n++ {
		dev := DevName(n)
		if _, taken := recs[RecName(n)]; !taken && !slices.Contains(used, dev) && !f.sys.Exists(dev) {
			return dev, nil
		}
	}
	return "", errors.New("нет свободного номера OpkgTun (0–16)")
}

// Close finishes pending work before awg-lite exits.
func (f *Interfaces) Close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	for dev, t := range f.addrs {
		t.Stop()
		delete(f.addrs, dev)
	}
	f.mu.Unlock()
	f.saveNow() // waits for a save that has begun already
}

// wait waits until dev exists, or is gone.
func (f *Interfaces) wait(ctx context.Context, dev string, exists bool) error {
	ctx, cancel := context.WithTimeout(ctx, f.time.device)
	defer cancel()
	for f.sys.Exists(dev) != exists {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(f.time.poll):
		}
	}
	return nil
}

// restoreSoon puts the kernel address back once the firmware has settled.
func (f *Interfaces) restoreSoon(t Tunnel) {
	if len(t.Addrs) == 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if old := f.addrs[t.Iface]; old != nil {
		old.Stop()
	}
	f.addrs[t.Iface] = time.AfterFunc(f.time.addr, func() {
		if f.sys.Exists(t.Iface) {
			if err := f.sys.SetAddrs(t.Iface, t.Addrs); err != nil {
				f.warn(t.Name, fmt.Sprintf("адрес %s: %v", t.Iface, err))
			}
		}
	})
}

// dropRestore cancels a pending restore: setting an address also raises the
// interface, which would undo a stop.
func (f *Interfaces) dropRestore(dev string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if t := f.addrs[dev]; t != nil {
		t.Stop()
		delete(f.addrs, dev)
	}
}

// saveSoon saves the firmware config a moment after the last change, so a
// batch of changes (e.g. at startup) costs one write to flash.
func (f *Interfaces) saveSoon() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unsaved = true
	if f.save != nil {
		f.save.Stop()
	}
	f.save = time.AfterFunc(f.time.save, f.saveNow)
}

func (f *Interfaces) saveNow() {
	f.saving.Lock()
	defer f.saving.Unlock()
	f.mu.Lock()
	due := f.unsaved
	f.unsaved = false
	f.mu.Unlock()
	if !due {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := f.rci.Save(ctx); err != nil {
		f.warn("", "сохранение конфигурации: "+err.Error())
	}
}
