package engine

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"

	"awg-lite/internal/awgconf"
)

const maxJunkBytes = 4 << 20

// Check tells whether a device would accept cfg. It asks the library itself,
// on a device that is never brought up and opens no sockets, so rules that a
// new version of the library adds are known here at once. It takes about a
// millisecond. A running device must not be used to find out: it applies half
// of a config before it refuses the rest.
func Check(cfg *awgconf.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	for _, p := range cfg.Peers {
		if p.Endpoint != "" {
			if _, _, err := splitEndpoint(p.Endpoint); err != nil {
				return fmt.Errorf("эндпоинт %s: %w", p.Endpoint, err)
			}
		}
	}
	// the library makes all junk packets at once, before every handshake
	count, _ := strconv.ParseUint(cfg.Interface.AWG["jc"], 10, 32)
	size, _ := strconv.ParseUint(cfg.Interface.AWG["jmax"], 10, 32)
	if count*size > maxJunkBytes {
		return fmt.Errorf("Jc = %d пакетов по Jmax = %d байт не поместятся в память роутера, уменьшите одно из чисел", count, size)
	}
	dev, err := cfg.DeviceUAPI(0)
	if err != nil {
		return err
	}
	peers, err := cfg.PeerUAPI(nil)
	if err != nil {
		return err
	}
	d := device.NewDevice(newIdleTun(), NewLiteBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	defer d.Close()
	if err := d.IpcSet(dev + peers); err != nil {
		var ipc *device.IPCError // its own text is only a number
		if errors.As(err, &ipc) && errors.Unwrap(ipc) != nil {
			err = errors.Unwrap(ipc)
		}
		return fmt.Errorf("такой конфиг не заработает: %s", strings.TrimPrefix(err.Error(), "failed to merge with device: "))
	}
	return nil
}

// idleTun does nothing. Unlike memtun it does not report that it is up, which
// would start the device.
type idleTun struct {
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
}

func newIdleTun() *idleTun {
	return &idleTun{events: make(chan tun.Event), closed: make(chan struct{})}
}

func (t *idleTun) File() *os.File                         { return nil }
func (t *idleTun) MTU() (int, error)                      { return 1280, nil }
func (t *idleTun) Name() (string, error)                  { return "idle", nil }
func (t *idleTun) Events() <-chan tun.Event               { return t.events }
func (t *idleTun) BatchSize() int                         { return 1 }
func (t *idleTun) Read([][]byte, []int, int) (int, error) { <-t.closed; return 0, os.ErrClosed }
func (t *idleTun) Write(b [][]byte, _ int) (int, error)   { return len(b), nil }
func (t *idleTun) Close() error {
	t.once.Do(func() { close(t.closed); close(t.events) })
	return nil
}
