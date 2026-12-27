//go:build unix

package main

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

var lockWait = 3 * time.Second

// lockDir makes sure only one awg-lite runs on a data directory: a second one
// would take the tunnels away from the first. The lock goes with the process,
// however it ends, so a leftover file does no harm. The returned file has to
// stay referenced.
func lockDir(path string) (lock *os.File, busy bool) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, false
	}
	err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	// at a restart the old process may need a moment to disappear
	for end := time.Now().Add(lockWait); errors.Is(err, unix.EWOULDBLOCK) && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		f.Close()
		// a filesystem without locks is no reason not to start
		return nil, errors.Is(err, unix.EWOULDBLOCK)
	}
	return f, false
}
