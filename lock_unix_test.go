//go:build unix

package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLockDir(t *testing.T) {
	lockWait = 100 * time.Millisecond
	path := filepath.Join(t.TempDir(), "lock")
	first, busy := lockDir(path)
	if first == nil || busy {
		t.Fatal("a free directory")
	}
	if _, busy := lockDir(path); !busy {
		t.Fatal("a second awg-lite would start")
	}
	first.Close()
	again, busy := lockDir(path)
	if again == nil || busy {
		t.Fatal("the lock outlived its owner")
	}
	// a restart: the old one goes away while the new one waits
	time.AfterFunc(30*time.Millisecond, func() { again.Close() })
	next, busy := lockDir(path)
	if next == nil || busy {
		t.Fatal("a restart must wait for the old process")
	}
	next.Close()
	if _, busy := lockDir(filepath.Join(t.TempDir(), "no", "such", "dir")); busy {
		t.Fatal("an unusable path must not look like a running awg-lite")
	}
}
