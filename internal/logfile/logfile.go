// Package logfile is a size-capped log file: when the file would grow past
// the limit it is renamed to .1 (older archives shift to .2, ...) and a new
// one is started, so the log never takes more than limit × files on flash.
package logfile

import (
	"fmt"
	"os"
	"sync"
)

// Writer is an io.Writer for log.SetOutput. Safe for concurrent use.
type Writer struct {
	mu    sync.Mutex
	path  string
	f     *os.File
	size  int64
	max   int64 // bytes per file
	files int   // current file + archives
}

// Open opens (appends to) path with the given limits.
func Open(path string, maxBytes int64, files int) (*Writer, error) {
	w := &Writer{path: path}
	if err := w.open(); err != nil {
		return nil, err
	}
	w.SetLimits(maxBytes, files)
	return w, nil
}

func (w *Writer) open() error {
	f, err := os.OpenFile(w.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.f, w.size = f, st.Size()
	return nil
}

func (w *Writer) archive(i int) string { return fmt.Sprintf("%s.%d", w.path, i) }

// SetLimits changes the limits; archives beyond the new count are removed and
// an oversized current file is rotated right away.
func (w *Writer) SetLimits(maxBytes int64, files int) {
	if maxBytes < 4096 {
		maxBytes = 4096
	}
	if files < 1 {
		files = 1
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.max, w.files = maxBytes, files
	for i := files; i < files+16; i++ { // drop archives the new count no longer keeps
		os.Remove(w.archive(i))
	}
	for i := 1; i < files; i++ { // and archives larger than the new limit
		if st, err := os.Stat(w.archive(i)); err == nil && st.Size() > maxBytes {
			os.Remove(w.archive(i))
		}
	}
	if w.size > maxBytes {
		w.rotate()
	}
}

// rotate shifts archives and starts a new file. Called with mu held.
func (w *Writer) rotate() {
	if w.f != nil {
		w.f.Close()
		w.f = nil
	}
	if w.files > 1 {
		os.Remove(w.archive(w.files - 1))
		for i := w.files - 2; i >= 1; i-- {
			os.Rename(w.archive(i), w.archive(i+1))
		}
		os.Rename(w.path, w.archive(1))
	} else {
		os.Remove(w.path)
	}
	if err := w.open(); err != nil {
		w.f, w.size = nil, 0
	}
}

// Write appends p, rotating first if the file would exceed the limit. A
// single record larger than the limit is cut to fit.
func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	if int64(len(p)) > w.max {
		p = p[:w.max]
	}
	if w.size > 0 && w.size+int64(len(p)) > w.max {
		w.rotate()
	}
	if w.f == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	m, err := w.f.Write(p)
	w.size += int64(m)
	if err != nil {
		return m, err
	}
	return n, nil
}

// Usage returns the bytes the log takes now (current file + archives).
func (w *Writer) Usage() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	total := w.size
	for i := 1; i < w.files; i++ {
		if st, err := os.Stat(w.archive(i)); err == nil {
			total += st.Size()
		}
	}
	return total
}

// Path is the current log file.
func (w *Writer) Path() string { return w.path }

// Close closes the file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

var (
	defMu sync.Mutex
	def   *Writer
)

// SetDefault registers the process log file (nil: logging to stdout).
func SetDefault(w *Writer) {
	defMu.Lock()
	def = w
	defMu.Unlock()
}

// Apply sets limits on the process log file, if there is one.
func Apply(maxBytes int64, files int) {
	defMu.Lock()
	w := def
	defMu.Unlock()
	if w != nil {
		w.SetLimits(maxBytes, files)
	}
}

// Info describes the process log file: path and bytes used ("" if stdout).
func Info() (string, int64) {
	defMu.Lock()
	w := def
	defMu.Unlock()
	if w == nil {
		return "", 0
	}
	return w.Path(), w.Usage()
}
