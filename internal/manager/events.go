package manager

import (
	"fmt"
	"log"
	"time"

	"awg-lite/internal/logfile"
	"awg-lite/internal/store"
)

// Event is a log line shown in the UI.
type Event struct {
	Time   time.Time `json:"time"`
	Tunnel string    `json:"tunnel,omitempty"`
	Level  string    `json:"level"`
	Msg    string    `json:"msg"`
}

// applyLogSettings applies log limits: the log file size/count and how many
// events the panel keeps in memory.
func (m *Manager) applyLogSettings(s store.Settings) {
	logfile.Apply(int64(s.LogMaxKB)<<10, s.LogFiles)
	m.mu.Lock()
	m.eventsMax = s.EventsMax
	if len(m.events) > m.eventsMax {
		m.events = append([]Event(nil), m.events[len(m.events)-m.eventsMax:]...)
	}
	m.mu.Unlock()
}

func (m *Manager) logf(tunnel, level, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if tunnel != "" {
		log.Printf("[%s] %s", tunnel, msg)
	} else {
		log.Print(msg)
	}
	m.mu.Lock()
	max := m.eventsMax
	if max <= 0 {
		max = 300
	}
	m.events = append(m.events, Event{Time: time.Now(), Tunnel: tunnel, Level: level, Msg: msg})
	if len(m.events) > max {
		// copy so the dropped events are freed, not kept alive by the array
		m.events = append([]Event(nil), m.events[len(m.events)-max:]...)
	}
	m.mu.Unlock()
}

// Events returns recent events, newest last.
func (m *Manager) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}
