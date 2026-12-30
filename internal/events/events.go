// Package events tells interested parts of the control service that something
// happened that an administrator may want to know.
package events

import (
	"log/slog"
	"sync"
	"time"
)

// Event is something that happened.
type Event struct {
	Time time.Time `json:"time"`
	Kind string    `json:"kind"` // such as monitor-down, for filters
	Name string    `json:"name"` // what it is about, such as the monitor
	Text string    `json:"text"` // a sentence for a person
}

var (
	mu        sync.Mutex
	listeners []func(Event)
)

// Subscribe calls f for every later event. f must return quickly.
func Subscribe(f func(Event)) {
	mu.Lock()
	defer mu.Unlock()
	listeners = append(listeners, f)
}

// Publish logs an event and tells every listener.
func Publish(kind, name, text string) {
	slog.Info("event", "kind", kind, "name", name, "text", text)
	mu.Lock()
	l := listeners
	mu.Unlock()
	for _, f := range l {
		f(Event{time.Now(), kind, name, text})
	}
}
