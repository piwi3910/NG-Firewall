package portal

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/coder/websocket"
)

const (
	// remembered is how much of a terminal is shown to who joins.
	remembered = 64 << 10
	maxGuests  = 10
)

// shared is a terminal that its user can share with others who may use the same
// server. They see it from the moment that they join, with the last of what was there.
type shared struct {
	user, server string
	typed        io.Writer // takes what guests type
	redraw       func()
	owner        notes

	mu      sync.Mutex
	key     string // nothing while it is not shared
	mayType bool
	size    [2]int
	last    []byte
	cut     bool // whether the start of last is missing
	guests  []*guest
}

type guest struct {
	user string
	out  chan message
	end  context.CancelFunc
}

type message struct {
	kind websocket.MessageType
	b    []byte
}

func newShared(x *session, typed io.Writer, redraw func(), owner notes) *shared {
	return &shared{user: x.User, server: x.Name, typed: typed, redraw: redraw, owner: owner}
}

// sharedAs finds a terminal by the key in a link.
func (s *Service) sharedAs(key string) *shared {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.sessions {
		if x.shared != nil && key != "" && x.shared.is(key) {
			return x.shared
		}
	}
	return nil
}

func (h *shared) is(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.key == key
}

// order does what the user wants: to share the terminal, or not any more.
func (h *shared) order(b []byte) {
	var q struct {
		Share *bool `json:"share"`
		Type  bool  `json:"type"`
	}
	if json.Unmarshal(b, &q) != nil || q.Share == nil {
		return
	}
	h.mu.Lock()
	if h.mayType = *q.Share && q.Type; !*q.Share {
		h.key = ""
		h.dismiss()
	} else if h.key == "" {
		h.key = strings.ToLower(rand.Text())
	}
	h.mu.Unlock()
	h.tell()
}

// dismiss ends the sessions of all guests. The caller holds the lock.
func (h *shared) dismiss() {
	for _, g := range h.guests {
		g.end()
	}
}

func (h *shared) stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.key = ""
	h.dismiss()
}

// tell says to the user who is there.
func (h *shared) tell() {
	h.mu.Lock()
	type state struct {
		Key    string   `json:"key"`
		Type   bool     `json:"type"`
		Guests []string `json:"guests"`
	}
	q := state{h.key, h.mayType, []string{}}
	for _, g := range h.guests {
		q.Guests = append(q.Guests, g.user)
	}
	h.mu.Unlock()
	_ = h.owner.send(map[string]any{"shared": q})
}

func (h *shared) resize(to [2]int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.size = to
	h.send(h.sized())
}

func (h *shared) sizeNow() [2]int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.size
}

func (h *shared) sized() message {
	b, _ := json.Marshal(map[string]int{"cols": h.size[0], "rows": h.size[1]})
	return message{websocket.MessageText, b}
}

// send gives a message to all guests. Who cannot keep up leaves, so that nobody makes
// the user wait. The caller holds the lock.
func (h *shared) send(m message) {
	for _, g := range h.guests {
		select {
		case g.out <- m:
		default:
			g.end()
		}
	}
}

// watched is the terminal of the user, whose output also goes to the guests.
type watched struct {
	keys
	h *shared
}

func (h *shared) watch(k keys) io.ReadWriteCloser { return watched{k, h} }

func (w watched) Write(b []byte) (int, error) {
	h := w.h
	h.mu.Lock()
	h.last = append(h.last, b...)
	if n := len(h.last) - remembered; n > 0 {
		h.last, h.cut = slices.Clone(h.last[n:]), true
	}
	if len(h.guests) > 0 {
		h.send(message{websocket.MessageBinary, slices.Clone(b)})
	}
	h.mu.Unlock()
	return w.keys.Write(b)
}

// serve shows the terminal to a guest until one of them leaves.
func (h *shared) serve(ctx, whole context.Context, conn *websocket.Conn, user string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	g := &guest{user, make(chan message, 256), cancel}
	h.mu.Lock()
	if h.key == "" || len(h.guests) >= maxGuests {
		h.mu.Unlock()
		return nil
	}
	g.out <- h.sized()
	last := h.last
	if h.cut {
		_, last, _ = bytes.Cut(last, []byte("\n")) // not in the middle of something
	}
	g.out <- message{websocket.MessageBinary, slices.Clone(last)}
	again := h.cut
	h.guests = append(h.guests, g)
	h.mu.Unlock()
	h.tell()
	defer func() {
		h.mu.Lock()
		h.guests = slices.DeleteFunc(h.guests, func(o *guest) bool { return o == g })
		h.mu.Unlock()
		h.tell()
	}()
	if again {
		go h.redraw()
	}
	go func() {
		defer cancel()
		for {
			kind, b, err := conn.Read(whole)
			if err != nil {
				return
			}
			h.mu.Lock()
			may := h.mayType && h.key != ""
			h.mu.Unlock()
			if may && kind == websocket.MessageBinary {
				if _, err := h.typed.Write(b); err != nil {
					return
				}
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case m := <-g.out:
			send, stop := context.WithTimeout(whole, patience)
			err := conn.Write(send, m.kind, m.b)
			stop()
			if err != nil {
				return err
			}
		}
	}
}
