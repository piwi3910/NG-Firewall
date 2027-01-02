package broker

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
)

const (
	// typingWait is how long a question about what is typed stays open.
	typingWait = 20 * time.Second
	// stale is when something typed is too old to arrive as a surprise.
	stale = 5 * time.Second
)

// ErrNoScreen is returned for a session that nobody can join.
var ErrNoScreen = errors.New("only a terminal on a server with recording can be joined")

type typed struct {
	bastion.Typed
	at time.Time
}

// Type passes on what an administrator types in a session. It returns what to write
// to the audit record, which is nothing once it knows that they joined.
func (b *Broker) Type(id, by, text string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for n, r := range b.reports {
		i := slices.IndexFunc(r.sessions, func(s bastion.Session) bool { return s.Id == id })
		if i < 0 {
			continue
		}
		s := r.sessions[i]
		about := s.User + " on " + s.Server
		if !s.Screen {
			return about, ErrNoScreen
		}
		select {
		case b.typed[n] <- typed{bastion.Typed{Session: id, By: by, Text: text}, time.Now()}:
		default:
			return about, errors.New("the bastion does not answer")
		}
		if b.joined[[2]string{id, by}] {
			return "", nil
		}
		b.joined[[2]string{id, by}] = true
		return about, nil
	}
	return id, ErrNotFound
}

// left forgets who joined a session that is over. The caller holds the lock.
func (b *Broker) left(id string) {
	for k := range b.joined {
		if k[0] == id {
			delete(b.joined, k)
		}
	}
}

func (b *Broker) typing(ctx context.Context, q bastion.Typing) ([]bastion.Typed, error) {
	from := b.typed[0]
	if q.Portal {
		from = b.typed[1]
	}
	out := []bastion.Typed{}
	add := func(t typed) {
		if time.Since(t.at) < stale {
			out = append(out, t.Typed)
		}
	}
	select {
	case t := <-from:
		add(t)
	case <-time.After(typingWait):
	case <-ctx.Done():
	}
	for {
		select {
		case t := <-from:
			add(t)
		default:
			return out, nil
		}
	}
}
