package classify

import (
	"errors"
	"log/slog"
	"sync"

	"golang.org/x/sys/unix"
)

// HoldQueue has questions for a service that restarts.
const HoldQueue = Queue + 10

// Hold keeps the packets of a queue waiting.
type Hold struct {
	release, end, done chan struct{}
	released           chan struct{}
	once               sync.Once
}

// NewHold keeps every packet that the rules send to a queue, until Release.
func NewHold(number uint16) (*Hold, error) {
	q, err := openQueue(number)
	if err != nil {
		return nil, err
	}
	// So that it notices soon that it has to let go.
	if err := unix.SetsockoptTimeval(q.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 2000}); err != nil {
		unix.Close(q.fd)
		return nil, err
	}
	h := &Hold{release: make(chan struct{}), released: make(chan struct{}), end: make(chan struct{}), done: make(chan struct{})}
	go h.run(q)
	return h, nil
}

// Release lets the packets go on, in the order they came, and all later ones at
// once.
func (h *Hold) Release() {
	h.once.Do(func() { close(h.release) })
	<-h.released
}

// Close ends the queue. The kernel drops what still waits in it, so the rules
// must send nothing to it any more.
func (h *Hold) Close() {
	h.Release()
	close(h.end)
	<-h.done
}

func (h *Hold) run(q *queue) {
	defer close(h.done)
	defer unix.Close(q.fd)
	var waiting []packet
	pass := func(p packet) {
		if err := q.verdict(p.id, accept, p.mark); err != nil && !errors.Is(err, unix.ENOENT) {
			slog.Warn("a packet that waited was lost", "error", err)
		}
	}
	free, ended := false, false
	in := make([]byte, 1<<17)
	for {
		if !free {
			select {
			case <-h.release:
				for _, p := range waiting {
					pass(p)
				}
				waiting, free = nil, true
				close(h.released)
			default:
			}
		}
		if !ended {
			select {
			case <-h.end:
				ended = true
			default:
			}
		}
		n, _, err := unix.Recvfrom(q.fd, in, 0)
		if err != nil {
			if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) && !errors.Is(err, unix.ENOBUFS) {
				slog.Warn("cannot keep packets waiting", "error", err)
				if !free {
					close(h.released)
				}
				return
			}
			if ended {
				return // and the queue is empty
			}
			continue
		}
		for kind, body := range messages(in[:n]) {
			if kind != subsysQueue<<8|msgPacket {
				continue
			}
			p, ok := parse(body)
			if !ok {
				continue
			}
			p.data = nil
			if free {
				pass(p)
			} else {
				waiting = append(waiting, p)
			}
		}
	}
}
