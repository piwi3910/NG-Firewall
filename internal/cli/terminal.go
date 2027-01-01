package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"

	"golang.org/x/term"
)

var errStopped = errors.New("stopped")

// ctrlC and what empties the line: go to its end, and delete all before.
const (
	ctrlC     = 3
	emptyLine = "\x05\x15"
)

// terminal is what goes on in a session at a terminal.
type terminal struct {
	mu            sync.Mutex
	term          *term.Terminal
	width, height int
	// Of the command that runs, or nil.
	ctx  context.Context
	stop context.CancelFunc
	// asking is while that command waits for a password.
	asking bool
	// following is there while it goes on until the user presses Enter, and
	// closes then.
	following <-chan struct{}
}

// Resize says how large the window of the terminal is.
func (c *CLI) Resize(width, height int) {
	t := &c.terminal
	t.mu.Lock()
	defer t.mu.Unlock()
	t.width, t.height = width, height
	if t.term != nil && width > 0 && height > 0 {
		_ = t.term.SetSize(width, height)
	}
}

func (c *CLI) attach(x *term.Terminal) {
	c.terminal.mu.Lock()
	c.terminal.term = x
	w, h := c.terminal.width, c.terminal.height
	c.terminal.mu.Unlock()
	c.Resize(w, h)
}

// runTyped runs a line that somebody typed, who can stop it with Ctrl C.
func (c *CLI) runTyped(ctx context.Context, line string) (bool, error) {
	t := &c.terminal
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	t.mu.Lock()
	t.ctx, t.stop = run, cancel
	t.mu.Unlock()
	more, err := c.Run(run, line)
	t.mu.Lock()
	following := t.following
	t.mu.Unlock()
	if following != nil {
		// Two must not read what is typed.
		select {
		case <-following:
		case <-ctx.Done():
		}
	}
	t.mu.Lock()
	t.ctx, t.stop, t.asking, t.following = nil, nil, false, nil
	t.mu.Unlock()
	if err != nil && run.Err() != nil && ctx.Err() == nil {
		// The firewall finishes what it began, such as a commit.
		err = errors.New("Stopped. A change that was already sent still takes effect") //nolint:staticcheck // a sentence for the user
	}
	return more, err
}

// ask reads a password, unless the user stops the command.
func (c *CLI) ask(prompt string) (string, error) {
	t := &c.terminal
	t.mu.Lock()
	ctx := t.ctx
	t.asking = true
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.asking = false
		t.mu.Unlock()
	}()
	if ctx != nil && ctx.Err() != nil {
		return "", errStopped
	}
	p, err := t.term.ReadPassword(prompt)
	if err == nil && ctx != nil && ctx.Err() != nil {
		return "", errStopped
	}
	return p, err
}

// interrupt is for Ctrl C. It returns what to type instead.
func (c *CLI) interrupt() string {
	t := &c.terminal
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.stop == nil:
		return emptyLine
	case t.asking, t.following != nil:
		t.stop()
		return emptyLine + "\r"
	}
	t.stop()
	return ""
}

func (c *CLI) isFollowing() bool {
	c.terminal.mu.Lock()
	defer c.terminal.mu.Unlock()
	return c.terminal.following != nil
}

// maxAhead is how much may be typed or pasted before it is used. Waiting for
// room would keep Ctrl C from being seen, and leaving a part out could change
// what a command means, so more than this ends the session.
const maxAhead = 4 << 20

// typing holds what was typed until it is used. It reads on while a command
// runs, so Ctrl C can stop that.
type typing struct {
	mu   sync.Mutex
	more *sync.Cond
	buf  []byte
	err  error
}

func (c *CLI) listen(r io.Reader) *typing {
	t := &typing{}
	t.more = sync.NewCond(&t.mu)
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := r.Read(b)
			if !t.add(b[:n], err, c.interrupt) {
				return
			}
		}
	}()
	return t
}

func (t *typing) add(b []byte, err error, interrupt func() string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err != nil {
		return false
	}
	for _, x := range b {
		if x == ctrlC {
			t.buf = append(t.buf[:0], interrupt()...)
		} else {
			t.buf = append(t.buf, x)
		}
	}
	if len(t.buf) > maxAhead {
		_ = interrupt()
		t.buf, err = nil, errors.New("more was pasted than the command line can hold")
	}
	t.err = err
	t.more.Broadcast()
	return err == nil
}

func (t *typing) Read(b []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for len(t.buf) == 0 && t.err == nil {
		t.more.Wait()
	}
	if len(t.buf) == 0 {
		return 0, t.err
	}
	n := copy(b, t.buf)
	t.buf = t.buf[n:]
	return n, nil
}

// end lets go of whoever waits.
func (t *typing) end() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err == nil {
		t.err = io.EOF
	}
	t.buf = nil
	t.more.Broadcast()
}

// openFile is the only way to a file. In a terminal of the web interface, this
// runs in the service of the firewall, which may open every file there is.
func (c *CLI) openFile(name string, flag int) (*os.File, error) {
	if err := c.files(); err != nil {
		return nil, err
	}
	return os.OpenFile(name, flag, 0o600) //nolint:gosec // the user's own file
}
