// Package openvpn talks to the OpenVPN services. It decides who may connect to our
// servers, and knows the state of all tunnels.
package openvpn

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

var errGone = errors.New("the OpenVPN service does not answer")

// control is a connection to one OpenVPN service. It answers one command at a time.
// Lines that start with > come by themselves.
type control struct {
	conn    net.Conn
	one     sync.Mutex // who asks
	answers chan string
	done    chan struct{}
}

// maxLine is more than any line of OpenVPN has.
const maxLine = 64 << 10

func dial(ctx context.Context, path string, said func(kind, text string)) (*control, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, errGone
	}
	c := &control{conn: conn, answers: make(chan string, 64), done: make(chan struct{})}
	go func() {
		defer close(c.done)
		defer conn.Close()
		in := bufio.NewScanner(conn)
		in.Buffer(make([]byte, 4096), maxLine)
		for in.Scan() {
			l := strings.TrimSuffix(in.Text(), "\r")
			if kind, text, ok := strings.Cut(strings.TrimPrefix(l, ">"), ":"); ok && strings.HasPrefix(l, ">") {
				said(kind, text)
				continue
			}
			select {
			case c.answers <- l:
			case <-time.After(10 * time.Second): // nobody asked for it
				return
			}
		}
	}()
	return c, nil
}

// ask sends a command and returns the answer. With list, it ends with a line END.
func (c *control) ask(command string, list bool) ([]string, error) {
	c.one.Lock()
	defer c.one.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.conn.Write([]byte(command + "\n")); err != nil {
		c.conn.Close()
		return nil, errGone
	}
	end := time.NewTimer(15 * time.Second)
	defer end.Stop()
	var out []string
	for {
		select {
		case l := <-c.answers:
			switch {
			case strings.HasPrefix(l, "ERROR:"):
				return nil, errors.New(strings.TrimSpace(strings.TrimPrefix(l, "ERROR:")))
			case list && l == "END":
				return out, nil
			case !list:
				return []string{l}, nil
			}
			out = append(out, l)
		case <-c.done:
			return nil, errGone
		case <-end.C:
			// What comes later would look like the answer to another question.
			c.conn.Close()
			return nil, errGone
		}
	}
}

// quote makes one word of s for a command.
func quote(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
