package bastion

import (
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Terminal is the screen of somebody who is not connected with SSH, such as a
// browser.
type Terminal struct {
	io.ReadWriteCloser
	Columns, Rows int
	Resize        <-chan [2]int // columns and rows, until it is closed
}

// Open starts a shell on a server for a ticket, and returns when it ended.
// address is where the user is. The error is for the user to read.
func (s *Service) Open(w Welcome, server, address string, t Terminal) error {
	v := &visit{s: s, Welcome: w, server: server, address: address, links: map[string]*ssh.Client{}}
	s.mu.Lock()
	s.visits[v] = true
	s.mu.Unlock()
	defer s.leave(v)
	s.changed() // otherwise the ticket can end before it is used

	size := windowSize{Columns: uint32(t.Columns), Rows: uint32(t.Rows)}
	o := opening{screen: true, size: size, before: []*ssh.Request{{Type: "pty-req", Payload: ssh.Marshal(ptyRequest{Term: "xterm-256color", Modes: "\x00"})}}}
	requests := make(chan *ssh.Request)
	go func() {
		defer close(requests)
		for r := range t.Resize {
			requests <- &ssh.Request{Type: "window-change", Payload: ssh.Marshal(windowSize{Columns: uint32(r[0]), Rows: uint32(r[1])})}
		}
	}()
	err := v.serve(channel{t}, requests, &o, &ssh.Request{Type: "shell"}, api.SshSessionKindShell, "")
	if err != nil {
		// Nothing reads the changes of the size, so their sender must not wait.
		go func() {
			for range requests { //nolint:revive // it is thrown away
			}
		}()
		return &Refusal{Message: reason(err)}
	}
	return nil
}

// channel lets a Terminal take the place of a channel of an SSH client.
type channel struct{ t Terminal }

func (c channel) Read(p []byte) (int, error)                     { return c.t.Read(p) }
func (c channel) Write(p []byte) (int, error)                    { return c.t.Write(p) }
func (c channel) Close() error                                   { return c.t.Close() }
func (c channel) CloseWrite() error                              { return nil }
func (c channel) SendRequest(string, bool, []byte) (bool, error) { return true, nil }
func (c channel) Stderr() io.ReadWriter                          { return c.t }
