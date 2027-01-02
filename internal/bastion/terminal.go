package bastion

import (
	"context"
	"io"
	"sync"

	"github.com/pkg/sftp"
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
	v := s.visitor(w, server, address)
	defer s.leave(v)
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

func (s *Service) visitor(w Welcome, server, address string) *visit {
	v := &visit{s: s, Welcome: w, server: server, address: address, links: map[string]*ssh.Client{}}
	s.mu.Lock()
	s.visits[v] = true
	s.mu.Unlock()
	s.changed() // otherwise the ticket can end before it is used
	return v
}

// Files opens the files of a server for a ticket, and returns when use did or the
// session ended. tell gets what there is to say, such as that it waits for approval.
// The error is for the user to read.
func (s *Service) Files(ctx context.Context, w Welcome, server, address string, tell io.Writer, use func(*sftp.Client)) error {
	v := s.visitor(w, server, address)
	defer s.leave(v)
	fromUser, asks := io.Pipe()
	answers, toUser := io.Pipe()
	ch := pipes{fromUser, toUser, tell}
	requests := make(chan *ssh.Request)
	left := sync.OnceFunc(func() { close(requests) })
	defer context.AfterFunc(ctx, left)()
	defer left()

	ended := make(chan error, 1)
	go func() {
		start := ssh.Request{Type: "subsystem", Payload: ssh.Marshal(struct{ Text string }{"sftp"})}
		err := v.serve(ch, requests, &opening{}, &start, api.SshSessionKindFiles, "")
		_ = ch.Close()
		ended <- err
	}()
	c, err := sftp.NewClientPipe(answers, asks, sftp.MaxConcurrentRequestsPerFile(32))
	if err == nil {
		over := make(chan struct{})
		go func() {
			_ = c.Wait()
			close(over)
		}()
		done := make(chan struct{})
		go func() {
			use(c)
			close(done)
		}()
		select {
		case <-over:
		case <-done:
		}
		_ = c.Close()
		<-done
	}
	left()
	_ = ch.Close()
	if why := <-ended; why != nil {
		return &Refusal{Message: reason(why)}
	} else if err != nil {
		return &Refusal{Message: "the server " + server + " does not offer its files with SFTP"}
	}
	return nil
}

// pipes lets a program here take the place of the SFTP client of a user.
type pipes struct {
	in     *io.PipeReader
	out    *io.PipeWriter
	stderr io.Writer
}

func (p pipes) Read(b []byte) (int, error)  { return p.in.Read(b) }
func (p pipes) Write(b []byte) (int, error) { return p.out.Write(b) }
func (p pipes) Close() error {
	_ = p.in.Close()
	return p.out.Close()
}
func (p pipes) CloseWrite() error                              { return p.out.Close() }
func (p pipes) SendRequest(string, bool, []byte) (bool, error) { return true, nil }
func (p pipes) Stderr() io.ReadWriter {
	return struct {
		io.Reader
		io.Writer
	}{p.in, p.stderr}
}

// channel lets a Terminal take the place of a channel of an SSH client.
type channel struct{ t Terminal }

func (c channel) Read(p []byte) (int, error)                     { return c.t.Read(p) }
func (c channel) Write(p []byte) (int, error)                    { return c.t.Write(p) }
func (c channel) Close() error                                   { return c.t.Close() }
func (c channel) CloseWrite() error                              { return nil }
func (c channel) SendRequest(string, bool, []byte) (bool, error) { return true, nil }
func (c channel) Stderr() io.ReadWriter                          { return c.t }
