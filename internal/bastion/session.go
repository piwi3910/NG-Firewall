package bastion

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// askEvery is how often a session that waits for approval asks again.
const askEvery = 2 * time.Second

// session is open traffic between a user and a server.
type session struct {
	Session
	used  atomic.Int64 // time of the last traffic
	once  sync.Once
	tell  io.Writer // where the user reads messages, if anywhere
	close func()

	typed  io.Writer       // takes what an administrator types, if they can join
	note   func(string)    // writes to the recording who joined
	joined map[string]bool // who did, for the one goroutine that passes it on
}

// join passes on what an administrator types. The user reads who it is.
func (x *session) join(by, text string) {
	if x.typed == nil {
		return
	}
	if !x.joined[by] {
		if x.joined == nil {
			x.joined = map[string]bool{}
		}
		x.joined[by] = true
		x.note(by + " joins")
		fmt.Fprintf(x.tell, "\r\n[%s, an administrator of the firewall, joins and can type here]\r\n", by)
	}
	_, _ = io.WriteString(x.typed, text)
}

func (x *session) touch() { x.used.Store(time.Now().UnixNano()) }

// end closes the session after telling the user why.
func (x *session) end(why string) {
	x.once.Do(func() {
		// A user who does not read must not keep it open.
		time.AfterFunc(time.Second, x.close)
		if x.tell != nil {
			fmt.Fprintf(x.tell, "\r\n%s\r\n", why)
		}
	})
}

func (v *visit) open(server string, kind api.SshSessionKind, command string, recorded bool) *session {
	x := &session{Session: Session{SshSession: api.SshSession{
		Id: strings.ToLower(rand.Text()[:12]), User: v.User, Address: v.address, Server: server,
		Kind: kind, Started: time.Now().UTC(), Recorded: recorded,
	}, Groups: v.Groups}}
	if command = Clean(command); command != "" {
		x.Command = &command
	}
	x.touch()
	return x
}

// begin makes the session known, and returns what ends that.
func (s *Service) begin(x *session) func() {
	s.mu.Lock()
	s.sessions[x.Id] = x
	s.mu.Unlock()
	s.changed()
	return func() {
		s.mu.Lock()
		delete(s.sessions, x.Id)
		s.mu.Unlock()
		s.changed()
	}
}

// tap notes that there is traffic, and records it before passing it on.
type tap struct {
	io.Writer
	x      *session
	record func([]byte) error
}

func (t tap) Write(p []byte) (int, error) {
	t.x.touch()
	if t.record != nil {
		if err := t.record(p); err != nil {
			go t.x.end("The session cannot be recorded, so it was ended")
			return 0, err
		}
	}
	return t.Writer.Write(p)
}

// ---- tunnels ----

func (v *visit) tunnel(nc ssh.NewChannel) {
	var to struct {
		Host     string
		Port     uint32
		FromHost string
		FromPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &to); err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "The request is not valid")
		return
	}
	var t Target
	if err := v.s.control.Ask("/connect", Connect{Ticket: v.Ticket, Server: to.Host, Port: int(to.Port), Kind: api.SshSessionKindTunnel}, &t); err != nil {
		_ = nc.Reject(ssh.Prohibited, sentence(reason(err)))
		return
	}
	conn, err := net.DialTimeout("tcp", t.Address, 10*time.Second)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "The server "+t.Server+" does not answer")
		return
	}
	defer conn.Close()
	ch, requests, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	go func() {
		ssh.DiscardRequests(requests)
		_ = conn.Close() // the user is gone
	}()
	x := v.open(t.Server, api.SshSessionKindTunnel, "", false)
	x.close = func() { _, _ = conn.Close(), ch.Close() }
	defer v.s.begin(x)()
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = io.Copy(tap{Writer: conn, x: x}, ch)
		_ = conn.(*net.TCPConn).CloseWrite()
	})
	wg.Go(func() {
		_, _ = io.Copy(tap{Writer: ch, x: x}, conn)
		_ = ch.CloseWrite()
	})
	wg.Wait()
}

// ---- shells, commands and files ----

type windowSize struct{ Columns, Rows, Width, Height uint32 }

type ptyRequest struct {
	Term                         string
	Columns, Rows, Width, Height uint32
	Modes                        string
}

// opening is what a client asks for before it starts something.
type opening struct {
	screen bool
	size   windowSize
	before []*ssh.Request // to repeat at the server
}

// reason leaves out details that are for the log only.
func reason(err error) string {
	var no *Refusal
	if errors.As(err, &no) {
		return no.Message
	} else if errors.Is(err, ErrNoAnswer) {
		return ErrNoAnswer.Error()
	}
	return err.Error()
}

func answer(r *ssh.Request, ok bool) {
	if r.WantReply {
		_ = r.Reply(ok, nil)
	}
}

// shell serves a channel for a shell, a command or file transfer.
func (v *visit) shell(nc ssh.NewChannel) {
	ch, requests, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	var o opening
	// A client that asks for nothing must not stay.
	late := time.AfterFunc(signInTime, func() { _ = ch.Close() })
	defer late.Stop()
	for r := range requests {
		switch r.Type {
		case "pty-req":
			var p ptyRequest
			if ssh.Unmarshal(r.Payload, &p) != nil || o.screen {
				answer(r, false)
				continue
			}
			o.screen, o.size = true, windowSize{p.Columns, p.Rows, p.Width, p.Height}
			o.before = append(o.before, r)
			answer(r, true)
		case "env":
			if len(o.before) < 100 {
				o.before = append(o.before, r)
			}
			answer(r, true)
		case "shell", "exec", "subsystem":
			late.Stop()
			kind, command := api.SshSessionKindShell, ""
			if r.Type != "shell" {
				var p struct{ Text string }
				if ssh.Unmarshal(r.Payload, &p) != nil || r.Type == "subsystem" && p.Text != "sftp" {
					answer(r, false)
					return
				}
				kind, command = api.SshSessionKindCommand, p.Text
				if r.Type == "subsystem" {
					kind, command = api.SshSessionKindFiles, ""
				}
			}
			answer(r, true)
			code := uint32(255)
			if err := v.serve(ch, requests, &o, r, kind, command); err == nil {
				return
			} else if !errors.Is(err, errLeft) {
				fmt.Fprintf(ch.Stderr(), "%s\r\n", sentence(reason(err)))
			} else {
				code = 0
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
			return
		default:
			// Agents and screens of the user are never passed on.
			answer(r, false)
		}
	}
}

// oneByOne leaves what the user types after the name of the server to the
// server, because a terminal takes all it can get.
type oneByOne struct{ io.Reader }

func (o oneByOne) Read(p []byte) (int, error) { return o.Reader.Read(p[:min(len(p), 1)]) }

var errLeft = errors.New("the user chose no server")

// hold follows the size of the window while the user thinks or waits, until done is
// called. gone is closed when the user leaves.
func (o *opening) hold(ch ssh.Channel, requests <-chan *ssh.Request) (gone <-chan struct{}, done func()) {
	stop, stopped, left := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case r, ok := <-requests:
				if !ok {
					_ = ch.Close()
					close(left)
					return
				}
				if r.Type == "window-change" {
					_ = ssh.Unmarshal(r.Payload, &o.size)
				}
				answer(r, false)
			}
		}
	}()
	return left, func() { close(stop); <-stopped }
}

// admit asks the control service for the way to a server, and waits while an
// administrator has to approve it.
func (v *visit) admit(ch ssh.Channel, requests <-chan *ssh.Request, o *opening, q Connect) (Target, error) {
	var t Target
	if err := v.s.control.Ask("/connect", q, &t); err != nil || t.Waiting == "" {
		return t, err
	}
	gone, done := o.hold(ch, requests)
	defer done()
	fmt.Fprintf(ch.Stderr(), "An administrator of the firewall has to approve this session. Waiting...\r\n")
	q.Request = t.Waiting
	for {
		select {
		case <-gone:
			return t, errLeft
		case <-time.After(askEvery):
		}
		t = Target{}
		if err := v.s.control.Ask("/connect", q, &t); errors.Is(err, ErrNoAnswer) {
			continue // it restarts, and then does not know the request any more
		} else if err != nil {
			return t, err
		} else if t.Waiting == "" {
			fmt.Fprintf(ch.Stderr(), "Approved.\r\n")
			return t, nil
		}
	}
}

// choose asks the user for a server.
func (v *visit) choose(ch ssh.Channel, requests <-chan *ssh.Request, o *opening) (string, error) {
	var list []Choice
	if err := v.s.control.Ask("/servers", Visitor{v.Ticket}, &list); err != nil {
		return "", err
	}
	if len(list) == 0 {
		return "", errors.New("there is no server for you here. Ask an administrator of the firewall")
	}
	if !o.screen {
		return "", fmt.Errorf("say which server you want, such as %s+%s@ in front of the address", v.User, list[0].Name)
	}
	_, done := o.hold(ch, requests)
	defer done()
	t := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{oneByOne{ch}, ch}, "Server: ")
	fmt.Fprintf(t, "Signed in to the firewall as %s. Choose a server by number or name, or type exit.\n\n", v.User)
	width := 0
	for _, c := range list {
		width = max(width, len(c.Name))
	}
	for i, c := range list {
		fmt.Fprintf(t, "  %2d  %-*s  %s\n", i+1, width, c.Name, c.Description)
	}
	fmt.Fprintln(t)
	for range 10 {
		line, err := t.ReadLine()
		if err != nil {
			return "", errLeft
		}
		line = strings.TrimSpace(line)
		if line == "exit" || line == "quit" {
			return "", errLeft
		}
		n, err := strconv.Atoi(line)
		for i, c := range list {
			if c.Name == line || err == nil && n == i+1 {
				return c.Name, nil
			}
		}
		if line != "" {
			fmt.Fprintf(t, "There is no server %s\n", strconv.Quote(line))
		}
	}
	return "", errLeft
}

// serve connects the channel to a server. An error means that nothing started.
func (v *visit) serve(ch ssh.Channel, requests <-chan *ssh.Request, o *opening, start *ssh.Request, kind api.SshSessionKind, command string) error {
	server := v.server
	if server == "" {
		var err error
		if server, err = v.choose(ch, requests, o); err != nil {
			return err
		}
	}
	t, err := v.admit(ch, requests, o, Connect{Ticket: v.Ticket, Server: server, Kind: kind, Command: command})
	if err != nil {
		return err
	}
	link, err := v.link(t)
	if err != nil {
		return err
	}
	up, upRequests, err := link.OpenChannel("session", nil)
	if err != nil {
		return fmt.Errorf("the server %s does not open a session", t.Server)
	}
	defer up.Close()
	record := t.Record && kind != api.SshSessionKindFiles
	x := v.open(t.Server, kind, command, record)
	x.Until = t.Until
	x.tell = ch.Stderr()
	x.close = func() { _, _ = up.Close(), ch.Close() }
	var out, in func([]byte) error
	var rec *recorder
	if record {
		if rec, err = newRecorder(v.s.recordings, x.Session, int(o.size.Columns), int(o.size.Rows), o.screen); err != nil {
			return errors.New("this session must be recorded, and that does not work now")
		}
		defer func() { _ = rec.close() }()
		out = func(p []byte) error { return rec.data("o", p) }
		if !o.screen {
			// Nothing shows what is typed, so it is recorded too. With a screen
			// it is not, because it can be a password.
			in = func(p []byte) error { return rec.data("i", p) }
		}
	}
	if kind == api.SshSessionKindFiles {
		files := newTransfers(x.Session)
		in, out = files.fromUser, files.fromServer
	}
	if rec != nil && o.screen {
		x.Screen, x.typed, x.note = true, tap{up, x, in}, rec.note
	}
	defer v.s.begin(x)()

	for _, r := range o.before {
		payload := r.Payload
		if r.Type == "pty-req" {
			var p ptyRequest
			_ = ssh.Unmarshal(payload, &p)
			p.Columns, p.Rows, p.Width, p.Height = o.size.Columns, o.size.Rows, o.size.Width, o.size.Height
			payload = ssh.Marshal(p)
		}
		_, _ = up.SendRequest(r.Type, false, payload)
	}
	if ok, err := up.SendRequest(start.Type, true, start.Payload); err != nil || !ok {
		return fmt.Errorf("the server %s refuses this", t.Server)
	}

	go func() {
		_, _ = io.Copy(tap{up, x, in}, ch)
		_ = up.CloseWrite()
	}()
	go func() {
		for r := range requests {
			ok := false
			switch r.Type {
			case "window-change":
				var w windowSize
				if ssh.Unmarshal(r.Payload, &w) == nil && rec != nil {
					_ = rec.resize(int(w.Columns), int(w.Rows))
				}
				ok, _ = up.SendRequest(r.Type, r.WantReply, r.Payload)
			case "signal", "break":
				ok, _ = up.SendRequest(r.Type, r.WantReply, r.Payload)
			}
			answer(r, ok)
		}
		_ = up.Close() // the user is gone
	}()
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = io.Copy(tap{ch, x, out}, up) })
	wg.Go(func() {
		out := out
		if kind == api.SshSessionKindFiles {
			out = nil // messages for the user, not SFTP
		}
		_, _ = io.Copy(tap{ch.Stderr(), x, out}, up.Stderr())
	})
	var exit *ssh.Request
	for r := range upRequests {
		if r.Type == "exit-status" || r.Type == "exit-signal" {
			exit = r
		}
		answer(r, false)
	}
	wg.Wait()
	_ = ch.CloseWrite()
	if exit != nil {
		_, _ = ch.SendRequest(exit.Type, false, exit.Payload)
	}
	return nil
}
