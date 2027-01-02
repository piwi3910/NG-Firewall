package bastion

import (
	"encoding/binary"
	"log/slog"
	"strings"
	"sync"
)

const (
	// longest is how much of a message of SFTP is looked at. Names are at its start.
	longest = 16 << 10
	// maxAsked limits the questions without an answer that are remembered.
	maxAsked = 1000
)

// Messages of SFTP version 3, which all servers speak.
const (
	sftpOpen     = 3
	sftpRemove   = 13
	sftpMkdir    = 14
	sftpRmdir    = 15
	sftpRename   = 18
	sftpSymlink  = 20
	sftpStatus   = 101
	sftpHandle   = 102
	sftpExtended = 200
)

// transfers reads along with SFTP and writes to the log which files are copied or
// changed. It never changes or delays anything.
type transfers struct {
	tell func(what, name string, ok bool)

	mu       sync.Mutex
	asked    map[uint32][2]string // what and name by the number of the question
	up, down packets
}

func newTransfers(s Session) *transfers {
	t := &transfers{asked: map[uint32][2]string{}, tell: func(what, name string, ok bool) {
		slog.Info("file transfer", "user", s.User, "server", s.Server, "address", s.Address, "session", s.Id, "action", what, "file", name, "ok", ok)
	}}
	t.up.each, t.down.each = t.question, t.answer
	return t
}

// fromUser and fromServer take what passes. Each is called by one goroutine.
func (t *transfers) fromUser(p []byte) error   { t.up.add(p); return nil }
func (t *transfers) fromServer(p []byte) error { t.down.add(p); return nil }

// packets cuts a stream into messages.
type packets struct {
	each func(kind byte, id uint32, rest []byte)
	head []byte // the length, and then the start of the message
	left int    // bytes of the message that are still to come
	in   bool   // in a message
}

func (s *packets) add(p []byte) {
	for len(p) > 0 {
		if !s.in {
			n := min(4-len(s.head), len(p))
			s.head, p = append(s.head, p[:n]...), p[n:]
			if len(s.head) < 4 {
				return
			}
			s.left, s.in, s.head = int(binary.BigEndian.Uint32(s.head)), true, s.head[:0]
		}
		n := min(s.left, len(p))
		if keep := min(n, longest-len(s.head)); keep > 0 && (len(s.head) == 0 || named(s.head[0])) {
			s.head = append(s.head, p[:keep]...)
		}
		s.left, p = s.left-n, p[n:]
		if s.left == 0 {
			if len(s.head) >= 5 {
				s.each(s.head[0], binary.BigEndian.Uint32(s.head[1:]), s.head[5:])
			}
			s.in, s.head = false, s.head[:0]
		}
	}
}

// named says whether a message is worth keeping. Most have contents of files.
func named(kind byte) bool {
	switch kind {
	case sftpOpen, sftpRemove, sftpMkdir, sftpRmdir, sftpRename, sftpSymlink, sftpStatus, sftpHandle, sftpExtended:
		return true
	}
	return false
}

// text takes a string from the start of b.
func text(b []byte) (string, []byte) {
	if len(b) < 4 {
		return "", nil
	}
	n := min(int(binary.BigEndian.Uint32(b)), len(b)-4)
	return Clean(string(b[4 : 4+n])), b[4+n:]
}

func (t *transfers) question(kind byte, id uint32, rest []byte) {
	what := ""
	name, rest := text(rest)
	switch kind {
	case sftpOpen:
		what = "download"
		if len(rest) >= 4 && binary.BigEndian.Uint32(rest)&2 != 0 { // to write
			what = "upload"
		}
	case sftpRemove, sftpRmdir:
		what = "delete"
	case sftpMkdir:
		what = "create directory"
	case sftpExtended:
		switch ext, _, _ := strings.Cut(name, "@"); ext {
		case "posix-rename":
			what = "rename"
		case "hardlink":
			what = "link"
		default:
			return
		}
		name, rest = text(rest)
		to, _ := text(rest)
		name += " to " + to
	case sftpRename, sftpSymlink:
		what = "rename"
		if kind == sftpSymlink {
			what = "link"
		}
		to, _ := text(rest)
		name += " to " + to
	default:
		return
	}
	t.mu.Lock()
	full := len(t.asked) >= maxAsked
	if !full {
		t.asked[id] = [2]string{what, name}
	}
	t.mu.Unlock()
	if full { // nobody waits for so many answers
		t.tell(what, name, false)
	}
}

func (t *transfers) answer(kind byte, id uint32, rest []byte) {
	t.mu.Lock()
	q, ok := t.asked[id]
	delete(t.asked, id)
	t.mu.Unlock()
	if ok {
		t.tell(q[0], q[1], kind == sftpHandle || kind == sftpStatus && len(rest) >= 4 && binary.BigEndian.Uint32(rest) == 0)
	}
}
