package bastion

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	// Extension is the end of the name of a recording.
	Extension = ".cast"
	// minFree is the disk space that recordings leave to others.
	minFree = 512 << 20
	// maxHidden limits recordings of commands without a screen, which can
	// carry whole files.
	maxHidden = 1 << 20
)

// Header is the first line of a recording. It is an asciicast of version 2
// with a part of our own.
type Header struct {
	Version   int     `json:"version"`
	Width     int     `json:"width"`
	Height    int     `json:"height"`
	Timestamp int64   `json:"timestamp"`
	Command   string  `json:"command,omitempty"`
	Title     string  `json:"title"`
	Session   Session `json:"ngfw"`
}

// recorder writes what appears on a screen to a file.
type recorder struct {
	mu      sync.Mutex
	file    *os.File
	start   time.Time
	checked int // bytes since the disk was looked at
	left    int // bytes to record, or -1 for all
	rest    map[string][]byte
}

func free(dir string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return err
	}
	if st.Bavail*uint64(st.Bsize) < minFree {
		return errors.New("the disk is full")
	}
	return nil
}

// newRecorder starts a recording in dir. screen is false for a command that
// runs without one.
func newRecorder(dir string, s Session, width, height int, screen bool) (*recorder, error) {
	if err := free(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, s.Id+Extension), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	r := &recorder{file: f, start: s.Started, left: -1, rest: map[string][]byte{}}
	if !screen {
		r.left = maxHidden
	}
	h := Header{Version: 2, Width: width, Height: height, Timestamp: s.Started.Unix(), Title: s.User + " on " + s.Server, Session: s}
	if s.Command != nil {
		h.Command = *s.Command
	}
	b, err := json.Marshal(h)
	if err == nil {
		_, err = f.Write(append(b, '\n'))
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return r, nil
}

func (r *recorder) line(kind, text string) error {
	b, err := json.Marshal([]any{float64(time.Since(r.start).Microseconds()) / 1e6, kind, text})
	if err != nil {
		return err
	}
	if r.checked += len(b); r.checked > 1<<20 {
		r.checked = 0
		if err := free(filepath.Dir(r.file.Name())); err != nil {
			return err
		}
	}
	_, err = r.file.Write(append(b, '\n'))
	return err
}

// data records output "o" or input "i". A character that is cut in two waits
// for its other half.
func (r *recorder) data(kind string, p []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.left == 0 {
		return nil
	}
	if r.left > 0 {
		if len(p) >= r.left {
			p = p[:r.left]
		}
		r.left -= len(p)
	}
	b := append(r.rest[kind], p...)
	cut := len(b)
	for i := 1; i < utf8.UTFMax && i <= len(b); i++ {
		if c := b[len(b)-i]; utf8.RuneStart(c) {
			if !utf8.FullRune(b[len(b)-i:]) {
				cut -= i
			}
			break
		}
	}
	r.rest[kind] = append([]byte(nil), b[cut:]...)
	text := strings.ToValidUTF8(string(b[:cut]), "\uFFFD")
	if r.left == 0 {
		text += "\r\n[the rest is not recorded]\r\n"
	}
	if text == "" {
		return nil
	}
	return r.line(kind, text)
}

func (r *recorder) resize(width, height int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.line("r", fmt.Sprintf("%dx%d", width, height))
}

// note marks a moment, which players show on their time line.
func (r *recorder) note(text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_ = r.line("m", text)
}

func (r *recorder) close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.file.Close()
}
