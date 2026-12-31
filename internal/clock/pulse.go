package clock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The kernel notes the time of each edge of a signal. See linux/pps.h.
type ppsTime struct {
	sec   int64
	nsec  int32
	flags uint32
}

type ppsData struct {
	assertSeq, clearSeq uint32
	assert, clear       ppsTime
	mode                int32
	_                   int32
	timeout             ppsTime
}

const (
	ppsFetch = 0xc00870a4 // PPS_FETCH
	ldiscPps = 18         // N_PPS, for a pulse on the line that once was for the carrier
)

func (t ppsTime) time() time.Time { return time.Unix(t.sec, int64(t.nsec)) }

// edges finds the edge that marks the second. The signal goes back shortly
// after, whichever way round the cable has it.
type edges struct {
	assert, clear time.Time
	last          time.Time
}

// next takes the newest edges and returns the start of a second, if there is a
// new one that came one second after the one before.
func (e *edges) next(assert, clear time.Time) (time.Time, bool) {
	e.assert, e.clear = assert, clear
	at := assert
	// Without a second edge only the first is noted.
	if !clear.IsZero() && clear.Unix() != 0 {
		up := clear.Sub(assert) // how long the signal was up, or minus how long it was down
		if up > 500*time.Millisecond || up < 0 && up > -500*time.Millisecond {
			at = clear
		}
	}
	gap := at.Sub(e.last)
	if gap <= 0 {
		return at, false
	}
	e.last = at
	return at, (gap - time.Second).Abs() < 10*time.Millisecond
}

// pulses calls f with the start of each second that a pulse device marks.
func pulses(ctx context.Context, path string, f func(time.Time)) error {
	d, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	var e edges
	for quiet := 0; ; {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		x := ppsData{timeout: ppsTime{sec: 2}}
		_, _, no := unix.Syscall(unix.SYS_IOCTL, d.Fd(), ppsFetch, uintptr(unsafe.Pointer(&x)))
		switch {
		case no == unix.EINTR:
			continue
		case no == unix.ETIMEDOUT:
			if quiet++; quiet == 3 {
				return errors.New("no pulse comes in")
			}
			continue
		case no != 0:
			return no
		}
		if at, ok := e.next(x.assert.time(), x.clear.time()); ok {
			quiet = 0
			f(at)
		}
	}
}

// serialPulse asks the kernel to note pulses on the cable of an open port, and
// returns the device where they come in.
func (m *Manager) serialPulse(ctx context.Context, d *os.File, path string) (string, error) {
	name := filepath.Base(path)
	if !strings.HasPrefix(name, "tty") || strings.HasPrefix(name, "ttyACM") {
		return "", errors.New("the port cannot tell pulses")
	}
	attach := func() error {
		var err error
		c, e := d.SyscallConn()
		if e == nil {
			e = c.Control(func(fd uintptr) { err = unix.IoctlSetPointerInt(int(fd), unix.TIOCSETD, ldiscPps) })
		}
		return errors.Join(e, err)
	}
	if attach() != nil {
		// Programs may not load this part of the kernel by using it.
		if err := m.module(ctx, "pps_ldisc"); err != nil {
			return "", err
		}
		if err := attach(); err != nil {
			return "", err
		}
	}
	found, _ := filepath.Glob(filepath.Join(m.sys, "class/pps/pps*"))
	for _, p := range found {
		if b, _ := os.ReadFile(p + "/path"); strings.TrimSpace(string(b)) == path {
			return "/dev/" + filepath.Base(p), nil
		}
	}
	return "", fmt.Errorf("no pulse device for %s", path)
}
