package clock

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ptp"
	"github.com/azrtydxb/Kuvryn-Guard/internal/refclock"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const (
	// silent is how long a receiver may say nothing before it counts as failed.
	silent = 5 * time.Second
	// pause parts what a receiver says about one second from the next.
	pause = 100 * time.Millisecond
	retry = 5 * time.Second
)

// The usual speeds of serial receivers. On USB the speed often does not matter.
var speeds = []uint32{unix.B9600, unix.B115200, unix.B38400, unix.B4800, unix.B57600, unix.B19200}

// source reads one device and passes on what it tells.
type source struct {
	m   *Manager
	def render.TimeClock

	mu     sync.Mutex
	status api.TimeReceiver
	last   time.Time // when it last told the time
	pulse  time.Time // the last start of a second
	bad    bool      // an event said that it fails
}

func (s *source) set(f func(st *api.TimeReceiver)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.status)
}

// view describes the device now.
func (s *source) view() api.TimeReceiver {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.Working = !s.last.IsZero() && time.Since(s.last) < silent
	if s.def.PulseID != "" {
		st.Pulse = model.Ptr(!s.pulse.IsZero() && time.Since(s.pulse) < silent)
	}
	return st
}

// told notes that the device gave a time.
func (s *source) told(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last, s.status.Time, s.status.Error = time.Now(), &t, nil
}

func (s *source) run(ctx context.Context) {
	var read func(context.Context) error
	switch s.def.Source.Type {
	case api.TimeSourceTypeGps:
		read = s.receiver
		if d := model.Str(s.def.Source.PulseDevice); d != "" {
			go s.again(ctx, func(ctx context.Context) error { return pulses(ctx, d, s.mark) }, false)
		}
	case api.TimeSourceTypePulse:
		read = s.seconds
	case api.TimeSourceTypePtp:
		read = s.network
	default:
		read = s.hardware
	}
	s.again(ctx, read, true)
}

// again reads until ctx ends. Devices can be unplugged and come back.
func (s *source) again(ctx context.Context, read func(context.Context) error, main bool) {
	for {
		err := read(ctx)
		if ctx.Err() != nil {
			return
		}
		if main && err != nil {
			s.set(func(st *api.TimeReceiver) {
				if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.EIO) || errors.Is(err, unix.ENXIO) || errors.Is(err, unix.ENODEV) {
					*st = api.TimeReceiver{Name: st.Name, Device: st.Device}
					err = errors.New("the device is not connected")
				}
				st.Error = model.Ptr(err.Error())
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(retry):
		}
	}
}

func (s *source) mark(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pulse = at
}

// seconds passes on a pulse without a time. The clock of this machine says which
// second it is, so it must follow another source first.
func (s *source) seconds(ctx context.Context) error {
	return pulses(ctx, *s.def.Source.Device, func(at time.Time) {
		s.mark(at)
		s.set(func(st *api.TimeReceiver) { st.Connected = true })
		if !s.m.follows() {
			s.set(func(st *api.TimeReceiver) { st.Error = model.Ptr("waits until another source tells the time") })
			return
		}
		right := at.Round(time.Second)
		s.told(right)
		refclock.Send(s.def.PulseSocket, at, right.Sub(at))
	})
}

// receiver reads a satellite receiver.
func (s *source) receiver(ctx context.Context) error {
	path := *s.def.Source.Device
	d, err := os.OpenFile(path, os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	stop := context.AfterFunc(ctx, func() { _ = d.SetReadDeadline(time.Now()) })
	defer stop()
	s.set(func(st *api.TimeReceiver) { st.Connected = true })
	if model.Str(s.def.Source.PulseDevice) == "" {
		if real, err := filepath.EvalSymlinks(path); err == nil {
			if p, err := s.m.serialPulse(ctx, d, real); err == nil {
				inner, end := context.WithCancel(ctx)
				defer end()
				go s.again(inner, func(ctx context.Context) error { return pulses(ctx, p, s.mark) }, false)
			}
		}
	}
	first := s.m.lastSpeed(path)
	for n := range speeds {
		at := (first + n) % len(speeds)
		if err := setSpeed(d, speeds[at]); errors.Is(err, unix.EIO) {
			return err // unplugged just now
		} else if err != nil {
			return errors.New("the device is not a serial port")
		}
		understood, err := s.listen(ctx, d)
		if err != nil {
			return err
		}
		if understood {
			s.m.keepSpeed(path, at)
			return errors.New("the receiver went silent")
		}
	}
	return errors.New("nothing on this port speaks like a receiver (NMEA)")
}

// listen reads until the port says nothing useful any more. It returns whether
// it ever did.
func (s *source) listen(ctx context.Context, d *os.File) (understood bool, err error) {
	var said sentences
	var line []byte
	buf := make([]byte, 1024)
	start, before, useful, given := time.Time{}, time.Time{}, time.Now(), time.Time{}
	for {
		if ctx.Err() != nil {
			return understood, ctx.Err()
		}
		if time.Since(useful) > silent {
			return understood, nil
		}
		_ = d.SetReadDeadline(time.Now().Add(time.Second))
		n, err := d.Read(buf)
		now := time.Now().Round(0) // the clock on the wall, which chrony corrects
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if errors.Is(err, io.EOF) {
			// The port of an unplugged device ends like a file, unless a read
			// was already waiting. That one fails with EIO.
			err = unix.EIO
		}
		if err != nil {
			return understood, err
		}
		if now.Sub(before).Abs() > pause {
			start = now
		}
		before = now
		line = append(line, buf[:n]...)
		for {
			l, rest, ok := bytes.Cut(line, []byte("\n"))
			if !ok {
				break
			}
			line = rest
			known, timed := said.take(string(l))
			if !known {
				continue
			}
			understood, useful = true, time.Now()
			s.set(func(st *api.TimeReceiver) {
				st.Satellites, st.InView = said.used, said.view()
				switch {
				case said.problem != nil:
					st.Error = model.Ptr(said.problem.Error())
				case !said.fix:
					st.Error = model.Ptr("the receiver does not see enough satellites yet. It needs a view of the sky, and minutes after it was off")
				}
			})
			if timed && !said.time.Equal(given) {
				given = said.time
				s.deliver(said.time, start, now)
			}
		}
		if len(line) > 512 {
			line = nil // not text at this speed
		}
	}
}

// deliver passes on that the receiver told the time t in a message that began at
// start and is complete now.
func (s *source) deliver(t, start, now time.Time) {
	if now.Sub(start) > time.Second || now.Before(start) {
		start = now // it never pauses
	}
	s.told(t)
	refclock.Send(s.def.Socket, start, t.Add(time.Duration(model.Int(s.def.Source.OffsetMs))*time.Millisecond).Sub(start))
	s.mu.Lock()
	pulse := s.pulse
	s.mu.Unlock()
	// The message is about the second that the last pulse began.
	if d := start.Sub(pulse); d > 0 && d < 950*time.Millisecond && t.Nanosecond() == 0 {
		refclock.Send(s.def.PulseSocket, pulse, t.Sub(pulse))
	}
}

func setSpeed(d *os.File, speed uint32) error {
	c, err := d.SyscallConn()
	if err != nil {
		return err
	}
	var set error
	err = c.Control(func(fd uintptr) {
		t, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
		if err != nil {
			set = err
			return
		}
		// Plain bytes, eight bits, and no signal of the cable is needed.
		t.Iflag, t.Oflag, t.Lflag = 0, 0, 0
		t.Cflag = unix.CS8 | unix.CREAD | unix.CLOCAL | speed
		t.Cc[unix.VMIN], t.Cc[unix.VTIME] = 1, 0
		set = unix.IoctlSetTermios(int(fd), unix.TCSETS, t)
		_ = unix.IoctlSetInt(int(fd), unix.TCFLSH, unix.TCIFLUSH)
	})
	return errors.Join(err, set)
}

// network looks at how the service for PTP does, which gives chrony the time itself.
func (s *source) network(ctx context.Context) error {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		list := ptp.Status()
		i := slices.IndexFunc(list, func(p api.PtpPort) bool { return model.Str(p.Source) == s.def.Source.Name })
		switch {
		case i < 0:
			s.set(func(st *api.TimeReceiver) { st.Error = model.Ptr("the PTP service does not run") })
		case list[i].State == api.PtpPortStateFollowing:
			s.set(func(st *api.TimeReceiver) { st.Connected = true })
			s.told(time.Now())
		case list[i].Error != nil:
			s.set(func(st *api.TimeReceiver) { st.Error = list[i].Error })
		default:
			s.set(func(st *api.TimeReceiver) { st.Error = model.Ptr("no PTP server was found") })
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// hardware compares a clock device with the clock of this machine.
func (s *source) hardware(ctx context.Context) error {
	d, err := os.Open(*s.def.Source.Device)
	if err != nil {
		return err
	}
	defer d.Close()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		at, ahead, err := refclock.Compare(d)
		if err != nil {
			return errors.New("the device is not a clock")
		}
		s.set(func(st *api.TimeReceiver) { st.Connected = true })
		ahead += time.Duration(model.Int(s.def.Source.OffsetMs)) * time.Millisecond
		if right := at.Add(ahead); right.Before(earliest) {
			s.set(func(st *api.TimeReceiver) {
				st.Error = model.Ptr("nothing keeps this clock right. It tells a date in the past")
			})
		} else {
			s.told(right)
			refclock.Send(s.def.Socket, at, ahead)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}
