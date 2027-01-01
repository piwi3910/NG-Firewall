// Package refclock compares clocks with the one of this machine, and tells chrony
// the result.
package refclock

import (
	"encoding/binary"
	"errors"
	"math"
	"net"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Sample says that the clock of this machine showed at when the right time was
// at plus ahead. This is struct sock_sample in refclock_sock.c of chrony.
func Sample(at time.Time, ahead time.Duration) []byte {
	b := make([]byte, 0, 40)
	b = binary.NativeEndian.AppendUint64(b, uint64(at.Unix()))
	b = binary.NativeEndian.AppendUint64(b, uint64(at.Nanosecond()/1000))
	// The time above has only microseconds.
	ahead -= time.Duration(at.Nanosecond() % 1000)
	b = binary.NativeEndian.AppendUint64(b, math.Float64bits(ahead.Seconds()))
	b = binary.NativeEndian.AppendUint32(b, 0) // a whole time, not only a pulse
	b = binary.NativeEndian.AppendUint32(b, 0) // no leap second is known
	b = binary.NativeEndian.AppendUint32(b, 0)
	return binary.NativeEndian.AppendUint32(b, 0x534f434b)
}

// Send gives chrony a sample. It listens on a new socket after each start, and
// while it does not run, nobody needs the sample.
func Send(socket string, at time.Time, ahead time.Duration) {
	Pass(socket, Sample(at, ahead))
}

// Pass gives chrony a sample that is ready.
func Pass(socket string, sample []byte) {
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = c.Write(sample)
}

// clockTime is struct ptp_clock_time in linux/ptp_clock.h.
type clockTime struct {
	sec  int64
	nsec uint32
	_    uint32
}

func (t clockTime) time() time.Time { return time.Unix(t.sec, int64(t.nsec)) }

// Compare reads the clock device d between two looks at the clock of this
// machine. The shortest of some tries is the least disturbed.
func Compare(d *os.File) (at time.Time, ahead time.Duration, err error) {
	// The driver looks right before and after it reads the card, which leaves out the
	// way to it.
	const tries, offsetExtended = 10, 0xc4c03d09 // PTP_SYS_OFFSET_EXTENDED
	x := struct {
		tries uint32
		_     [3]uint32
		looks [25][3]clockTime
	}{tries: tries}
	best := time.Hour
	use := func(before, clock, after time.Time) {
		if d := after.Sub(before); d >= 0 && d < best {
			best, at = d, before.Add(d/2)
			ahead = clock.Sub(at)
		}
	}
	if _, _, no := unix.Syscall(unix.SYS_IOCTL, d.Fd(), offsetExtended, uintptr(unsafe.Pointer(&x))); no == 0 {
		for _, l := range x.looks[:tries] {
			use(l[0].time(), l[1].time(), l[2].time())
		}
		return at, ahead, nil
	}
	id := int32(^int(d.Fd())<<3 | 3) // FD_TO_CLOCKID in linux/posix-timers.h
	for range tries {
		var a, x, b unix.Timespec
		if err := errors.Join(unix.ClockGettime(unix.CLOCK_REALTIME, &a), unix.ClockGettime(id, &x), unix.ClockGettime(unix.CLOCK_REALTIME, &b)); err != nil {
			return at, 0, err
		}
		use(time.Unix(a.Unix()), time.Unix(x.Unix()), time.Unix(b.Unix()))
	}
	return at, ahead, nil
}
