package clock

import (
	"encoding/binary"
	"math"
	"net"
	"time"
)

// sample says that the clock of this machine showed at when the right time was
// at plus ahead. This is struct sock_sample in refclock_sock.c of chrony.
func sample(at time.Time, ahead time.Duration) []byte {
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

// send gives chrony a sample. It listens on a new socket after each start, and
// while it does not run, nobody needs the sample.
func send(socket string, at time.Time, ahead time.Duration) {
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = c.Write(sample(at, ahead))
}
