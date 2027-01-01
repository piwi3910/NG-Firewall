package ctmark

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"golang.org/x/sys/unix"
)

const (
	ctNew      = 1 << 8 // without the flag to create, it changes what exists
	ctMarkMask = 21
)

// Change is a new value for some bits in the mark of a connection.
type Change struct {
	Protocol uint8
	From, To netip.AddrPort // as the sender wrote them
	Mark     uint32
	Mask     uint32 // the bits to change
	Zone     uint16 // of the direction from the sender
}

func (c Change) message() []byte {
	b := ask(ctOriginal, c.Protocol, c.From, c.To, c.Zone)
	binary.NativeEndian.PutUint16(b[4:], ctNew)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	b = append(b, attribute(ctMark, binary.BigEndian.AppendUint32(nil, c.Mark))...)
	b = append(b, attribute(ctMarkMask, binary.BigEndian.AppendUint32(nil, c.Mask))...)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	return b
}

// Set changes the marks of connections. Those that ended meanwhile don't matter.
func Set(changes []Change) error {
	if len(changes) == 0 {
		return nil
	}
	fd, err := open()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var errs error
	for _, c := range changes {
		b, err := exchange(fd, c.message())
		if err == nil {
			_, err = readMarks(b)
		}
		if err != nil && !errors.Is(err, unix.Errno(0)) && !errors.Is(err, unix.ENOENT) {
			errs = err
		}
		if errors.Is(err, unix.EAGAIN) {
			break // the kernel does not answer
		}
	}
	return errs
}
