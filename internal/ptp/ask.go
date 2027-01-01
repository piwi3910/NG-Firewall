package ptp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

// What ptp4l tells and takes as management messages, IEEE 1588-2019 chapter 15.
// The last ones are its own.
const (
	askCurrent    = 0x2001
	askParent     = 0x2002
	askProperties = 0x2003
	askPort       = 0x2004
	askServing    = 0xc001 // GRANDMASTER_SETTINGS_NP
	askCounts     = 0xc005 // PORT_STATS_NP
)

// Flags of the time that a server gives.
const (
	flagOffsetValid = 1 << 2 // the seconds between TAI and UTC are right
	flagTAI         = 1 << 3 // the time is TAI, and not UTC or any other
	flagTraceable   = 1<<4 | 1<<5
)

// States of a port.
const (
	portFaulty       = 2
	portMaster       = 6
	portUncalibrated = 8
	portSlave        = 9
)

// asker talks to one ptp4l.
type asker struct {
	c      *net.UnixConn
	path   string
	to     *net.UnixAddr
	domain byte
	seq    uint16
}

func newAsker(path, to string, domain int) (*asker, error) {
	_ = os.Remove(path)
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return nil, err
	}
	return &asker{c: c, path: path, to: &net.UnixAddr{Name: to, Net: "unixgram"}, domain: byte(domain)}, nil
}

func (a *asker) close() {
	a.c.Close()
	_ = os.Remove(a.path)
}

const (
	headLength = 34
	tlvAt      = headLength + 14 // after who is asked, and the action
	dataAt     = tlvAt + 6
)

// do sends a question, or a setting when there is data, and returns the answer.
func (a *asker) do(id uint16, data []byte) ([]byte, error) {
	a.seq++
	b := make([]byte, dataAt, dataAt+len(data))
	b[0], b[1], b[4] = 0x0d, 2, a.domain
	binary.BigEndian.PutUint16(b[2:], uint16(dataAt+len(data)))
	b[27], b[29] = 1, 1 // any sender but the one that is asked
	binary.BigEndian.PutUint16(b[30:], a.seq)
	b[32], b[33] = 4, 0x7f
	for n := range 10 {
		b[headLength+n] = 0xff // every port
	}
	if len(data) > 0 {
		b[headLength+12] = 1 // set
	}
	b[tlvAt+1] = 1
	binary.BigEndian.PutUint16(b[tlvAt+2:], uint16(2+len(data)))
	binary.BigEndian.PutUint16(b[tlvAt+4:], id)
	_ = a.c.SetDeadline(time.Now().Add(time.Second))
	if _, err := a.c.WriteToUnix(append(b, data...), a.to); err != nil {
		return nil, err
	}
	in := make([]byte, 1500)
	for {
		n, err := a.c.Read(in)
		if err != nil {
			return nil, err
		}
		// An answer that came late is about something else.
		if n < dataAt || binary.BigEndian.Uint16(in[30:]) != a.seq {
			continue
		}
		if binary.BigEndian.Uint16(in[tlvAt:]) != 1 || binary.BigEndian.Uint16(in[tlvAt+4:]) != id {
			return nil, fmt.Errorf("ptp4l refuses %#x", id)
		}
		return in[dataAt:n], nil
	}
}

// view is what ptp4l knows at one moment.
type view struct {
	port          byte
	offset, delay time.Duration
	steps         int
	server        string // the identity of the best clock
	class         int
	utcOffset     int
	flags         byte
	asked         uint64 // requests of clients
}

func (a *asker) view() (view, error) {
	var v view
	var errs []error
	get := func(id uint16, length int) []byte {
		b, err := a.do(id, nil)
		if err == nil && len(b) < length {
			err = errors.New("the answer of ptp4l is too short")
		}
		if err != nil {
			errs = append(errs, err)
			return make([]byte, length)
		}
		return b
	}
	b := get(askPort, 11)
	if len(errs) > 0 {
		return v, errs[0] // it does not run yet
	}
	v.port = b[10]
	b = get(askCurrent, 18)
	v.steps = int(binary.BigEndian.Uint16(b))
	v.offset, v.delay = interval(b[2:]), interval(b[10:])
	b = get(askParent, 32)
	v.class = int(b[19])
	v.server = fmt.Sprintf("%x.%x.%x", b[24:27], b[27:29], b[29:32])
	b = get(askProperties, 4)
	v.utcOffset, v.flags = int(int16(binary.BigEndian.Uint16(b))), b[2]
	b = get(askCounts, 10+16*8)
	// By kind of message. Requests for the delay are of kind 1 or, between neighbors, 2.
	v.asked = binary.LittleEndian.Uint64(b[10+8:]) + binary.LittleEndian.Uint64(b[10+16:])
	return v, errors.Join(errs...)
}

// interval reads a time in nanoseconds with 16 bits behind the point.
func interval(b []byte) time.Duration {
	return time.Duration(int64(binary.BigEndian.Uint64(b)) >> 16)
}

// serving is how good the time is that a server gives.
type serving struct {
	class, accuracy, flags, source byte
	utcOffset                      int
}

func (a *asker) serve(s serving) error {
	b := []byte{s.class, s.accuracy, 0xff, 0xff, 0, 0, s.flags, s.source}
	binary.BigEndian.PutUint16(b[4:], uint16(s.utcOffset))
	_, err := a.do(askServing, b)
	return err
}
