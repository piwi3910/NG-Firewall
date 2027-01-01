package ptp

import (
	"encoding/json"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Clock is how right the clock of the firewall is.
type Clock struct {
	// Source is what it follows: a receiver of its own, a server, or nothing.
	Source   Source    `json:"source"`
	Accuracy float64   `json:"accuracy"` // the most it can be wrong, in seconds
	At       time.Time `json:"at"`
}

// Source is a kind of source of the time.
type Source string

// Kinds of sources. The empty one is none.
const (
	Receiver Source = "receiver"
	Ptp      Source = "ptp"
	Other    Source = "other"
)

// Tell lets the service know how right the clock is, if it runs.
func Tell(c Clock) {
	if _, err := os.Stat(RunDir); err != nil {
		return
	}
	b, _ := json.Marshal(c)
	_ = replace(ClockFile, b)
}

// told returns what Tell said. What is old does not count.
func told() Clock {
	var c Clock
	b, err := os.ReadFile(ClockFile)
	if err != nil || json.Unmarshal(b, &c) != nil || time.Since(c.At).Abs() > time.Minute {
		return Clock{}
	}
	return c
}

func replace(path string, b []byte) error {
	if err := os.WriteFile(path+".new", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// taiOffset is how many seconds TAI is ahead of UTC. chrony tells the kernel from its
// list of leap seconds.
func taiOffset() int {
	var t unix.Timex
	if _, err := unix.Adjtimex(&t); err == nil && t.Tai > 0 {
		return int(t.Tai)
	}
	return 37 // since 2017
}

// limits belong to the values 0x20 to 0x30 of clockAccuracy, in seconds.
var limits = []float64{25e-9, 100e-9, 250e-9, 1e-6, 2.5e-6, 10e-6, 25e-6, 100e-6, 250e-6, 1e-3, 2.5e-3, 10e-3, 25e-3, 100e-3, 250e-3, 1, 10}

// quality is what a server says about its time. Clients follow the best one.
func quality(c Clock, tai int, hardware bool) serving {
	// 248 is the class of any clock that is not led by a reference. 0xa0 is the clock
	// of the machine itself.
	s := serving{class: 248, accuracy: 0xfe, source: 0xa0, utcOffset: tai}
	if hardware {
		s.flags = flagTAI // stamps of the kernel are in UTC
	}
	if c.Source == "" {
		return s
	}
	s.flags |= flagTraceable | flagOffsetValid
	s.accuracy = 0x31
	for n, l := range limits {
		if c.Accuracy <= l {
			s.accuracy = byte(0x20 + n)
			break
		}
	}
	switch c.Source {
	case Receiver:
		s.class, s.source = 6, 0x20
	case Ptp:
		s.source = 0x40
	default:
		s.source = 0x50
	}
	return s
}
