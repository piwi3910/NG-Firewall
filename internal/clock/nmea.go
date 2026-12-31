package clock

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// earliest is before this program was made. Old receivers count weeks in ten
// bits, and after 19 years they tell a date in the past.
var earliest = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// sentences collects what a receiver says, which is one line for each subject.
// See https://gpsd.gitlab.io/gpsd/NMEA.html
type sentences struct {
	time    time.Time // the second that the last position is for
	fix     bool
	used    *int
	inView  map[string]int // by satellite system
	problem error
}

// take reads one line. It returns whether the line is one of a receiver, and
// whether it told the time.
func (s *sentences) take(line string) (known, timed bool) {
	body, sum, ok := strings.Cut(strings.TrimSpace(line), "*")
	at := strings.LastIndexByte(body, '$')
	if !ok || at < 0 {
		return false, false
	}
	body = body[at+1:]
	want, err := hex.DecodeString(sum)
	if err != nil || len(want) != 1 {
		return false, false
	}
	var got byte
	for i := range len(body) {
		got ^= body[i]
	}
	f := strings.Split(body, ",")
	if got != want[0] || len(f[0]) != 5 {
		return false, false
	}
	switch kind := f[0][2:]; {
	case kind == "RMC" && len(f) > 9:
		s.fix = f[2] == "A"
		if !s.fix {
			return true, false
		}
		t, err := time.Parse("020106 150405", f[9]+" "+f[1]) // also takes parts of a second
		switch {
		case err != nil:
			s.problem = errors.New("the receiver tells a time that is not readable")
		case t.Before(earliest):
			s.problem = errors.New("the receiver tells a date in the past. It is too old, or its own battery is empty")
		default:
			s.time, s.problem = t, nil
			return true, true
		}
	case kind == "GGA" && len(f) > 7:
		if n, err := strconv.Atoi(f[7]); err == nil {
			s.used = &n
		}
	case kind == "GSV" && len(f) > 3:
		if n, err := strconv.Atoi(f[3]); err == nil {
			if s.inView == nil {
				s.inView = map[string]int{}
			}
			s.inView[f[0][:2]] = n
		}
	}
	return true, false
}

// view counts the satellites in view, or returns nil when that is not known.
func (s *sentences) view() *int {
	if s.inView == nil {
		return nil
	}
	n := 0
	for _, x := range s.inView {
		n += x
	}
	return &n
}
