package feeds

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
)

// Lookup finds the country of an address. It takes a few megabytes.
type Lookup struct {
	from4 []uint32
	from6 []uint64 // the first half, because no country is smaller
	in4   [][2]byte
	in6   [][2]byte
}

func high(a netip.Addr) uint64 {
	b := a.As16()
	return binary.BigEndian.Uint64(b[:])
}

func low4(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

// ReadLookup reads the whole file. Its lines are in order and leave out nothing.
func ReadLookup(r io.Reader) (*Lookup, error) {
	lr := &io.LimitedReader{R: r, N: maxCountryText + 1}
	sc := bufio.NewScanner(lr)
	l := &Lookup{}
	rows := 0
	for sc.Scan() {
		w := strings.Split(strings.ReplaceAll(sc.Text(), `"`, ""), ",")
		if len(w) != 3 || len(w[2]) != 2 {
			return nil, errors.New("the file is not the list of countries")
		}
		a, err := netip.ParseAddr(w[0])
		if err != nil {
			return nil, err
		}
		rows++
		c := [2]byte{w[2][0], w[2][1]}
		if a.Is4() {
			if n := len(l.in4); n == 0 || l.in4[n-1] != c {
				l.from4, l.in4 = append(l.from4, low4(a)), append(l.in4, c)
			}
		} else if n := len(l.in6); n == 0 || l.in6[n-1] != c {
			l.from6, l.in6 = append(l.from6, high(a)), append(l.in6, c)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if rows < leastCountryRows || !slices.IsSorted(l.from4) || !slices.IsSorted(l.from6) {
		return nil, errors.New("the file is not the whole list of countries")
	}
	l.from4, l.in4, l.from6, l.in6 = slices.Clip(l.from4), slices.Clip(l.in4), slices.Clip(l.from6), slices.Clip(l.in6)
	return l, nil
}

// Country returns two letters, or nothing for an address without a country.
func (l *Lookup) Country(a netip.Addr) string {
	a = a.Unmap()
	if l == nil || !a.IsValid() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return ""
	}
	var c [2]byte
	if a.Is4() {
		i, found := slices.BinarySearch(l.from4, low4(a))
		if !found {
			i--
		}
		if i < 0 {
			return ""
		}
		c = l.in4[i]
	} else {
		if !global6.Contains(a) {
			return ""
		}
		// Of several with the same first half, the last one counts.
		i, _ := slices.BinarySearch(l.from6, high(a)+1)
		if i == 0 {
			return ""
		}
		c = l.in6[i-1]
	}
	if c == [2]byte{'Z', 'Z'} {
		return ""
	}
	return string(c[:])
}
