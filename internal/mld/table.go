package mld

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"
)

const (
	// every is the time between two questions to all receivers.
	every = 60 * time.Second
	// forget is how long a receiver counts that no longer answers.
	forget = 2*every + 15*time.Second
	// last is how long others have to object when one receiver leaves.
	last = 3 * time.Second
	// most is a limit for what receivers of one network can ask for.
	most = 500
)

// Types of messages.
const (
	query    = 130
	report1  = 131
	done1    = 132
	report2  = 143
	records  = 8 // where they start in a report
	recordAt = 20
)

// want is a group, from one sender or from any (the zero address).
type want struct{ group, source netip.Addr }

// table knows what the receivers behind each interface want.
type table map[int]map[want]time.Time

// passed reports whether a group may leave its network.
func passed(g netip.Addr) bool {
	b := g.As16()
	return g.Is6() && b[0] == 0xff && b[1]&0xf > 2
}

func (t table) add(iface int, w want, now time.Time) {
	if !passed(w.group) {
		return
	}
	if t[iface] == nil {
		t[iface] = map[want]time.Time{}
	}
	if _, ok := t[iface][w]; ok || len(t[iface]) < most {
		t[iface][w] = now.Add(forget)
	}
}

// leave shortens the time of a want, unless somebody asks for it again.
func (t table) leave(iface int, w want, now time.Time) bool {
	end, ok := t[iface][w]
	if ok && end.After(now.Add(last)) {
		t[iface][w] = now.Add(last)
	}
	return ok
}

// take reads a message of a receiver. It returns the groups that somebody left,
// so the others can be asked.
func (t table) take(iface int, b []byte, now time.Time) []netip.Addr {
	if len(b) < 8 {
		return nil
	}
	var left []netip.Addr
	leave := func(w want) {
		if t.leave(iface, w, now) && !slices.Contains(left, w.group) {
			left = append(left, w.group)
		}
	}
	switch b[0] {
	case report1, done1:
		if len(b) < 24 {
			return nil
		}
		w := want{group: netip.AddrFrom16([16]byte(b[8:24]))}
		if b[0] == done1 {
			leave(w)
		} else {
			t.add(iface, w, now)
		}
	case report2:
		n := int(binary.BigEndian.Uint16(b[6:]))
		b = b[records:]
		for ; n > 0 && len(b) >= recordAt; n-- {
			kind, sources := b[0], int(binary.BigEndian.Uint16(b[2:]))
			group := netip.AddrFrom16([16]byte(b[4:20]))
			end := recordAt + 16*sources
			if len(b) < end+4*int(b[1]) {
				break
			}
			var from []netip.Addr
			for k := range sources {
				from = append(from, netip.AddrFrom16([16]byte(b[recordAt+16*k:])))
			}
			b = b[end+4*int(b[1]):]
			switch kind {
			case 1, 3, 5: // these senders, now only these senders, also these senders
				for _, s := range from {
					t.add(iface, want{group, s}, now)
				}
				if kind == 3 {
					for w := range t[iface] {
						if w.group == group && !slices.Contains(from, w.source) {
							leave(w)
						}
					}
				}
			case 2, 4: // any sender. Those left out are passed on too
				t.add(iface, want{group: group}, now)
			case 6: // no longer these senders
				for _, s := range from {
					leave(want{group, s})
				}
			}
		}
	}
	return left
}

func (t table) expire(now time.Time) {
	for _, ws := range t {
		for w, end := range ws {
			if now.After(end) {
				delete(ws, w)
			}
		}
	}
}

// all lists what to ask the provider for. Any sender includes each sender.
func (t table) all() []want {
	var out []want
	for _, ws := range t {
		for w := range ws {
			if w.source.IsValid() && t.anySender(w.group) || slices.Contains(out, w) {
				continue
			}
			out = append(out, w)
		}
	}
	return out
}

func (t table) anySender(g netip.Addr) bool {
	for _, ws := range t {
		if _, ok := ws[want{group: g}]; ok {
			return true
		}
	}
	return false
}

// to lists the interfaces where somebody wants packets from source to group.
func (t table) to(group, source netip.Addr) []int {
	var out []int
	for iface, ws := range t {
		_, one := ws[want{group, source}]
		if _, anyone := ws[want{group: group}]; one || anyone {
			out = append(out, iface)
		}
	}
	slices.Sort(out)
	return out
}

// question asks all receivers, or those of one group.
func question(group netip.Addr) []byte {
	b := make([]byte, 28)
	b[0] = query
	wait := 10 * time.Second
	if group.IsValid() {
		wait = time.Second
		g := group.As16()
		copy(b[8:], g[:])
	}
	binary.BigEndian.PutUint16(b[4:], uint16(wait.Milliseconds()))
	b[24] = 2 // robustness
	b[25] = byte(every / time.Second)
	return b // the kernel fills in the checksum
}
