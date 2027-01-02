package decrypt

import "github.com/azrtydxb/Kuvryn-Guard/internal/ctmark"

// way returns the mark that sends the proxy's own connection out the way that
// policy routes chose for the client's, and gives it the same tag, or the one
// that the chosen policy sets. A connection that came in through a way out has
// only its answers marked.
func (s *Settings) way(m ctmark.Marks, chosen *Policy) uint32 {
	mark := m.Mark & s.TagMask
	if chosen != nil && chosen.Tag != 0 {
		mark = chosen.Tag
	}
	if m.Mark&s.WayBack == 0 {
		mark |= m.Mark & s.WayMask
	}
	return mark
}
