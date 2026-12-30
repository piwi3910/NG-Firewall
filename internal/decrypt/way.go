package decrypt

import "github.com/piwi3910/NG-Firewall/internal/ctmark"

// way returns the mark that sends the proxy's own connection out the way that
// policy routes chose for the client's. A connection that came in through a way
// out has only its answers marked.
func (s *Settings) way(m ctmark.Marks) uint32 {
	if m.Mark&s.WayBack != 0 {
		return 0
	}
	return m.Mark & s.WayMask
}
