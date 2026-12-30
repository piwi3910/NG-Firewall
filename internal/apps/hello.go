package apps

import "encoding/binary"

// Hello is what a TLS client tells before anything is encrypted.
type Hello struct {
	ServerName string
	ALPN       []string
}

// HelloState says how far reading a ClientHello came.
type HelloState int

const (
	// HelloBad is not a ClientHello.
	HelloBad HelloState = iota
	// HelloPartial needs more data.
	HelloPartial
	// HelloFound is complete.
	HelloFound
)

// ParseClientHello reads the start of a TLS connection as the client sent it.
func ParseClientHello(b []byte) (Hello, HelloState) {
	var message []byte
	for len(b) > 0 {
		if b[0] != 0x16 || len(b) > 1 && b[1] != 3 {
			return Hello{}, HelloBad
		}
		if len(b) < 5 {
			break
		}
		n := int(binary.BigEndian.Uint16(b[3:]))
		if n == 0 || n > 1<<14 {
			return Hello{}, HelloBad
		}
		message = append(message, b[5:min(5+n, len(b))]...)
		if h, s := ParseClientHelloMessage(message); s != HelloPartial {
			return h, s
		}
		b = b[min(5+n, len(b)):]
	}
	return Hello{}, HelloPartial
}

// reader takes fields from the front of a message.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if n > len(r.b) {
		r.bad, r.b = true, nil
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

// field takes a field with a length of size bytes in front.
func (r *reader) field(size int) *reader {
	n := 0
	for _, x := range r.take(size) {
		n = n<<8 | int(x)
	}
	out := &reader{b: r.take(n)}
	out.bad = r.bad
	return out
}

// ParseClientHelloMessage reads a ClientHello without the TLS records around
// it, as in QUIC.
func ParseClientHelloMessage(b []byte) (Hello, HelloState) {
	if len(b) > 0 && b[0] != 1 {
		return Hello{}, HelloBad
	}
	if len(b) < 4 {
		return Hello{}, HelloPartial
	}
	n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if n > 1<<16 {
		return Hello{}, HelloBad
	}
	if len(b) < 4+n {
		return Hello{}, HelloPartial
	}
	r := &reader{b: b[4 : 4+n]}
	r.take(2 + 32) // version and random
	r.field(1)     // session
	r.field(2)     // ciphers
	r.field(1)     // compression
	var h Hello
	if len(r.b) == 0 && !r.bad {
		return h, HelloFound // very old, without extensions
	}
	for e := r.field(2); len(e.b) > 0 && !e.bad; {
		kind, body := e.take(2), e.field(2)
		if e.bad {
			return Hello{}, HelloBad
		}
		switch binary.BigEndian.Uint16(kind) {
		case 0:
			for l := body.field(2); len(l.b) > 0 && !l.bad; {
				t, name := l.take(1), l.field(2)
				if !l.bad && t[0] == 0 {
					h.ServerName = string(name.b)
				}
			}
		case 16:
			for l := body.field(2); len(l.b) > 0 && !l.bad; {
				if p := l.field(1); !l.bad {
					h.ALPN = append(h.ALPN, string(p.b))
				}
			}
		}
	}
	if r.bad {
		return Hello{}, HelloBad
	}
	return h, HelloFound
}
