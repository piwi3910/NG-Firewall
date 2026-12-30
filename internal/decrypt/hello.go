package decrypt

import (
	"errors"
	"io"

	"golang.org/x/crypto/cryptobyte"
)

// hello is what a client says before anything is encrypted.
type hello struct {
	name      string
	protocols []string
}

var (
	errNotTLS = errors.New("this is not TLS")
	errShort  = errors.New("more is needed")
)

// maxHello is far more than any client sends.
const maxHello = 64 << 10

// readHello reads from r until the first message of a TLS client is complete.
// It returns all it read, also with an error.
func readHello(r io.Reader) (hello, []byte, error) {
	buf := make([]byte, 0, 4096)
	for {
		if len(buf) == cap(buf) {
			buf = append(buf, 0)[:len(buf)]
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if n > 0 {
			h, perr := parseHello(buf)
			if !errors.Is(perr, errShort) {
				return h, buf, perr
			}
			if len(buf) > maxHello {
				return h, buf, errNotTLS
			}
		}
		if err != nil {
			return hello{}, buf, err
		}
	}
}

// parseHello reads a ClientHello, which can be spread over several records.
func parseHello(b []byte) (hello, error) {
	var msg []byte
	in := cryptobyte.String(b)
	for {
		if len(in) > 0 && in[0] != 22 || len(in) > 1 && in[1] != 3 {
			return hello{}, errNotTLS
		}
		var record cryptobyte.String
		if !in.Skip(3) || !in.ReadUint16LengthPrefixed(&record) {
			return hello{}, errShort
		}
		if len(record) == 0 {
			return hello{}, errNotTLS
		}
		msg = append(msg, record...)
		if msg[0] != 1 {
			return hello{}, errNotTLS
		}
		if len(msg) >= 4 && len(msg)-4 >= int(msg[1])<<16|int(msg[2])<<8|int(msg[3]) {
			break
		}
	}
	var h hello
	var body, skip, exts cryptobyte.String
	m := cryptobyte.String(msg[1:])
	if !m.ReadUint24LengthPrefixed(&body) || !body.Skip(2+32) || !body.ReadUint8LengthPrefixed(&skip) ||
		!body.ReadUint16LengthPrefixed(&skip) || !body.ReadUint8LengthPrefixed(&skip) {
		return h, errNotTLS
	}
	if body.Empty() {
		return h, nil // an old client without extensions
	}
	if !body.ReadUint16LengthPrefixed(&exts) {
		return h, errNotTLS
	}
	for !exts.Empty() {
		var typ uint16
		var ext, list cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&ext) {
			return h, errNotTLS
		}
		switch typ {
		case 0: // server name
			if !ext.ReadUint16LengthPrefixed(&list) {
				return h, errNotTLS
			}
			for !list.Empty() {
				var kind uint8
				var name cryptobyte.String
				if !list.ReadUint8(&kind) || !list.ReadUint16LengthPrefixed(&name) {
					return h, errNotTLS
				}
				if kind == 0 {
					h.name = string(name)
				}
			}
		case 16: // application protocols
			if !ext.ReadUint16LengthPrefixed(&list) {
				return h, errNotTLS
			}
			for !list.Empty() {
				var p cryptobyte.String
				if !list.ReadUint8LengthPrefixed(&p) || len(p) == 0 {
					return h, errNotTLS
				}
				h.protocols = append(h.protocols, string(p))
			}
		}
	}
	return h, nil
}
