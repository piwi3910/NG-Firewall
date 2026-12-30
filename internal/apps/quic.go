package apps

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// QUIC hides the ClientHello, but with keys that follow from the packet
// itself (RFC 9001, section 5.2, and RFC 9369 for version 2).
type quicVersion struct {
	salt    string
	prefix  string
	initial byte // packet type in the first byte
}

var quicVersions = map[uint32]quicVersion{
	1:          {"\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a", "quic", 0},
	0x6b3343cf: {"\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9", "quicv2", 1},
}

func isQUIC(b []byte) bool {
	if len(b) < 1200 || b[0]&0xc0 != 0xc0 {
		return false
	}
	_, ok := quicVersions[binary.BigEndian.Uint32(b[1:])]
	return ok
}

// quicFlow collects the parts of a ClientHello from Initial packets.
type quicFlow struct {
	id    []byte // the keys come from the first destination ID
	parts map[uint64][]byte
	bad   bool
}

// stream returns what is there without a gap.
func (q *quicFlow) stream() []byte {
	var out []byte
	for grown := true; grown; {
		grown = false
		for at, p := range q.parts {
			if at <= uint64(len(out)) && at+uint64(len(p)) > uint64(len(out)) {
				out = append(out, p[uint64(len(out))-at:]...)
				grown = true
			}
		}
	}
	return out
}

var errQUIC = errors.New("not an Initial packet")

// varint reads a QUIC number.
func (r *reader) varint() uint64 {
	if len(r.b) == 0 {
		r.bad = true
		return 0
	}
	b := r.take(1 << (r.b[0] >> 6))
	if r.bad {
		return 0
	}
	v := uint64(b[0] & 0x3f)
	for _, x := range b[1:] {
		v = v<<8 | uint64(x)
	}
	return v
}

// add reads a datagram, which can hold several packets.
func (q *quicFlow) add(b []byte) {
	for len(b) > 0 && b[0]&0x80 != 0 {
		n, err := q.packet(b)
		if err != nil {
			if q.parts == nil {
				q.bad = true
			}
			return
		}
		b = b[n:]
	}
}

func (q *quicFlow) packet(b []byte) (int, error) {
	r := &reader{b: b}
	head := r.take(5)
	if r.bad {
		return 0, errQUIC
	}
	v, ok := quicVersions[binary.BigEndian.Uint32(head[1:])]
	if !ok || head[0]>>4&3 != v.initial {
		return 0, errQUIC
	}
	dst := r.field(1).b
	r.field(1) // source
	r.take(int(min(r.varint(), 1<<16)))
	size := r.varint()
	at := len(b) - len(r.b) // of the packet number
	if r.bad || size < 20 || size > uint64(len(r.b)) {
		return 0, errQUIC
	}
	if q.id == nil {
		q.id = append([]byte{}, dst...)
	}
	end := at + int(size)
	plain, err := open(v, q.id, b[:end], at)
	if err != nil {
		return 0, err
	}
	q.frames(plain)
	return end, nil
}

func label(secret []byte, name string, n int) ([]byte, error) {
	name = "tls13 " + name
	info := append([]byte{0, byte(n), byte(len(name))}, name...)
	return hkdf.Expand(sha256.New, secret, string(append(info, 0)), n)
}

// open removes the protection of a client's Initial packet. at is where the
// packet number starts.
func open(v quicVersion, id, packet []byte, at int) ([]byte, error) {
	secret, err := hkdf.Extract(sha256.New, id, []byte(v.salt))
	if err != nil {
		return nil, err
	}
	client, err := label(secret, "client in", 32)
	if err != nil {
		return nil, err
	}
	key, err1 := label(client, v.prefix+" key", 16)
	iv, err2 := label(client, v.prefix+" iv", 12)
	hp, err3 := label(client, v.prefix+" hp", 16)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	b := append([]byte{}, packet...)
	block, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	var mask [16]byte
	block.Encrypt(mask[:], b[at+4:at+20])
	b[0] ^= mask[0] & 0x0f
	n := int(b[0]&3) + 1
	for i := range n {
		b[at+i] ^= mask[1+i]
		iv[12-n+i] ^= b[at+i]
	}
	if block, err = aes.NewCipher(key); err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, iv, b[at+n:], b[:at+n])
}

// frames keeps the CRYPTO frames of a packet.
func (q *quicFlow) frames(b []byte) {
	if q.parts == nil {
		q.parts = map[uint64][]byte{}
	}
	for r := (&reader{b: b}); len(r.b) > 0 && !r.bad; {
		switch r.varint() {
		case 0, 1: // PADDING, PING
		case 2, 3: // ACK
			ecn := b[len(b)-len(r.b)-1] == 3
			r.varint()
			r.varint()
			for n := r.varint() + 1; n > 0 && !r.bad; n-- {
				r.varint()
				if n > 1 {
					r.varint()
				}
			}
			if ecn {
				r.varint()
				r.varint()
				r.varint()
			}
		case 6:
			at, n := r.varint(), r.varint()
			if n > uint64(len(r.b)) || at > maxHello {
				return
			}
			q.parts[at] = r.take(int(n))
		default:
			return
		}
	}
}
