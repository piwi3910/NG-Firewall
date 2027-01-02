package forward

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// Answers of SOCKS version 5.
const (
	socksDone, socksNotAllowed, socksNoHost, socksRefused, socksNoCommand, socksNoAddress = 0, 2, 4, 5, 7, 8
)

var errSocks = errors.New("this is not SOCKS")

// socks serves one client that speaks SOCKS, version 4, 4a or 5.
func (p *Proxy) socks(x net.Conn, c client) {
	_ = x.SetDeadline(time.Now().Add(greetWithin + answerWithin))
	b := bufio.NewReader(x)
	version, err := b.ReadByte()
	var host, port string
	answer := func(byte) error { return nil }
	if err == nil {
		switch version {
		case 4:
			host, port, answer, err = p.socks4(x, b, c)
		case 5:
			host, port, answer, err = p.socks5(x, b, c)
		default:
			err = errSocks
		}
	}
	if err != nil {
		_ = x.Close()
		return
	}
	if p.filterHost(c, host, "") != nil {
		_, _ = answer(socksNotAllowed), x.Close()
		return
	}
	_ = x.SetDeadline(time.Now().Add(4 * connectWithin))
	ctx, cancel := context.WithTimeout(context.Background(), 3*connectWithin)
	to, err := p.connect(ctx, c, host, port)
	cancel()
	if err != nil {
		code := byte(socksNotAllowed)
		switch {
		case errors.Is(err, errNoServer), errors.Is(err, errHere), errors.Is(err, errFamily):
			code = socksNoHost
		case !errors.Is(err, errStopped):
			code = socksRefused
		}
		_, _ = answer(code), x.Close()
		return
	}
	look := p.watch(c, host, port)
	if answer(socksDone) != nil || !passBuffered(to, b, look) {
		_, _ = x.Close(), to.Close()
		return
	}
	_ = x.SetDeadline(time.Time{})
	join(look.both(x, to))
}

func (p *Proxy) socks4(w io.Writer, b *bufio.Reader, c client) (host, port string, answer func(byte) error, err error) {
	answer = func(code byte) error {
		out := [8]byte{1: 90}
		if code != socksDone {
			out[1] = 91
		}
		_, err := w.Write(out[:])
		return err
	}
	var head [7]byte
	if _, err = io.ReadFull(b, head[:]); err != nil {
		return
	}
	if _, err = word(b); err != nil { // a name, without a password
		return
	}
	a := netip.AddrFrom4([4]byte(head[3:7]))
	host, port = a.String(), strconv.Itoa(int(binary.BigEndian.Uint16(head[1:3])))
	if head[3] == 0 && head[4] == 0 && head[5] == 0 && head[6] != 0 {
		if host, err = word(b); err != nil {
			return
		}
	}
	if head[0] != 1 || host == "" {
		err = errSocks
	} else if p.settings.Load().SignIn && !p.people.here(c.addr) {
		err = errSignIn // the protocol has no password
	}
	if err != nil {
		_ = answer(socksNotAllowed)
	}
	return
}

// word reads text that ends with a zero.
func word(b *bufio.Reader) (string, error) {
	var out []byte
	for len(out) < 256 {
		x, err := b.ReadByte()
		if err != nil {
			return "", err
		}
		if x == 0 {
			return string(out), nil
		}
		out = append(out, x)
	}
	return "", errSocks
}

// text reads a length and as many characters.
func text(b *bufio.Reader) (string, error) {
	n, err := b.ReadByte()
	if err != nil {
		return "", err
	}
	s := make([]byte, n)
	_, err = io.ReadFull(b, s)
	return string(s), err
}

func (p *Proxy) socks5(w io.Writer, b *bufio.Reader, c client) (host, port string, answer func(byte) error, err error) {
	answer = func(code byte) error {
		_, err := w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
		return err
	}
	methods, err := text(b)
	if err != nil {
		return
	}
	want := byte(0)
	if p.settings.Load().SignIn {
		want = 2
	}
	offered := false
	for i := range len(methods) {
		offered = offered || methods[i] == want
	}
	if !offered {
		_, _ = w.Write([]byte{5, 0xff})
		err = errSignIn
		return
	}
	if _, err = w.Write([]byte{5, want}); err != nil {
		return
	}
	if want == 2 {
		var v byte
		var user, password string
		if v, err = b.ReadByte(); err == nil && v != 1 {
			err = errSocks
		}
		if err == nil {
			user, err = text(b)
		}
		if err == nil {
			password, err = text(b)
		}
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), answerWithin)
		defer cancel()
		if err = p.signIn(ctx, c, user, password); err != nil {
			_, _ = w.Write([]byte{1, 1})
			return
		}
		if _, err = w.Write([]byte{1, 0}); err != nil {
			return
		}
	}
	var head [4]byte
	if _, err = io.ReadFull(b, head[:]); err != nil {
		return
	}
	switch head[3] {
	case 1, 4:
		a := make([]byte, map[byte]int{1: 4, 4: 16}[head[3]])
		if _, err = io.ReadFull(b, a); err == nil {
			x, _ := netip.AddrFromSlice(a)
			host = x.Unmap().String()
		}
	case 3:
		host, err = text(b)
	default:
		_ = answer(socksNoAddress)
		err = errSocks
	}
	var to [2]byte
	if err == nil {
		_, err = io.ReadFull(b, to[:])
	}
	if err != nil {
		return
	}
	port = strconv.Itoa(int(binary.BigEndian.Uint16(to[:])))
	if head[0] != 5 || head[1] != 1 || host == "" {
		// Only connections to a server. The other way round and UDP would need
		// ports on the firewall that anybody can send to.
		_ = answer(socksNoCommand)
		err = errSocks
	}
	return
}
