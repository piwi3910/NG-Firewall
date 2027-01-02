package platform

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeStick is a USB serial adapter that exists only in this program and sends back what
// it gets. Linux plugs it in as if it came over the network, with its module vhci_hcd.
type fakeStick struct {
	serial string
	port   int
	conn   net.Conn
	mu     sync.Mutex
	text   []byte   // what was sent to it
	reads  []uint32 // who waits for it
}

const vhci = "/sys/devices/platform/vhci_hcd.0/"

func plugIn(t *testing.T, serial string, port int) *fakeStick {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	far, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	near, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	f, err := far.(*net.TCPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := &fakeStick{serial: serial, port: port, conn: near}
	go s.serve()
	// Port, socket, number at the other end, and 3 for high speed.
	if err := os.WriteFile(vhci+"attach", []byte(fmt.Sprintf("%d %d %d 3", port, f.Fd(), 1<<16|port+1)), 0o200); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *fakeStick) pullOut(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(vhci+"detach", []byte(fmt.Sprint(s.port)), 0o200); err != nil {
		t.Fatal(err)
	}
	s.conn.Close()
}

func (s *fakeStick) serve() {
	for {
		h := make([]byte, 48)
		if _, err := io.ReadFull(s.conn, h); err != nil {
			return
		}
		n := func(i int) uint32 { return binary.BigEndian.Uint32(h[4*i:]) }
		command, number, in, endpoint, size := n(0), n(1), n(3) == 1, n(4), n(6)
		if command == 2 { // it does not wait any more
			s.mu.Lock()
			status := int32(0)
			for i, r := range s.reads {
				if r == n(5) {
					s.reads, status = append(s.reads[:i:i], s.reads[i+1:]...), -int32(unix.ECONNRESET)
					break
				}
			}
			s.mu.Unlock()
			s.answer(4, number, status, 0, nil)
			continue
		}
		var data []byte
		if !in {
			data = make([]byte, size)
			if _, err := io.ReadFull(s.conn, data); err != nil {
				return
			}
		}
		switch {
		case endpoint == 0:
			out, ok := s.control(h[40:48])
			if !ok {
				s.answer(3, number, -int32(unix.EPIPE), 0, nil)
			} else if in {
				out = out[:min(len(out), int(size))]
				s.answer(3, number, 0, len(out), out)
			} else {
				s.answer(3, number, 0, len(data), nil)
			}
		case in && endpoint == 1:
			s.mu.Lock()
			s.reads = append(s.reads, number)
			s.mu.Unlock()
			s.send()
		case in: // it never has news of its state
			s.mu.Lock()
			s.reads = append(s.reads, number|1<<31)
			s.mu.Unlock()
		default:
			s.answer(3, number, 0, len(data), nil)
			s.mu.Lock()
			s.text = append(s.text, data...)
			s.mu.Unlock()
			s.send()
		}
	}
}

// send gives the text to the first one that waits for it.
func (s *fakeStick) send() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.reads {
		if len(s.text) > 0 && r>>31 == 0 {
			part := s.text[:min(len(s.text), 512)]
			s.reads, s.text = append(s.reads[:i:i], s.reads[i+1:]...), s.text[len(part):]
			s.answer(3, r, 0, len(part), part)
			return
		}
	}
}

func (s *fakeStick) answer(command, number uint32, status int32, size int, data []byte) {
	b := make([]byte, 48, 48+len(data))
	for i, v := range map[int]uint32{0: command, 1: number, 5: uint32(status), 6: uint32(size)} {
		binary.BigEndian.PutUint32(b[4*i:], v)
	}
	_, _ = s.conn.Write(append(b, data...))
}

// control answers what is asked about the device itself.
func (s *fakeStick) control(setup []byte) ([]byte, bool) {
	if setup[0] != 0x80 || setup[1] != 6 {
		return nil, setup[0]&0x80 == 0 // settings are all fine
	}
	switch setup[3] {
	case 1:
		return []byte{18, 1, 0, 2, 2, 0, 0, 64, 0xc0, 0x16, 0xe1, 0x05, 0, 1, 1, 2, 3, 1}, true
	case 2:
		return []byte{
			9, 2, 67, 0, 2, 1, 0, 0x80, 50,
			9, 4, 0, 0, 1, 2, 2, 1, 0, 5, 0x24, 0, 0x10, 1, 5, 0x24, 1, 0, 1, 4, 0x24, 2, 2, 5, 0x24, 6, 0, 1, 7, 5, 0x83, 3, 8, 0, 9,
			9, 4, 1, 0, 2, 10, 0, 0, 0, 7, 5, 0x81, 2, 0, 2, 0, 7, 5, 0x02, 2, 0, 2, 0,
		}, true
	case 3:
		if setup[2] == 0 {
			return []byte{4, 3, 9, 4}, true
		}
		text := map[byte]string{1: "Kuvryn", 2: "Test Stick", 3: s.serial}[setup[2]]
		out := []byte{byte(2 + 2*len(text)), 3}
		for _, c := range []byte(text) {
			out = append(out, c, 0)
		}
		return out, true
	}
	return nil, false
}
