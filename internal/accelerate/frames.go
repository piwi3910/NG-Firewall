package accelerate

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
)

// A connection on the line begins with the greeting of who opened it. After
// that, each direction is a row of blocks. The header of a block is one byte
// with its kind and three with its size.
const (
	greeting = "NGA1"

	blockPlain = 0 // as it is
	blockZstd  = 1 // compressed on its own, so an idle connection needs no memory
	blockRest  = 2 // everything after this header is as it is, until the end
	blockEnd   = 3

	header    = 4
	blockSize = 128 << 10 // before compression

	tooSmall = 256 // is not worth compressing
	maxSkip  = 4   // blocks to leave alone before trying to compress again
	// chunk is how much the kernel moves by itself before we count it.
	chunk = 4 << 20
	// firstData is how long to wait for a client's first data, which then
	// travels in the first packet. Where the server speaks first, this is lost.
	firstData = 10 * time.Millisecond
)

var errBroken = errors.New("the other firewall sent something that makes no sense")

type buffer struct{ in, out []byte }

var buffers = sync.Pool{New: func() any {
	return &buffer{in: make([]byte, header+blockSize), out: make([]byte, 0, header+blockSize+blockSize/8)}
}}

var encoder = sync.OnceValue(func() *zstd.Encoder {
	e, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithWindowSize(blockSize), zstd.WithEncoderCRC(false))
	if err != nil {
		panic(err) // only wrong options do this
	}
	return e
})

var decoder = sync.OnceValue(func() *zstd.Decoder {
	d, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(0), zstd.WithDecoderMaxMemory(blockSize), zstd.WithDecoderMaxWindow(blockSize))
	if err != nil {
		panic(err)
	}
	return d
})

// readable waits until c has data or ends, so that connections which only wait
// do not hold a buffer.
func readable(c *net.TCPConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var b [1]byte
	var failed error
	err = raw.Read(func(fd uintptr) bool {
		for {
			_, _, failed = unix.Recvfrom(int(fd), b[:], unix.MSG_PEEK)
			if failed != unix.EINTR {
				return failed != unix.EAGAIN
			}
		}
	})
	return errors.Join(err, failed)
}

// writeAll writes to a connection that may still be opening. Then the data goes
// into its first packet, or the kernel says that it could not do that.
func writeAll(c *net.TCPConn, b []byte) error {
	for {
		n, err := c.Write(b)
		if b = b[n:]; !errors.Is(err, syscall.EINPROGRESS) {
			return err
		}
	}
}

// encrypted recognizes the start of what can never be compressed: TLS and SSH.
func encrypted(b []byte) bool {
	return len(b) > 3 && b[0] == 0x16 && b[1] == 3 && b[2] < 5 || bytes.HasPrefix(b, []byte("SSH-"))
}

func putHeader(b []byte, kind byte, size int) {
	binary.BigEndian.PutUint32(b, uint32(kind)<<24|uint32(size))
}

// counter counts bytes as programs see them and as they are on the line.
type counter struct{ plain, line atomic.Int64 }

func (c *counter) add(plain, line int) { c.plain.Add(int64(plain)); c.line.Add(int64(line)) }

// encode sends what comes from plain over line until it ends. It calls opened
// when the first packet is out.
func encode(line, plain *net.TCPConn, greet string, compress bool, count *counter, opened func()) error {
	if greet != "" {
		_ = plain.SetReadDeadline(time.Now().Add(firstData))
	}
	skip, wait := 0, 1 // blocks left to leave alone, and how many next time
	for first := true; ; {
		err := readable(plain)
		var timeout net.Error
		if greet != "" && errors.As(err, &timeout) && timeout.Timeout() {
			err = writeAll(line, []byte(greet))
			_ = plain.SetReadDeadline(time.Time{})
			greet = ""
			opened()
			if err == nil {
				continue
			}
		}
		if err != nil {
			return err
		}
		if greet != "" {
			// It must not pass between now and reading what is there.
			_ = plain.SetReadDeadline(time.Time{})
		}
		b := buffers.Get().(*buffer)
		n, err := plain.Read(b.in[header:])
		if err != nil && !errors.Is(err, io.EOF) {
			buffers.Put(b)
			return err
		}
		out, kind := b.in[:header+n], byte(blockPlain)
		switch {
		case n == 0:
			kind = blockEnd
		case first && encrypted(out[header:]):
			kind = blockRest
		case !compress || n < tooSmall:
		case skip > 0:
			skip--
		default:
			if z := encoder().EncodeAll(out[header:], b.out[:header]); len(z) < len(out)-len(out)/16 {
				out, kind, wait = z, blockZstd, 1
			} else {
				skip, wait = wait, min(wait*2, maxSkip)
			}
		}
		first = first && n == 0
		size := len(out) - header
		if kind == blockRest {
			size = 0
		}
		putHeader(out, kind, size)
		count.add(n, len(out)+len(greet))
		if greet != "" {
			out = append([]byte(greet), out...)
		}
		err = writeAll(line, out)
		buffers.Put(b)
		if greet != "" {
			greet = ""
			opened()
		}
		switch {
		case err != nil:
			return err
		case kind == blockEnd:
			return line.CloseWrite()
		case kind == blockRest:
			return move(line, plain, count)
		}
	}
}

// move lets the kernel send everything from one connection to the other.
func move(to, from *net.TCPConn, count *counter) error {
	for {
		n, err := to.ReadFrom(io.LimitReader(from, chunk))
		count.add(int(n), int(n))
		if err != nil {
			return err
		}
		if n < chunk {
			return to.CloseWrite()
		}
	}
}

// decode is the opposite of encode.
func decode(plain, line *net.TCPConn, count *counter) error {
	for {
		if err := readable(line); err != nil {
			return err
		}
		b := buffers.Get().(*buffer)
		kind, err := decodeBlock(plain, line, b, count)
		buffers.Put(b)
		switch {
		case err != nil:
			return err
		case kind == blockEnd:
			return plain.CloseWrite()
		case kind == blockRest:
			return move(plain, line, count)
		}
	}
}

func decodeBlock(plain io.Writer, line io.Reader, b *buffer, count *counter) (byte, error) {
	if _, err := io.ReadFull(line, b.in[:header]); err != nil {
		return 0, unexpected(err)
	}
	h := binary.BigEndian.Uint32(b.in)
	kind, size := byte(h>>24), int(h&0xffffff)
	if kind > blockEnd || size > blockSize || kind >= blockRest && size > 0 {
		return 0, errBroken
	}
	data := b.in[:size]
	if _, err := io.ReadFull(line, data); err != nil {
		return 0, unexpected(err)
	}
	if kind == blockZstd {
		var err error
		if data, err = decoder().DecodeAll(data, b.out[:0]); err != nil {
			return 0, errors.Join(errBroken, err)
		}
	}
	count.add(len(data), header+size)
	if len(data) == 0 {
		return kind, nil
	}
	_, err := plain.Write(data)
	return kind, err
}

// unexpected turns an end without a last block into an error, because the rest
// is missing.
func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
