package bastion

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/iotest"

	"github.com/pkg/sftp"
)

type both struct {
	io.Reader
	io.WriteCloser
}

// A real client and server, with the log in between.
func TestTransfers(t *testing.T) {
	dir := t.TempDir()
	var got []string
	log := newTransfers(Session{})
	log.tell = func(what, name string, ok bool) { got = append(got, fmt.Sprint(what, " ", name, " ", ok)) }
	client, serverSide := net.Pipe()
	s, err := sftp.NewServer(both{io.TeeReader(iotest.HalfReader(serverSide), writer(log.fromUser)), closer{io.MultiWriter(writer(log.fromServer), serverSide), serverSide}})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve() }()
	c, err := sftp.NewClientPipe(client, client)
	if err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b\n")
	f, err := c.Create(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(make([]byte, 200_000)); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := c.PosixRename(a, b); err != nil {
		t.Fatal(err)
	}
	if f, err = c.Open(b); err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, f); n != 200_000 || err != nil {
		t.Fatal(n, err)
	}
	f.Close()
	if err := c.Remove(b); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(a); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	shown := filepath.Join(dir, "b ")
	if want := []string{"upload " + a + " true", "rename " + a + " to " + shown + " true", "download " + shown + " true", "delete " + shown + " true", "download " + a + " false"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

type writer func([]byte) error

func (w writer) Write(p []byte) (int, error) { return len(p), w(p) }

type closer struct {
	io.Writer
	io.Closer
}

// Whatever somebody sends, it must not need much memory or fail.
func FuzzTransfers(f *testing.F) {
	f.Add([]byte{0, 0, 0, 9, 3, 0, 0, 0, 1, 255, 255, 255, 255}, []byte{0, 0, 0, 0, 255, 255, 255, 255, 101})
	f.Fuzz(func(_ *testing.T, up, down []byte) {
		log := newTransfers(Session{})
		log.tell = func(string, string, bool) {}
		for range 3 {
			_, _ = log.fromUser(up), log.fromServer(down)
		}
	})
}
