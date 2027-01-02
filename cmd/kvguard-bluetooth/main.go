// kvguard-bluetooth lets containers talk to BlueZ on the firewall, over D-Bus.
//
// Programs in a container say that they are root, which is another user on the firewall,
// and D-Bus refuses whoever says something else than Linux does. So this signs in to the
// bus as itself. That also leaves one place where the bus sees all containers as the same
// user without rights, whatever they say. It knows nothing of the messages.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// most is how many programs can be connected. Bluetooth needs few.
	most     = 128
	patience = 10 * time.Second
	// guid only has to look like one. Clients compare it between addresses.
	guid = "6b76677561726462746275730000000a"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: kvguard-bluetooth <socket for containers> <socket of the bus>")
		os.Exit(2)
	}
	if err := serve(os.Args[1], os.Args[2]); err != nil {
		slog.Error("cannot connect containers to Bluetooth", "error", err)
		os.Exit(1)
	}
}

func serve(at, bus string) error {
	if err := os.Remove(at); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: at, Net: "unix"})
	if err != nil {
		return err
	}
	// The users of containers are others here. Only containers with Bluetooth have the
	// directory of this.
	if err := os.Chmod(at, 0o666); err != nil { //nolint:gosec // see above
		return err
	}
	places := make(chan struct{}, most)
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		select {
		case places <- struct{}{}:
			go func() {
				defer func() { <-places }()
				if err := connect(c, bus); err != nil && !errors.Is(err, io.EOF) {
					slog.Info("a connection ended", "error", err)
				}
			}()
		default:
			c.Close()
		}
	}
}

func connect(c *net.UnixConn, bus string) error {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(patience))
	first, err := welcome(c)
	if err != nil {
		return err
	}
	b, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: bus, Net: "unix"})
	if err != nil {
		return err
	}
	defer b.Close()
	_ = b.SetDeadline(time.Now().Add(patience))
	if err := signIn(b); err != nil {
		return err
	}
	if _, err := b.Write(first); err != nil {
		return err
	}
	_, _ = c.SetDeadline(time.Time{}), b.SetDeadline(time.Time{})
	done := make(chan error, 2)
	go func() { done <- pass(b, c) }()
	go func() { done <- pass(c, b) }()
	return <-done // closes both, which ends the other one
}

// welcome does what a bus does when a program signs in, and believes what it says about
// itself. It returns what the program sent after that.
func welcome(c io.ReadWriter) ([]byte, error) {
	r := bufio.NewReaderSize(c, 4096)
	if b, err := r.ReadByte(); err != nil || b != 0 {
		return nil, fmt.Errorf("this is not D-Bus: %w", err)
	}
	in := false
	for range 20 {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return nil, err
		}
		command := strings.TrimRight(string(line), "\r\n")
		answer := "ERROR"
		word, rest, _ := strings.Cut(command, " ")
		switch word {
		case "AUTH":
			how, who, _ := strings.Cut(rest, " ")
			switch {
			case how != "EXTERNAL":
				answer = "REJECTED EXTERNAL"
			case who == "":
				answer = "DATA"
			default:
				in, answer = true, "OK "+guid
			}
		case "DATA":
			in, answer = true, "OK "+guid
		case "NEGOTIATE_UNIX_FD":
			if in {
				answer = "AGREE_UNIX_FD"
			}
		case "CANCEL":
			in, answer = false, "REJECTED EXTERNAL"
		case "BEGIN":
			if !in {
				return nil, errors.New("it begins without signing in")
			}
			b, _ := r.Peek(r.Buffered())
			return bytes.Clone(b), nil
		}
		if _, err := io.WriteString(c, answer+"\r\n"); err != nil {
			return nil, err
		}
	}
	return nil, errors.New("it does not sign in")
}

func signIn(b io.ReadWriter) error {
	if _, err := fmt.Fprintf(b, "\x00AUTH EXTERNAL %x\r\n", strconv.Itoa(os.Getuid())); err != nil {
		return err
	}
	// The bus sends nothing after its answers until it gets a message.
	r := bufio.NewReader(b)
	for _, x := range [][2]string{{"OK ", "NEGOTIATE_UNIX_FD\r\n"}, {"AGREE_UNIX_FD", "BEGIN\r\n"}} {
		s, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(s, x[0]) {
			return fmt.Errorf("the bus answers %q", s)
		}
		if _, err := io.WriteString(b, x[1]); err != nil {
			return err
		}
	}
	return nil
}

// pass sends everything from one to the other, also open files: BlueZ gives the values of
// a sensor through them.
func pass(to, from *net.UnixConn) error {
	b, oob := make([]byte, 64<<10), make([]byte, unix.CmsgSpace(253*4))
	for {
		n, m, flags, _, err := from.ReadMsgUnix(b, oob)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.EOF
		}
		files, err := opened(oob[:m])
		if err == nil && flags&unix.MSG_CTRUNC != 0 {
			err = errors.New("too many files at once")
		}
		if err == nil {
			err = send(to, b[:n], files)
		}
		for _, f := range files {
			unix.Close(f)
		}
		if err != nil {
			return err
		}
	}
}

func send(to *net.UnixConn, b []byte, files []int) error {
	var oob []byte
	if len(files) > 0 {
		oob = unix.UnixRights(files...)
	}
	n, _, err := to.WriteMsgUnix(b, oob, nil)
	if err == nil && n < len(b) {
		_, err = to.Write(b[n:])
	}
	return err
}

func opened(oob []byte) ([]int, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	l, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, m := range l {
		if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_RIGHTS {
			f, err := unix.ParseUnixRights(&m)
			if err != nil {
				return out, err
			}
			out = append(out, f...)
		}
	}
	return out, nil
}
