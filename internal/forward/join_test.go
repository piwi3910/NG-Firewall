package forward

import (
	"bytes"
	"io"
	"net"
	"testing"
)

// A server that answers and closes without reading the request resets the connection.
// The client gets the answer anyway.
func TestAnswerBeforeTheRequestIsRead(t *testing.T) {
	pair := func() (client, server net.Conn) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		if client, err = net.Dial("tcp", l.Addr().String()); err != nil {
			t.Fatal(err)
		}
		if server, err = l.Accept(); err != nil {
			t.Fatal(err)
		}
		return client, server
	}
	for range 200 {
		client, in := pair()
		out, server := pair()
		go func() {
			_, _ = server.Write([]byte("no"))
			server.Close()
		}()
		go func() {
			for range 20 {
				if _, err := client.Write(bytes.Repeat([]byte("x"), 20000)); err != nil {
					return
				}
			}
			_ = client.(*net.TCPConn).CloseWrite()
		}()
		go join(in, out)
		got, err := io.ReadAll(client)
		client.Close()
		if string(got) != "no" {
			t.Fatalf("the client got %q, %v", got, err)
		}
	}
}
