// Command standin answers the ngrok agent in tests like the servers of ngrok.
// It opens a port for each endpoint, from the given one upwards.
// Usage: standin ADDRESS:PORT CERTIFICATE KEY AUTHTOKEN FIRST-PORT
package main

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"sync"

	"golang.ngrok.com/muxado/v2"
)

// The kinds of streams, see internal/tunnel/proto of the library.
const (
	authReq  = 0
	bindReq  = 1
	proxyReq = 3
)

func main() {
	if len(os.Args) != 6 {
		log.Fatal("usage: standin ADDRESS:PORT CERTIFICATE KEY AUTHTOKEN FIRST-PORT")
	}
	cert, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
	if err != nil {
		log.Fatal(err)
	}
	l, err := tls.Listen("tcp", os.Args[1], &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		log.Fatal(err)
	}
	host, _, _ := net.SplitHostPort(os.Args[1])
	first, err := strconv.Atoi(os.Args[5])
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(c, host, os.Args[4], first)
	}
}

func serve(c net.Conn, host, token string, port int) {
	s := muxado.NewHeartbeat(muxado.NewTypedStreamSession(muxado.Server(c, &muxado.Config{})), nil, nil)
	defer s.Close()
	for {
		st, err := s.AcceptTypedStream()
		if err != nil {
			log.Print("the agent is gone: ", err)
			return
		}
		var req struct {
			Id, Proto string
			Extra     struct{ Authtoken string }
			Opts      map[string]any
		}
		if err := json.NewDecoder(st).Decode(&req); err != nil {
			log.Print(err)
			continue
		}
		answer := map[string]any{}
		switch st.StreamType() {
		case authReq:
			answer = map[string]any{"Version": "3", "ClientId": "client", "Extra": map[string]any{"Version": "prod", "Region": "test"}}
			if req.Extra.Authtoken != token {
				answer = map[string]any{"Error": "The authtoken you specified is not valid.\n\nERR_NGROK_105"}
			}
		case bindReq:
			l, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				log.Fatal(err)
			}
			url, _ := req.Opts["URL"].(string)
			if url == "" || url == "tcp://" {
				url = fmt.Sprintf("%s://%s", req.Proto, l.Addr())
			}
			port++
			id := fmt.Sprint("endpoint", port)
			answer = map[string]any{"Id": id, "URL": url, "Proto": req.Proto, "Opts": req.Opts, "Extra": map[string]any{"TunnelID": id}}
			log.Printf("%s is %s", l.Addr(), url)
			go visitors(s, l, id, req.Proto)
		}
		_ = json.NewEncoder(st).Encode(answer)
		_ = st.Close()
	}
}

// visitors passes connections from the internet on to the agent.
func visitors(s muxado.TypedStreamSession, l net.Listener, id, proto string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			st, err := s.OpenTypedStream(proxyReq)
			if err != nil {
				_ = l.Close()
				return
			}
			defer st.Close()
			b, _ := json.Marshal(map[string]any{"Id": id, "ClientAddr": c.RemoteAddr().String(), "Proto": proto})
			_ = binary.Write(st, binary.LittleEndian, int64(len(b)))
			_, _ = st.Write(b)
			var both sync.WaitGroup
			both.Go(func() { _, _ = io.Copy(st, c); _ = st.CloseWrite() })
			both.Go(func() { _, _ = io.Copy(c, st); _ = c.(*net.TCPConn).CloseWrite() })
			both.Wait()
		}()
	}
}
