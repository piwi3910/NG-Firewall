package portal

import (
	"context"
	"crypto/tls"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/coder/websocket"

	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
)

// The page speaks RDP itself, in WebAssembly, but a browser cannot open a TLS
// connection in the middle of a conversation. So the first message of the page is the
// start of RDP in an envelope, which is called RDCleanPath. This side sends it on, sets
// up TLS, and answers with what the computer said and its certificate. From then on it
// passes on the contents. The password goes from the page to the computer with CredSSP,
// which also binds it to the certificate, so that nobody in between can use it.

const (
	cleanPath = 3390 // the version of the envelope
	// Protocols that the computer chooses from, see MS-RDPBCGR 2.2.1.2.1.
	rdpTLS      = 1
	rdpHybrid   = 2
	rdpHybridEx = 8
	handshake   = 20 * time.Second
)

// The page shows its own text for these, because the program in it does not pass on
// the reason of the end of a WebSocket.
const (
	silent = 16384 + iota // the first number that is free for this
	otherProtocol
	refusesSignIn
	noNLA
	noTLS
	oldTLS
)

var troubles = map[int]string{
	silent:        "this computer does not answer. It may be off, or not allow remote desktop",
	otherProtocol: "this computer does not speak RDP",
	refusesSignIn: "this computer refuses the kinds of sign-in that are safe here",
	noNLA:         "this computer has no network level authentication. Ask an administrator of the firewall",
	noTLS:         "this computer does not encrypt remote desktop with TLS",
	oldTLS:        "this computer does not encrypt remote desktop with TLS 1.2 or newer",
}

type cleanPathError struct {
	Code int `asn1:"explicit,tag:0"`
}

// envelope is the ASN.1 of RDCleanPath. Destination and ProxyAuth come from the page
// and mean nothing here, because the control service says where to go.
type envelope struct {
	Version     int            `asn1:"explicit,tag:0"`
	Error       cleanPathError `asn1:"explicit,optional,tag:1"`
	Destination string         `asn1:"explicit,optional,tag:2,utf8"`
	ProxyAuth   string         `asn1:"explicit,optional,tag:3,utf8"`
	ServerAuth  string         `asn1:"explicit,optional,tag:4,utf8"`
	Blob        string         `asn1:"explicit,optional,tag:5,utf8"`
	Start       []byte         `asn1:"explicit,optional,tag:6"`
	Chain       [][]byte       `asn1:"explicit,optional,tag:7"`
	Address     string         `asn1:"explicit,optional,tag:9,utf8"`
}

// tpkt reads one message of the start of RDP.
func tpkt(r io.Reader) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(head[2:]))
	if head[0] != 3 || n < 11 || n > 1024 {
		return nil, errors.New("this is not RDP")
	}
	b := append(head, make([]byte, n-4)...)
	_, err := io.ReadFull(r, b[4:])
	return b, err
}

// chosen returns the protocol that a computer chose, or false if it refuses.
func chosen(b []byte) (uint32, bool) {
	if len(b) < 7 || b[5]&0xf0 != 0xd0 { // connection confirm
		return 0, false
	}
	if len(b) < 19 {
		return 0, true // an old computer without a choice
	}
	return binary.LittleEndian.Uint32(b[15:]), b[11] == 2
}

// desktop opens a screen with RDP.
func (s *Service) desktop(ctx, whole context.Context, conn *websocket.Conn, way Way) error {
	first, stop := context.WithTimeout(whole, patience)
	kind, b, err := conn.Read(first)
	stop()
	var q envelope
	if err != nil || kind != websocket.MessageBinary {
		return &bastion.Refusal{Message: "the browser did not start"}
	}
	if rest, err := asn1.Unmarshal(b, &q); err != nil || len(rest) > 0 || q.Version != cleanPath || len(q.Start) < 11 || len(q.Start) > 1024 {
		return &bastion.Refusal{Message: "the browser did not start as it should. Load the page again"}
	}
	up, answer, trouble := begin(ctx, way, q.Start, s.dial)
	if trouble != 0 {
		answer = envelope{Version: cleanPath, Error: cleanPathError{trouble}}
	} else {
		defer up.Close()
		context.AfterFunc(ctx, func() { _ = up.Close() })
	}
	if b, err = asn1.Marshal(answer); err != nil {
		return err
	}
	send, stop := context.WithTimeout(whole, patience)
	err = conn.Write(send, websocket.MessageBinary, b)
	stop()
	if trouble != 0 {
		return &bastion.Refusal{Message: troubles[trouble]}
	} else if err != nil {
		return err
	}
	return pass(ctx, up, websocket.NetConn(whole, conn, websocket.MessageBinary))
}

func (s *Service) dial(ctx context.Context, to string) (net.Conn, error) {
	return bastion.Dial(ctx, to, s.own)
}

// begin sends the start of RDP to a computer and sets up TLS. It returns one of the
// troubles if that fails.
func begin(ctx context.Context, way Way, start []byte, dial func(context.Context, string) (net.Conn, error)) (net.Conn, envelope, int) {
	none := envelope{}
	raw, err := dial(ctx, way.To)
	if err != nil {
		return nil, none, silent
	}
	fail := func(trouble int) (net.Conn, envelope, int) {
		_ = raw.Close()
		return nil, none, trouble
	}
	_ = raw.SetDeadline(time.Now().Add(handshake))
	if _, err := raw.Write(start); err != nil {
		return fail(silent)
	}
	reply, err := tpkt(raw)
	if err != nil {
		return fail(otherProtocol)
	}
	switch p, ok := chosen(reply); {
	case !ok:
		return fail(refusesSignIn)
	case p&(rdpHybrid|rdpHybridEx) != 0, p == rdpTLS && way.WithoutNLA:
	case p == rdpTLS:
		return fail(noNLA)
	default:
		return fail(noTLS)
	}
	// Computers have certificates that they made themselves. CredSSP proves that the
	// certificate is of who knows the password.
	c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // as above
	if err := c.HandshakeContext(ctx); err != nil {
		return fail(oldTLS)
	}
	_ = raw.SetDeadline(time.Time{})
	// The page needs some address, but not to know the real one.
	out := envelope{Version: cleanPath, Start: reply, Address: "192.0.2.1:3389"}
	for _, x := range c.ConnectionState().PeerCertificates {
		out.Chain = append(out.Chain, x.Raw)
	}
	return c, out, 0
}
