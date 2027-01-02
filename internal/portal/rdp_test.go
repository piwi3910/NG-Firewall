package portal_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"

	"github.com/coder/websocket"
)

// windows is a computer that chooses a protocol, and repeats what it gets inside TLS.
func windows(t *testing.T, protocol byte) int {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return listen(t, func(c net.Conn) {
		defer c.Close()
		if _, err := io.ReadFull(c, make([]byte, len(hello))); err != nil {
			return
		}
		_, _ = c.Write([]byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, protocol, 0, 0, 0})
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
		_, _ = io.Copy(s, s)
	})
}

var hello, _ = hex.DecodeString("030000130ee000000000000100080003000000")

// explicit wraps a value the way the program in the page does.
func explicit(tag int, class, inner int, b []byte) []byte {
	in, _ := asn1.Marshal(asn1.RawValue{Class: class, Tag: inner, Bytes: b})
	out, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: in})
	return out
}

func TestRemoteDesktop(t *testing.T) {
	w := start(t, nowhere)
	anna := w.signIn("anna")
	var q []byte
	q = append(q, explicit(0, 0, asn1.TagInteger, []byte{0x0d, 0x3e})...)
	q = append(q, explicit(2, 0, asn1.TagUTF8String, []byte("192.168.1.1:22"))...) // it has no say
	q = append(q, explicit(3, 0, asn1.TagUTF8String, []byte("x"))...)
	q = append(q, explicit(6, 0, asn1.TagOctetString, hello)...)
	q, _ = asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: q})

	for name, want := range map[string]string{"office": "", "linux": "network level authentication", "linux-too": "", "ancient": "does not encrypt"} {
		c, err := w.dial("/api/rdp?name="+name, anna, w.url)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Write(t.Context(), websocket.MessageBinary, q)
		if want != "" {
			if why := w.ends(c); !strings.Contains(why, want) {
				t.Errorf("%s: %q", name, why)
			}
			continue
		}
		_, b, err := c.Read(t.Context())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if b[0] != 0x30 || !bytes.Contains(b, []byte{3, 0, 0, 19, 14, 0xd0}) || !bytes.Contains(b, []byte("192.0.2.1")) || bytes.Contains(b, []byte(here(t))) {
			t.Errorf("%s: %x", name, b)
		}
		_ = c.Write(t.Context(), websocket.MessageBinary, []byte("the rest"))
		w.until(c, "the rest")
	}
	c, err := w.dial("/api/rdp?name=office", anna, w.url)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Write(t.Context(), websocket.MessageBinary, []byte("something else"))
	if why := w.ends(c); !strings.Contains(why, "Load the page again") {
		t.Errorf("%q", why)
	}
}
