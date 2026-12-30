package apps

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net"
	"slices"
	"strings"
	"testing"
)

func hello(t *testing.T, name string, alpn ...string) []byte {
	t.Helper()
	a, b := net.Pipe()
	go tls.Client(a, &tls.Config{ServerName: name, NextProtos: alpn, InsecureSkipVerify: true}).Handshake()
	defer a.Close()
	buf := make([]byte, 1<<15)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func TestCatalog(t *testing.T) {
	names := map[string]bool{}
	for _, a := range Builtin() {
		if names[a.Name] {
			t.Errorf("%s is there twice", a.Name)
		}
		names[a.Name] = true
		if !slices.ContainsFunc(Categories, func(c struct{ Name, Title string }) bool { return c.Name == a.Category }) {
			t.Errorf("%s has the category %q", a.Name, a.Category)
		}
	}
	c := New([]App{{Name: "erp", Domains: []string{"*.erp.example.com", "drive.google.com"}}})
	for host, want := range map[string]string{
		"rr3---sn.googlevideo.com": "youtube", "teams.microsoft.com": "teams", "WWW.Microsoft.com.": "microsoft", "docs.google.com": "google-drive",
		"drive.google.com": "erp", "a.erp.example.com": "erp", "www.google.com": "google", "netflix.com": "netflix", "notnetflix.com": "", "example.org": "",
		"outlook.office365.com": "outlook", "gemini.google.com": "gemini", "store.steampowered.com": "steam", "": "",
	} {
		if a, _ := c.ByHost(host); a.Name != want {
			t.Errorf("%s: %q, not %q", host, a.Name, want)
		}
	}
	if m, err := c.Match([]string{"vpn", "tor"}); err != nil || len(m) < 6 {
		t.Error(m, err)
	}
	if _, err := c.Match([]string{"nothing"}); err == nil {
		t.Error("accepts an app that does not exist")
	}
}

func TestTCP(t *testing.T) {
	c := New(nil)
	big := hello(t, "www.netflix.com", append(slices.Repeat([]string{strings.Repeat("x", 200)}, 10), "h2")...)
	for name, x := range map[string]struct {
		port uint16
		data string
		app  string
	}{
		"tls":        {4433, string(hello(t, "www.youtube.com", "h2")), "youtube"},
		"other tls":  {443, string(hello(t, "example.org")), "web"},
		"dot":        {853, string(hello(t, "example.org")), "dns-encrypted"},
		"big tls":    {443, string(big), "netflix"},
		"http":       {8080, "GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: www.reddit.com:8080\r\n\r\n", "reddit"},
		"tracker":    {80, "GET /announce?info_hash=1 HTTP/1.1\r\nHost: x\r\n\r\n", "bittorrent"},
		"ssh":        {443, "SSH-2.0-OpenSSH_10\r\n", "ssh"},
		"bittorrent": {443, "\x13BitTorrent protocol\x00", "bittorrent"},
		"rdp":        {3390, "\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00", "rdp"},
		"smb":        {445, "\x00\x00\x00\x45\xfeSMB\x40\x00", "smb"},
		"sip":        {5060, "REGISTER sip:x SIP/2.0\r\n", "sip"},
		"rtsp":       {554, "OPTIONS rtsp://x/ RTSP/1.0\r\n", "rtsp"},
		"smtp":       {25, "EHLO x\r\n", "smtp"},
	} {
		// In one piece, in small pieces, and with two pieces swapped.
		for _, size := range []int{len(x.data), max(len(x.data)/3, 1)} {
			for _, swap := range []bool{false, true} {
				var at []int
				for i := 0; i < len(x.data); i += size {
					at = append(at, i)
				}
				if swap && len(at) > 2 {
					at[1], at[2] = at[2], at[1]
				}
				f := c.NewFlow(TCP, x.port)
				got := ""
				for _, i := range at {
					if r, ok := f.Add(true, 4294967000+uint32(i), []byte(x.data[i:min(i+size, len(x.data))])); ok {
						got = r.App
						break
					}
				}
				if got != x.app {
					t.Errorf("%s in pieces of %d, swapped %v: %q", name, size, swap, got)
				}
			}
		}
	}
	f := c.NewFlow(TCP, 2222)
	if r, ok := f.Add(false, 1, []byte("SSH-2.0-x")); !ok || r.App != "ssh" {
		t.Error("greeting of a server", r, ok)
	}
	f = c.NewFlow(TCP, 9999)
	for i := range maxPackets {
		r, ok := f.Add(true, uint32(i), []byte{0x99})
		if ok != (i == maxPackets-1) || ok && r.App != Unknown {
			t.Errorf("packet %d: %v %v", i, r, ok)
		}
	}
}

func TestUDP(t *testing.T) {
	c := New(nil)
	pad := func(s string, n int) string { return s + strings.Repeat("\x00", n-len(s)) }
	for name, x := range map[string]struct {
		port uint16
		data string
		app  string
	}{
		"dns":       {53, "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01", "dns"},
		"stun":      {3478, "\x00\x01\x00\x00\x21\x12\xa4\x42123456789012", "stun"},
		"wireguard": {51820, pad("\x01", 148), "wireguard"},
		"dht":       {6881, "d1:ad2:id20:12345678901234567890e", "bittorrent"},
		"openvpn":   {1195, pad("\x3812345678", 14), "openvpn"},
		"ike":       {500, pad("1234567812345678\x21\x20\x22\x08", 28), "ipsec"},
	} {
		if r, ok := c.NewFlow(UDP, x.port).Add(true, 0, []byte(x.data)); !ok || r.App != x.app {
			t.Errorf("%s: %v %v", name, r, ok)
		}
	}
}

// seal makes an Initial packet the way a browser does.
func seal(t *testing.T, version uint32, id, frames []byte, number uint32) []byte {
	t.Helper()
	v := quicVersions[version]
	secret, _ := hkdf.Extract(sha256.New, id, []byte(v.salt))
	client, _ := label(secret, "client in", 32)
	key, _ := label(client, v.prefix+" key", 16)
	iv, _ := label(client, v.prefix+" iv", 12)
	hp, _ := label(client, v.prefix+" hp", 16)
	frames = append(frames, make([]byte, max(1200-len(frames), 0))...)
	head := binary.BigEndian.AppendUint32([]byte{0xc0 | v.initial<<4 | 3}, version)
	head = append(append(head, byte(len(id))), id...)
	head = append(head, 0, 0) // no source ID, no token
	head = binary.BigEndian.AppendUint16(head, 0x4000|uint16(4+len(frames)+16))
	at := len(head)
	head = binary.BigEndian.AppendUint32(head, number)
	for i := range 4 {
		iv[8+i] ^= head[at+i]
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	out := aead.Seal(slices.Clone(head), iv, frames, head)
	block, _ = aes.NewCipher(hp)
	var mask [16]byte
	block.Encrypt(mask[:], out[at+4:at+20])
	out[0] ^= mask[0] & 0x0f
	for i := range 4 {
		out[at+i] ^= mask[1+i]
	}
	return out
}

func crypto(at int, b []byte) []byte {
	f := binary.BigEndian.AppendUint16([]byte{6}, 0x4000|uint16(at))
	return append(binary.BigEndian.AppendUint16(f, 0x4000|uint16(len(b))), b...)
}

func TestQUIC(t *testing.T) {
	c := New(nil)
	message := hello(t, "i.ytimg.com", "h3")[5:]
	id := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	half := len(message) / 2
	for version := range quicVersions {
		// Browsers send the parts of a long hello in any order.
		f := c.NewFlow(UDP, 443)
		if r, ok := f.Add(true, 0, seal(t, version, id, append([]byte{1}, crypto(half, message[half:])...), 0)); ok {
			t.Fatal("too early", r)
		}
		r, ok := f.Add(true, 0, seal(t, version, id, append([]byte{2, 5, 0, 1, 0, 1, 1}, crypto(0, message[:half])...), 1))
		if !ok || r.App != "youtube" || r.Host != "i.ytimg.com" {
			t.Errorf("version %x: %v %v", version, r, ok)
		}
	}
}

// The keys of RFC 9001, appendix A.1.
func TestQUICKeys(t *testing.T) {
	id, _ := hex.DecodeString("8394c8f03e515708")
	secret, _ := hkdf.Extract(sha256.New, id, []byte(quicVersions[1].salt))
	client, _ := label(secret, "client in", 32)
	for name, want := range map[string]string{"quic key": "1f369613dd76d5467730efcbe3b1a22d", "quic iv": "fa044b2f42a3fd3b46fb255c", "quic hp": "9f50449e04a0e810283a1e9933adedd2"} {
		if got, _ := label(client, name, len(want)/2); hex.EncodeToString(got) != want {
			t.Errorf("%s: %x", name, got)
		}
	}
}

func FuzzAdd(f *testing.F) {
	c := New(nil)
	f.Add([]byte("GET / HTTP/1.1\r\n"), true)
	f.Add([]byte{0x16, 3, 1, 0, 9, 1, 0, 0, 5, 3, 3, 0, 0, 0}, true)
	f.Fuzz(func(t *testing.T, b []byte, client bool) {
		for _, p := range []uint8{TCP, UDP} {
			for _, port := range []uint16{53, 443, 500, 4500} {
				c.NewFlow(p, port).Add(client, 0, b)
			}
		}
		if len(b) > 0 {
			(&quicFlow{}).frames(b)
			ParseClientHelloMessage(b)
		}
	})
}
