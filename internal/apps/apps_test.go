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
	category := map[string]bool{}
	for _, c := range Categories {
		category[c.Name] = true
	}
	typed := map[string]string{}
	for _, a := range Table() {
		names[a.Name] = true
		for _, d := range a.Domains {
			if typed[d] != "" {
				t.Errorf("%s is in the lines of %s and %s", d, typed[d], a.Name)
			}
			typed[d] = a.Name
		}
	}
	for _, a := range Table() {
		for _, p := range a.PartOf {
			if !names[p] && !category[p] {
				t.Errorf("%s is part of %q, which does not exist", a.Name, p)
			}
		}
		if category[a.Name] && a.Name != a.Category {
			t.Errorf("%s has the name of a category it is not in", a.Name)
		}
	}
	// With 2000 own apps the numbers have to fit in classify.AppMask.
	if n := len(Builtin()); n < 1000 || n > 0xfff-2000 {
		t.Errorf("%d apps", n)
	}
	clear(names)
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
		"outlook.office365.com": "outlook", "gemini.google.com": "gemini", "www.samsung.com": "samsung", "www.duolingo.com": "duolingo", "ad.doubleclick.net": "google-ads",
		"samsungads.com": "ads", "maps.google.com": "google-maps", "cloudflare-dns.com": "dns-encrypted", "graph.instagram.com": "instagram", "store.steampowered.com": "steam", "": "",
	} {
		if a, _ := c.ByHost(host); a.Name != want {
			t.Errorf("%s: %q, not %q", host, a.Name, want)
		}
	}
	if m, err := c.Match([]string{"vpn", "tor"}); err != nil || len(m) < 6 {
		t.Error(m, err)
	}
	// An app that got its own line stays in what it was in before.
	in := func(c *Catalog, name, app string) bool {
		m, err := c.Match([]string{name})
		if err != nil {
			t.Error(err)
		}
		return slices.ContainsFunc(m, func(i int) bool { return c.Apps[i].Name == app })
	}
	for _, x := range [][2]string{{"google", "google-maps"}, {"general", "google-maps"}, {"travel", "google-maps"}, {"work", "github"}, {"development", "github"}, {"vpn-services", "mullvad"}} {
		if !in(c, x[0], x[1]) {
			t.Errorf("%s does not stand for %s", x[0], x[1])
		}
	}
	if in(c, "google", "youtube") || in(c, "google-maps", "google") {
		t.Error("stands for too much")
	}
	// Own apps that were there before the firewall knew the name.
	own := New([]App{{Name: "tesla", Domains: []string{"car.example.com"}}, {Name: "food", Domains: []string{"menu.example.com"}}, {Name: "redis", Domains: []string{"cache.example.com"}}})
	if a, _ := own.ByHost("car.example.com"); a.Name != "tesla" || a.Category != "" {
		t.Error(a.Name, a.Category)
	}
	if a, ok := own.ByHost("www.tesla.com"); ok {
		t.Error("www.tesla.com is still", a.Name)
	}
	if m, _ := own.Match([]string{"food"}); len(m) != 1 {
		t.Error("an own app stands for a category", m)
	}
	if r, _ := own.NewFlow(TCP, 6379).Add(true, 1, []byte("*1\r\n$4\r\nPING\r\n")); r.App != Unknown {
		t.Error("a protocol became an own app", r)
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
		"postgres":   {5432, "\x00\x00\x00\x08\x04\xd2\x16\x2f", "postgresql"},
		"mssql":      {1433, "\x12\x01\x00\x10\x00\x00\x01\x00\x00\x00\x15\x00\x06\x01\x00\x1b", "mssql"},
		"oracle":     {1521, "\x00\x40\x00\x00\x01\x00\x00\x00\x01\x3a(DESCRIPTION=(CONNECT_DATA=(SID=x)))", "oracle-db"},
		"mongodb":    {27017, "\x20\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xdd\x07\x00\x00" + strings.Repeat("\x00", 16), "mongodb"},
		"redis":      {6379, "*1\r\n$4\r\nPING\r\n", "redis"},
		"kafka":      {9092, "\x00\x00\x00\x0c\x00\x12\x00\x03\x00\x00\x00\x01\x00\x02ab", "kafka"},
		"cassandra":  {9042, "\x04\x00\x00\x00\x05\x00\x00\x00\x00", "cassandra"},
		"memcached":  {11211, "version\r\n", "memcached"},
		"amqp":       {5672, "AMQP\x00\x00\x09\x01", "amqp"},
		"ldap":       {389, "\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00", "ldap"},
		"ldap ad":    {389, "\x30\x84\x00\x00\x00\x0c\x02\x01\x01\x63\x84\x00\x00\x00\x03\x02\x01\x03", "ldap"},
		"kerberos":   {88, "\x00\x00\x00\x05\x6a\x81\x02\x30\x00", "kerberos"},
		"msrpc":      {135, "\x05\x00\x0b\x03\x10\x00\x00\x00\x48\x00\x00\x00\x01\x00\x00\x00", "msrpc"},
		"nfs":        {2049, "\x80\x00\x00\x18\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa3\x00\x00\x00\x04\x00\x00\x00\x00", "nfs"},
		"iscsi":      {3260, "\x43\x87" + strings.Repeat("\x00", 46), "iscsi"},
		"rsync":      {873, "@RSYNCD: 31.0\n", "rsync"},
		"git":        {9418, "0032git-upload-pack /x\x00host=y\x00", "git"},
		"irc":        {6667, "NICK me\r\nUSER me 0 * :me\r\n", "irc"},
		"xmpp":       {5222, "<?xml version='1.0'?><stream:stream to='x' xmlns='jabber:client'>", "xmpp"},
		"whatsapp":   {5222, "WA\x06\x03\x00\x00", "whatsapp"},
		"socks5":     {1080, "\x05\x02\x00\x02", "socks"},
		"socks4":     {1080, "\x04\x01\x00\x50\x01\x02\x03\x04\x00", "socks"},
		"x11":        {6000, "l\x00\x0b\x00\x00\x00", "x11"},
		"winrm":      {5985, "POST /wsman HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n", "winrm"},
		"printer":    {9100, "\x1b%-12345X@PJL\r\n", "printing"},
		"modbus":     {502, "\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01", "modbus"},
		"s7":         {102, "\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x01\x00\xc0\x01\x0a", "s7"},
		"opc ua":     {4840, "HELF\x20\x00\x00\x00", "opc-ua"},
		"dnp3":       {20000, "\x05\x64\x05\xc0\x01\x00\x00\x04\xe9\x21", "dnp3"},
		"iec 104":    {2404, "\x68\x04\x07\x00\x00\x00", "iec-104"},
		"dicom":      {104, "\x01\x00\x00\x00\x00\x44\x00\x01\x00\x00" + strings.Repeat("x", 64), "dicom"},
		"hl7":        {2575, "\x0bMSH|^~\\&|", "hl7"},
		"bgp":        {179, strings.Repeat("\xff", 16) + "\x00\x1d\x01\x04", "bgp"},
		"pptp":       {1723, "\x00\x9c\x00\x01\x1a\x2b\x3c\x4d\x00\x01\x00\x00", "pptp"},
		"mining":     {3333, `{"id":1,"method":"mining.subscribe","params":[]}` + "\n", "crypto-mining"},
		"bitcoin":    {8333, "\xf9\xbe\xb4\xd9version", "bitcoin"},
		"minecraft":  {25565, "\x0a\x00\xf6\x05\x03a.b\x63\xdd\x02", "minecraft"},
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
	for want, b := range map[string]string{"mysql": "\x0a\x00\x00\x00\x0a8.4.0\x00\x01\x02\x03", "nats": `INFO {"server_id":"x"}`, "svn": "( success ( 2 2 ( ) ", "": "hello"} {
		if r, _ := c.NewFlow(TCP, 4000).Add(false, 1, []byte(b)); r.App != want {
			t.Errorf("greeting of %q: %q", want, r.App)
		}
	}
	// Close to a known protocol, but something else.
	for _, b := range []string{"\x05\x01\x47", "\x05", "\x04\x01", "{\"login\":1}", "\x00\x00\x00\x08abcd", "\x30\x03abc", "WAIT", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"} {
		if r, ok := c.NewFlow(TCP, 4000).Add(true, 1, []byte(b)); ok {
			t.Errorf("%q: %v", b, r)
		}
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
		"ldap":      {389, "\x30\x0c\x02\x01\x01\x63\x07\x04\x00\x0a\x01\x00\x0a\x01", "ldap"},
		"kerberos":  {88, "\x6a\x81\x02\x30\x00", "kerberos"},
		"snmp":      {161, "\x30\x26\x02\x01\x01\x04\x06public", "snmp"},
		"syslog":    {514, "<34>Oct 11 host x", "syslog"},
		"radius":    {1812, "\x01\x01\x00\x14" + strings.Repeat("x", 16), "radius"},
		"tftp":      {69, "\x00\x01file\x00octet\x00", "tftp"},
		"dhcp":      {67, pad("\x01\x01\x06", 236) + "\x63\x82\x53\x63", "dhcp"},
		"l2tp":      {1701, "\xc8\x02\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x00", "l2tp"},
		"vxlan":     {4789, "\x08\x00\x00\x00\x00\x00\x01\x00", "vxlan"},
		"ssdp":      {1900, "M-SEARCH * HTTP/1.1\r\n", "device-discovery"},
		"netflow":   {2055, pad("\x00\x09", 20), "netflow"},
		"bacnet":    {47808, "\x81\x0a\x00\x04", "bacnet"},
		"knx":       {3671, "\x06\x10\x02\x01\x00\x06", "knx"},
		"coap":      {5683, "\x40\x01\x00\x01", "coap"},
		"steam":     {27015, "\xff\xff\xff\xffTSource Engine Query\x00", "steam"},
		"ike":       {500, pad("1234567812345678\x21\x20\x22\x08", 28), "ipsec"},
	} {
		if r, ok := c.NewFlow(UDP, x.port).Add(true, 0, []byte(x.data)); !ok || r.App != x.app {
			t.Errorf("%s: %v %v", name, r, ok)
		}
	}
}

func TestOtherProtocols(t *testing.T) {
	c := New(nil)
	for proto, want := range map[uint8]string{ICMP: "ping", ESP: "ipsec", GRE: "gre", 132: Unknown} {
		if r, ok := c.NewFlow(proto, 0).Add(true, 0, nil); !ok || r.App != want {
			t.Errorf("%d: %v %v", proto, r, ok)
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
