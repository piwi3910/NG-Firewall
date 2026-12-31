package apps

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// Transport protocols by their number in IP.
const (
	ICMP   = 1
	TCP    = 6
	UDP    = 17
	GRE    = 47
	ESP    = 50
	AH     = 51
	ICMPv6 = 58
)

const (
	// maxPackets with data are looked at before a connection counts as
	// unknown.
	maxPackets = 12
	// maxHello is more than any browser sends before the server answers.
	maxHello = 16 << 10
)

// Result is what is known about a connection.
type Result struct {
	App  string
	Host string // name of the server, when the client told it
}

// Flow collects the first data of one connection.
type Flow struct {
	catalog *Catalog
	proto   uint8
	port    uint16 // of the server
	packets int
	client  stream
	quic    *quicFlow
	server  string // app that the server's greeting suggests
}

// NewFlow starts looking at a connection to port.
func (c *Catalog) NewFlow(proto uint8, port uint16) *Flow {
	return &Flow{catalog: c, proto: proto, port: port}
}

// stream puts the segments of a client in order.
type stream struct {
	started bool
	first   uint32
	data    []byte
	later   map[uint32][]byte
}

func (s *stream) add(seq uint32, b []byte) {
	if !s.started {
		s.started, s.first = true, seq
	}
	at := int(int32(seq - s.first))
	if at < 0 || at > maxHello {
		return
	}
	if at > len(s.data) {
		if s.later == nil {
			s.later = map[uint32][]byte{}
		}
		if len(s.later) < maxPackets {
			s.later[seq] = bytes.Clone(b)
		}
		return
	}
	if at+len(b) > len(s.data) {
		s.data = append(s.data[:at], b...)
	}
	for q, l := range s.later {
		if int(int32(q-s.first)) <= len(s.data) {
			delete(s.later, q)
			s.add(q, l)
			return
		}
	}
}

// Add looks at a packet. It reports false while more data is needed. seq is the
// TCP sequence number of the first byte of data.
func (f *Flow) Add(fromClient bool, seq uint32, data []byte) (Result, bool) {
	switch f.proto {
	case ICMP, ICMPv6:
		return Result{App: "ping"}, true
	case ESP, AH:
		return Result{App: "ipsec"}, true
	case GRE:
		return Result{App: "gre"}, true
	case TCP, UDP:
	default:
		return Result{App: Unknown}, true
	}
	if len(data) == 0 {
		return Result{}, false
	}
	f.packets++
	var r Result
	var ok bool
	switch {
	case f.proto == UDP:
		r, ok = f.udp(fromClient, data)
	case fromClient:
		f.client.add(seq, data)
		r, ok = f.tcp()
	default:
		// The client decides. A greeting only helps to understand it.
		if f.server == "" {
			f.server = greeting(f.port, data)
		}
		if f.server != "" && !f.client.started {
			r, ok = Result{App: f.server}, true
		}
	}
	if ok {
		if a, found := f.catalog.ByHost(r.Host); found {
			r.App = a.Name
		} else if f.catalog.own[r.App] {
			r.App = Unknown // only its domains make an own app
		}
		return r, true
	}
	if f.packets >= maxPackets || len(f.client.data) >= maxHello {
		return Result{App: Unknown}, true
	}
	return Result{}, false
}

// greeting recognizes protocols where the server speaks first.
func greeting(port uint16, b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("SSH-")):
		return "ssh"
	case bytes.HasPrefix(b, []byte("RFB 00")):
		return "vnc"
	case bytes.HasPrefix(b, []byte("+OK")):
		return "pop3"
	case bytes.HasPrefix(b, []byte("* OK")):
		return "imap"
	case bytes.HasPrefix(b, []byte("220")) && bytes.Contains(b, []byte("FTP")):
		return "ftp"
	case bytes.HasPrefix(b, []byte("220")) && bytes.Contains(b, []byte("SMTP")):
		return "smtp"
	case isTelnet(b):
		return "telnet"
	}
	return tcpServer(port, b)
}

func isTelnet(b []byte) bool { return len(b) >= 3 && b[0] == 0xff && b[1] >= 0xfb && b[1] <= 0xfe }

// tlsPorts tell what encrypted connections without a known server name are.
var tlsPorts = map[uint16]string{853: "dns-encrypted", 465: "smtp", 993: "imap", 995: "pop3", 990: "ftp", 5061: "sip", 5349: "stun", 8883: "mqtt", 1194: "openvpn",
	636: "ldap", 3269: "ldap", 563: "nntp", 2083: "radius", 4460: "ntp", 5671: "amqp", 5986: "winrm", 6514: "syslog", 6697: "irc", 64738: "mumble"}

// alpn tells what encrypted connections are by the protocol they ask for.
var alpn = map[string]string{"dot": "dns-encrypted", "imap": "imap", "pop3": "pop3", "ftp": "ftp", "mqtt": "mqtt", "x-amzn-mqtt-ca": "mqtt", "irc": "irc", "ntske/1": "ntp",
	"postgresql": "postgresql", "tds/8.0": "mssql", "xmpp-client": "xmpp", "xmpp-server": "xmpp", "smb": "smb", "coap": "coap", "stun.turn": "stun", "stun.nat-discovery": "stun", "radius/1.1": "radius"}

func (f *Flow) tcp() (Result, bool) {
	b := f.client.data
	if len(b) == 0 {
		return Result{}, false
	}
	if b[0] == 0x16 {
		h, state := ParseClientHello(b)
		switch state {
		case HelloPartial:
			return Result{}, false
		case HelloFound:
			app := tlsPorts[f.port]
			for _, p := range h.ALPN {
				if alpn[p] != "" {
					app = alpn[p]
				}
			}
			if app == "" {
				app = "web"
			}
			return Result{app, h.ServerName}, true
		}
	}
	if r, ok, more := text(b); ok || more {
		return r, ok
	}
	has := func(s string) bool { return bytes.HasPrefix(b, []byte(s)) }
	is := func(app string) (Result, bool) { return Result{App: app}, true }
	switch {
	case has("SSH-"):
		return is("ssh")
	case has("\x13BitTorrent protocol"):
		return is("bittorrent")
	case len(b) >= 6 && b[0] == 3 && b[1] == 0 && b[5] == 0xe0 && f.port != 102:
		return is("rdp")
	case len(b) >= 8 && b[0] == 0 && (b[4] == 0xff || b[4] == 0xfe) && string(b[5:8]) == "SMB":
		return is("smb")
	case len(b) >= 9 && b[0] == 0x10 && (bytes.Contains(b[:9], []byte("\x00\x04MQTT")) || bytes.Contains(b[:9], []byte("\x00\x06MQ"))):
		return is("mqtt")
	case has("RFB 00"):
		return is("vnc")
	case f.port == 1935 && b[0] == 3:
		return is("rtmp")
	case len(b) >= 16 && int(binary.BigEndian.Uint16(b))+2 == len(b) && b[2] == 0x38:
		return is("openvpn")
	case f.port == 53 && len(b) > 14 && isDNS(b[2:]):
		return is("dns")
	case isTelnet(b):
		return is("telnet")
	case has("EHLO ") || has("HELO ") || has("LHLO "):
		return is("smtp")
	}
	if app := tcpClient(f.port, b); app != "" {
		return is(app)
	}
	if f.server != "" {
		return is(f.server)
	}
	switch {
	case f.port == 21 && (has("USER ") || has("AUTH ") || has("FEAT")):
		return is("ftp")
	case f.port == 110 && (has("USER ") || has("CAPA") || has("STLS") || has("AUTH")):
		return is("pop3")
	case f.port == 143:
		return is("imap")
	}
	return Result{}, false
}

var methods = []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "PRI * HTTP/2", "REGISTER ", "INVITE ", "SUBSCRIBE ", "DESCRIBE ", "SETUP ", "PROPFIND "}

// text recognizes protocols that begin with a request in the style of HTTP.
// more says that the request is not complete yet.
func text(b []byte) (r Result, ok, more bool) {
	known := false
	for _, m := range methods {
		n := min(len(m), len(b))
		if string(b[:n]) == m[:n] {
			known, more = known || n == len(m), true
		}
	}
	if !known {
		return Result{}, false, more
	}
	line, rest, ended := bytes.Cut(b, []byte("\n"))
	if !ended {
		return Result{}, false, len(b) < maxHello
	}
	words := strings.Fields(string(line))
	version := words[len(words)-1]
	switch {
	case strings.HasPrefix(version, "SIP/"):
		return Result{App: "sip"}, true, false
	case strings.HasPrefix(version, "RTSP/"):
		return Result{App: "rtsp"}, true, false
	case !strings.HasPrefix(version, "HTTP/"):
		return Result{}, false, false
	}
	if strings.Contains(string(line), "info_hash=") {
		return Result{App: "bittorrent"}, true, false
	}
	r = Result{App: "web"}
	if strings.HasPrefix(words[1%len(words)], "/wsman") {
		r.App = "winrm"
	}
	if words[0] == "CONNECT" && len(words) > 1 {
		r.Host = hostOnly(words[1])
		return r, true, false
	}
	for {
		line, rest, ended = bytes.Cut(rest, []byte("\n"))
		if !ended {
			return Result{}, false, true
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			return r, true, false
		}
		name, value, _ := strings.Cut(string(line), ":")
		if strings.EqualFold(name, "host") {
			r.Host = hostOnly(strings.TrimSpace(value))
			return r, true, false
		}
	}
}

func hostOnly(s string) string {
	if i := strings.LastIndexByte(s, ':'); i >= 0 && !strings.HasSuffix(s, "]") {
		s = s[:i]
	}
	return s
}

func isDNS(b []byte) bool {
	return len(b) >= 12 && b[2]&0x70 == 0 && binary.BigEndian.Uint16(b[4:]) == 1 && (b[2]&0x80 != 0 || binary.BigEndian.Uint16(b[6:]) == 0)
}

func (f *Flow) udp(fromClient bool, b []byte) (Result, bool) {
	is := func(app string) (Result, bool) { return Result{App: app}, true }
	has := func(s string) bool { return bytes.HasPrefix(b, []byte(s)) }
	if fromClient {
		if f.quic == nil && isQUIC(b) {
			f.quic = &quicFlow{}
		}
		if f.quic != nil {
			f.quic.add(b)
			h, state := ParseClientHelloMessage(f.quic.stream())
			switch {
			case state == HelloFound:
				app := "web"
				for _, p := range h.ALPN {
					if p == "doq" {
						app = "dns-encrypted"
					}
				}
				return Result{app, h.ServerName}, true
			case state == HelloBad || f.quic.bad:
				return is("web")
			}
			return Result{}, false
		}
	}
	switch {
	case f.port == 53 && isDNS(b):
		return is("dns")
	case f.port == 123 && len(b) >= 48 && b[0]&7 >= 1 && b[0]&7 <= 5:
		return is("ntp")
	case len(b) >= 20 && b[0] < 4 && binary.BigEndian.Uint32(b[4:]) == 0x2112a442:
		return is("stun")
	case has("TS\xf0\x9f\x92\xac"):
		return is("tailscale")
	case len(b) == 148 && binary.LittleEndian.Uint32(b) == 1:
		return is("wireguard")
	case has("d1:ad2:id20:") || has("d1:rd2:id20:"), len(b) >= 16 && binary.BigEndian.Uint64(b) == 0x41727101980,
		len(b) >= 20 && b[0] == 0x41 && b[1] <= 2 && binary.BigEndian.Uint32(b[16:]) == 0x00010000:
		return is("bittorrent")
	case len(b) >= 14 && b[0] == 0x38 && (f.port == 1194 || b[9] == 0 && binary.BigEndian.Uint32(b[10:]) == 0):
		return is("openvpn")
	case isIKE(f.port, b):
		return is("ipsec")
	case len(b) >= 13 && b[0] == 0x16 && b[1] == 0xfe && (b[2] == 0xff || b[2] == 0xfd):
		return is("stun")
	}
	if r, ok, _ := text(b); ok && r.App == "sip" {
		return r, true
	}
	if app := udpProtocol(f.port, b); fromClient && app != "" {
		return is(app)
	}
	return Result{}, false
}

func isIKE(port uint16, b []byte) bool {
	if port == 4500 && len(b) > 4 {
		if binary.BigEndian.Uint32(b) != 0 {
			return true // ESP in UDP
		}
		b = b[4:]
	}
	return (port == 500 || port == 4500) && len(b) >= 28 && (b[17] == 0x20 || b[17] == 0x10)
}
