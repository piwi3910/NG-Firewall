package discover

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/dns/dnsmessage"
)

// answers are what a device tells about itself.
type answers struct {
	Name, Model, Maker, About string
	Services                  []string
}

// Every question goes straight to the device and never to a group. So the
// answer belongs to a connection that the firewall opened, and no rule has to
// let strangers in.

// patience is how long a device may take to answer.
const patience = 2 * time.Second

// clean takes away what does not belong in a name. Devices can send anything.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80])
	}
	return s
}

// through makes sockets that only use one interface. Networks in different
// VRFs can have the same addresses.
func through(iface string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
		}); cerr != nil {
			return cerr
		}
		return err
	}
}

func dialer(iface string) *net.Dialer {
	d := &net.Dialer{Timeout: patience}
	if iface != "" {
		d.Control = through(iface)
	}
	return d
}

// talk sends packets to a port and gives each answer to f, until it has enough.
func talk(ctx context.Context, iface, to string, packets [][]byte, f func([]byte) (enough bool)) {
	c, err := dialer(iface).DialContext(ctx, "udp", to)
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(patience))
	for _, p := range packets {
		if _, err := c.Write(p); err != nil {
			return
		}
	}
	b := make([]byte, 9000)
	for range 20 {
		n, err := c.Read(b)
		if err != nil || f(b[:n]) {
			return
		}
	}
}

// ports are where devices listen. Tests change them.
type ports struct{ mdns, ssdp, netbios string }

var usual = ports{"5353", "1900", "137"}

func ask(ctx context.Context, iface string, a netip.Addr, p ports) answers {
	var out answers
	to := func(port string) string { return net.JoinHostPort(a.String(), port) }
	askMDNS(ctx, iface, a, to(p.mdns), &out)
	askSSDP(ctx, iface, a, to(p.ssdp), &out)
	if out.Name == "" {
		talk(ctx, iface, to(p.netbios), [][]byte{netbiosQuestion}, func(b []byte) bool {
			out.Name = netbiosName(b)
			return true
		})
	}
	return out
}

// detailed are the services whose details have a good name or a model.
var detailed = []string{"_googlecast._tcp.local.", "_airplay._tcp.local.", "_ipp._tcp.local.", "_hap._tcp.local.", "_raop._tcp.local.", "_device-info._tcp.local.", "_androidtvremote2._tcp.local."}

func mdnsQuestion(names ...string) []byte {
	m := dnsmessage.Message{}
	for _, n := range names {
		name, err := dnsmessage.NewName(n)
		if err == nil {
			m.Questions = append(m.Questions, dnsmessage.Question{Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET})
		}
	}
	b, _ := m.Pack()
	return b
}

func reverse(a netip.Addr) string {
	b := a.As4()
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0])
}

func askMDNS(ctx context.Context, iface string, a netip.Addr, to string, out *answers) {
	const list = "_services._dns-sd._udp.local."
	host, friendly, instance := "", "", ""
	read := func(b []byte) bool {
		var m dnsmessage.Message
		if m.Unpack(b) != nil || !m.Response {
			return false
		}
		for _, r := range slices.Concat(m.Answers, m.Additionals) {
			name := r.Header.Name.String()
			switch x := r.Body.(type) {
			case *dnsmessage.PTRResource:
				v := x.PTR.String()
				switch {
				case strings.EqualFold(name, list):
					if s := clean(strings.TrimSuffix(v, ".local.")); s != "" && len(out.Services) < 40 && !slices.Contains(out.Services, s) {
						out.Services = append(out.Services, s)
					}
				case strings.HasSuffix(name, ".arpa."):
					host = clean(strings.TrimSuffix(strings.TrimSuffix(v, "."), ".local"))
				case slices.Contains(detailed, strings.ToLower(name)):
					if i, ok := strings.CutSuffix(strings.ToLower(v), "."+strings.ToLower(name)); ok && instance == "" {
						instance = clean(v[:len(i)])
						// Speakers put their hardware address in front.
						if _, n, ok := strings.Cut(instance, "@"); ok {
							instance = n
						}
					}
				}
			case *dnsmessage.TXTResource:
				for _, t := range x.TXT {
					k, v, _ := strings.Cut(t, "=")
					v = clean(v)
					if v == "" {
						continue
					}
					switch strings.ToLower(k) {
					case "fn":
						friendly = v
					case "ty", "md", "model", "am":
						if out.Model == "" || k == "ty" {
							out.Model = v
						}
					}
				}
			}
		}
		return false
	}
	talk(ctx, iface, to, [][]byte{mdnsQuestion(reverse(a)), mdnsQuestion(list), mdnsQuestion(detailed...)}, read)
	switch {
	case friendly != "":
		out.Name = friendly
	case host != "" && !strings.Contains(host, "-"+strings.ReplaceAll(a.String(), ".", "-")):
		out.Name = host
	default:
		out.Name = instance
	}
}

func askSSDP(ctx context.Context, iface string, a netip.Addr, to string, out *answers) {
	location := ""
	q := "M-SEARCH * HTTP/1.1\r\nHOST: " + to + "\r\nMAN: \"ssdp:discover\"\r\nST: upnp:rootdevice\r\n\r\n"
	talk(ctx, iface, to, [][]byte{[]byte(q)}, func(b []byte) bool {
		r, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
		if err != nil {
			return false
		}
		r.Body.Close()
		location = r.Header.Get("Location")
		return location != ""
	})
	if location == "" {
		return
	}
	d, err := describe(ctx, iface, a, location)
	if err != nil {
		return
	}
	if out.Name == "" {
		out.Name = clean(d.FriendlyName)
	}
	if out.Model == "" {
		out.Model = clean(d.ModelName)
	}
	out.Maker, out.About = clean(d.Manufacturer), clean(d.DeviceType)
}

type description struct {
	FriendlyName string `xml:"friendlyName"`
	Manufacturer string `xml:"manufacturer"`
	ModelName    string `xml:"modelName"`
	DeviceType   string `xml:"deviceType"`
}

// describe reads the description that a device offers. It must be on the
// device itself, so nobody can make the firewall ask others.
func describe(ctx context.Context, iface string, a netip.Addr, location string) (description, error) {
	u, err := url.Parse(location)
	if err != nil || u.Scheme != "http" || u.Hostname() != a.String() {
		return description{}, errors.New("the description is somewhere else")
	}
	c := http.Client{
		Timeout:       2 * patience,
		Transport:     &http.Transport{DialContext: dialer(iface).DialContext, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return description{}, err
	}
	res, err := c.Do(r)
	if err != nil {
		return description{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return description{}, errors.New(res.Status)
	}
	var doc struct {
		Device description `xml:"device"`
	}
	err = xml.NewDecoder(io.LimitReader(res.Body, 256<<10)).Decode(&doc)
	return doc.Device, err
}

// netbiosQuestion asks a Windows computer for its names.
var netbiosQuestion = slices.Concat(
	[]byte{0x4e, 0x47, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20}, []byte("CK"+strings.Repeat("A", 30)), []byte{0, 0, 0x21, 0, 1})

// netbiosName finds the name of the computer in an answer.
func netbiosName(b []byte) string {
	// A header, the name that was asked for, type, class, time and length.
	const names = 12 + 34 + 4 + 4 + 2
	if len(b) <= names || b[0] != netbiosQuestion[0] || b[1] != netbiosQuestion[1] || b[2]&0x80 == 0 {
		return ""
	}
	n, b := int(b[names]), b[names+1:]
	for ; n > 0 && len(b) >= 18; n, b = n-1, b[18:] {
		const group = 0x80
		if b[15] == 0 && b[16]&group == 0 {
			return clean(string(b[:15]))
		}
	}
	return ""
}
