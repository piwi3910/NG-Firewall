package forward

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	ftpIdle = 10 * time.Minute // how long a control connection may be quiet
	ftpLine = 4096
	// ftpReply is how long a server may take for an answer.
	ftpReply = 2 * time.Minute
)

var (
	errFTP     = errors.New("this is not FTP")
	errFTPData = errors.New("the server did not open a connection for the file, or a policy of the firewall does not allow it")
)

// line reads one line without its end.
func line(b *bufio.Reader) (string, error) {
	s, err := b.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			err = errFTP
		}
		return "", err
	}
	return strings.TrimRight(string(s), "\r\n"), nil
}

// ftpServer is the connection to a server.
type ftpServer struct {
	p    *Proxy
	c    client
	conn net.Conn
	b    *bufio.Reader
	host string // where it is
}

// openFTP connects to a server and waits for its greeting.
func (p *Proxy) openFTP(ctx context.Context, c client, host, port string) (*ftpServer, error) {
	x, err := p.connect(ctx, c, host, port)
	if err != nil {
		return nil, err
	}
	s := &ftpServer{p: p, c: c, conn: x, b: bufio.NewReaderSize(x, ftpLine), host: host}
	if a, ok := x.RemoteAddr().(*net.TCPAddr); ok {
		s.host = a.AddrPort().Addr().Unmap().String()
	}
	code, _, err := s.reply()
	if err == nil && code != 220 {
		err = errors.New("the server does not take connections now")
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *ftpServer) close() { _ = s.conn.Close() }

// reply reads an answer, which can have several lines.
func (s *ftpServer) reply() (code int, lines []string, err error) {
	_ = s.conn.SetReadDeadline(time.Now().Add(ftpReply))
	for size := 0; size < 256<<10; {
		l, err := line(s.b)
		if err != nil {
			return 0, nil, err
		}
		size += len(l)
		lines = append(lines, l)
		if len(lines) == 1 {
			if len(l) < 3 {
				return 0, nil, errFTP
			}
			if code, err = strconv.Atoi(l[:3]); err != nil || code < 100 || code > 599 {
				return 0, nil, errFTP
			}
			if len(l) == 3 || l[3] != '-' {
				return code, lines, nil
			}
		} else if strings.HasPrefix(l, lines[0][:3]) && (len(l) == 3 || l[3] == ' ') {
			return code, lines, nil
		}
	}
	return 0, nil, errFTP
}

func (s *ftpServer) ask(command string) (code int, lines []string, err error) {
	_ = s.conn.SetWriteDeadline(time.Now().Add(ftpReply))
	if _, err = io.WriteString(s.conn, command+"\r\n"); err != nil {
		return 0, nil, err
	}
	return s.reply()
}

func (s *ftpServer) login(user, password string) error {
	if strings.ContainsAny(user+password, "\r\n\x00") {
		return errNobody
	}
	code, _, err := s.ask("USER " + user)
	if err == nil && code == 331 {
		code, _, err = s.ask("PASS " + password)
	}
	if err == nil && code != 230 && code != 202 {
		err = errors.New("the server does not take this name and password")
	}
	return err
}

// passive opens a connection for a file. It goes to the same server, whatever
// address that says.
func (s *ftpServer) passive() (net.Conn, error) {
	port := 0
	if code, l, err := s.ask("EPSV"); err != nil {
		return nil, err
	} else if code == 229 {
		port = epsvPort(l[0])
	}
	if port == 0 {
		code, l, err := s.ask("PASV")
		if err != nil {
			return nil, err
		}
		if code == 227 {
			if a, ok := sixNumbers(l[0][3:]); ok {
				port = int(a.Port())
			}
		}
	}
	if port < 1024 {
		return nil, errFTPData
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectWithin)
	defer cancel()
	c, err := s.p.connect(ctx, s.c, s.host, strconv.Itoa(port))
	if err != nil {
		return nil, errFTPData
	}
	return c, nil
}

// epsvPort reads an answer such as 229 Entering Extended Passive Mode (|||6446|).
func epsvPort(s string) int {
	_, s, ok := strings.Cut(s, "(")
	if !ok || len(s) < 5 {
		return 0
	}
	f := strings.Split(s, s[:1])
	if len(f) < 5 {
		return 0
	}
	n, err := strconv.Atoi(f[3])
	if err != nil || n > 65535 {
		return 0
	}
	return n
}

// sixNumbers reads an address and port such as 192,0,2,1,18,52.
func sixNumbers(s string) (netip.AddrPort, bool) {
	start := strings.IndexFunc(s, func(r rune) bool { return r >= '0' && r <= '9' })
	if start < 0 {
		return netip.AddrPort{}, false
	}
	f := strings.Split(strings.TrimRight(s[start:], "). \t"), ",")
	if len(f) != 6 {
		return netip.AddrPort{}, false
	}
	var n [6]byte
	for i := range f {
		x, err := strconv.ParseUint(strings.TrimSpace(f[i]), 10, 8)
		if err != nil {
			return netip.AddrPort{}, false
		}
		n[i] = byte(x)
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(n[:4])), uint16(n[4])<<8|uint16(n[5])), true
}

// send answers a web request with a file or a list of files.
func (s *ftpServer) send(w http.ResponseWriter, r *http.Request, where string) {
	no := func(err error) { s.p.failed502(w, err) }
	if strings.ContainsAny(where, "\r\n\x00") {
		page(w, http.StatusBadRequest, "Not a file", errors.New("the name of the file has characters that are not possible"))
		return
	}
	if _, _, err := s.ask("TYPE I"); err != nil {
		no(err)
		return
	}
	list := where == "" || strings.HasSuffix(where, "/")
	command := "RETR " + where
	if list {
		if command = "LIST"; where != "" {
			if code, _, err := s.ask("CWD " + strings.TrimSuffix(where, "/")); err != nil || code/100 != 2 {
				page(w, http.StatusNotFound, "Not found", errors.New("the server has no such directory"))
				return
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		kind := mime.TypeByExtension(path.Ext(where))
		if kind == "" {
			kind = "application/octet-stream"
		}
		w.Header().Set("Content-Type", kind)
		if code, l, err := s.ask("SIZE " + where); err == nil && code == 213 {
			if n, err := strconv.ParseInt(strings.TrimSpace(l[0][3:]), 10, 64); err == nil && n >= 0 {
				w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
			}
		}
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fail := func(code int, title string, err error) {
		w.Header().Del("Content-Length")
		page(w, code, title, err)
	}
	if r.Method == http.MethodHead {
		return
	}
	what := "ftp://" + r.URL.Host + "/" + where
	data, err := s.passive()
	if err != nil {
		fail(http.StatusBadGateway, "Not reached", err)
		return
	}
	defer data.Close()
	code, _, err := s.ask(command)
	if err != nil || code/100 != 1 && code/100 != 2 {
		fail(http.StatusNotFound, "Not found", errors.New("the server has no such file, or does not give it to you"))
		return
	}
	var from io.Reader = data
	if types := s.p.settings.Load().FileTypes; len(types) > 0 && !list {
		_ = data.SetReadDeadline(time.Now().Add(ftpReply))
		ext, rest, err := begin(types, path.Base(where), "", data, true, nil)
		_ = data.SetReadDeadline(time.Time{})
		if ext != "" {
			fail(http.StatusForbidden, "Blocked", s.p.refuse(s.c, what, whyFile(ext)))
			return
		} else if err != nil {
			fail(http.StatusBadGateway, "Not reached", err)
			return
		}
		from = rest
	}
	if _, err := io.Copy(w, from); err != nil {
		panic(http.ErrAbortHandler) // so that half a file does not look whole
	}
	_ = data.Close()
	if code/100 == 1 {
		if code, _, err := s.reply(); err != nil || code/100 != 2 {
			panic(http.ErrAbortHandler)
		}
	}
}

// What clients of the FTP proxy can ask for. Anything else is refused, such as
// encryption, which the proxy could not look through to find the files.
var (
	ftpPlain = words("PASS ACCT CWD XCWD CDUP XCUP PWD XPWD TYPE STRU MODE SIZE MDTM MLST STAT HELP NOOP SYST ALLO REST OPTS CLNT LANG FEAT QUIT")
	ftpMoves = words("RETR LIST NLST MLSD STOR STOU APPE")
	ftpWrite = words("STOR STOU APPE DELE RMD XRMD MKD XMKD RNFR RNTO MFMT MFCT MFF SITE")
	ftpNamed = words("RETR STOR APPE RNTO")
)

func words(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(s) {
		out[w] = true
	}
	return out
}

// ftpClient is someone who uses the FTP proxy.
type ftpClient struct {
	p    *Proxy
	c    client
	conn net.Conn
	b    *bufio.Reader
	// How the client wants the next file: it connects to listener, or waits at
	// target.
	listener *net.TCPListener
	target   netip.AddrPort
}

func (f *ftpClient) say(lines ...string) error {
	_ = f.conn.SetWriteDeadline(time.Now().Add(ftpReply))
	_, err := io.WriteString(f.conn, strings.Join(lines, "\r\n")+"\r\n")
	return err
}

// command reads what the client wants.
func (f *ftpClient) command() (verb, rest string, err error) {
	_ = f.conn.SetReadDeadline(time.Now().Add(ftpIdle))
	l, err := line(f.b)
	if err != nil {
		return "", "", err
	}
	// Some clients send signs of Telnet before they stop a transfer.
	l = strings.TrimLeftFunc(l, func(r rune) bool { return r > 'z' || r < 'A' })
	verb, rest, _ = strings.Cut(l, " ")
	if strings.ContainsAny(rest, "\r\x00") {
		return "", "", errFTP
	}
	return strings.ToUpper(verb), rest, nil
}

// ftp serves one client of the FTP proxy.
func (p *Proxy) ftp(x net.Conn, c client) {
	defer x.Close()
	f := &ftpClient{p: p, c: c, conn: x, b: bufio.NewReaderSize(x, ftpLine)}
	defer f.noData()
	if f.say("220 Proxy of Kuvryn Guard. Sign in as user@server") != nil {
		return
	}
	var s *ftpServer
	for s == nil {
		verb, rest, err := f.command()
		if err != nil {
			return
		}
		switch verb {
		case "USER":
			s, err = f.choose(rest)
			if err != nil {
				err = f.say("530 " + sentence(err))
			}
		case "QUIT":
			_ = f.say("221 Goodbye")
			return
		case "AUTH", "FEAT":
			err = f.say("502 Not here")
		default:
			err = f.say("530 Say who you are and which server you want, as USER user@server")
		}
		if err != nil {
			return
		}
	}
	defer s.close()
	for {
		verb, rest, err := f.command()
		if err != nil || f.pass(s, verb, rest) != nil || verb == "QUIT" {
			return
		}
	}
}

func sentence(err error) string {
	s := err.Error()
	return strings.ToUpper(s[:1]) + s[1:]
}

// choose connects to the server in a name such as user@ftp.example.com:2121.
func (f *ftpClient) choose(name string) (*ftpServer, error) {
	at := strings.LastIndex(name, "@")
	if at < 1 {
		return nil, errors.New("sign in as user@server, for example anonymous@ftp.example.com")
	}
	if f.p.settings.Load().SignIn && !f.p.people.here(f.c.addr) {
		return nil, errors.New("open a page through the web proxy first and sign in there")
	}
	user, host, port := name[:at], name[at+1:], "21"
	if h, n, err := net.SplitHostPort(host); err == nil {
		host, port = h, n
	}
	host = strings.Trim(host, "[]")
	if err := f.p.filterHost(f.c, host, "ftp"); err != nil {
		return nil, err
	}
	s, err := f.p.openFTP(context.Background(), f.c, host, port)
	if err != nil {
		return nil, err
	}
	_, l, err := s.ask("USER " + user)
	if err == nil {
		err = f.say(l...)
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// pass handles one command. An error ends the session.
func (f *ftpClient) pass(s *ftpServer, verb, rest string) error {
	set := f.p.settings.Load()
	switch verb {
	case "PASV", "EPSV":
		return f.wait(verb, rest)
	case "PORT", "EPRT":
		return f.goTo(verb, rest)
	}
	switch {
	case !ftpPlain[verb] && !ftpMoves[verb] && !ftpWrite[verb]:
		return f.say("502 The proxy does not know this command, or does not allow it")
	case set.ReadOnly && ftpWrite[verb]:
		_ = f.p.refuse(f.c, "ftp://"+s.host+" "+verb+" "+rest, "the proxy only lets people read files with FTP")
		return f.say("550 The proxy only lets you read files")
	case ftpNamed[verb]:
		if end := blockedFile(set.Files, rest); end != "" {
			err := f.p.refuse(f.c, "ftp://"+s.host+"/"+strings.TrimPrefix(rest, "/"), whyFile(end))
			return f.say("550 " + sentence(err))
		}
	}
	command := strings.TrimSpace(verb + " " + rest)
	if ftpMoves[verb] {
		return f.move(s, verb, command)
	}
	code, l, err := s.ask(command)
	if err != nil {
		return err
	}
	if verb == "FEAT" {
		l = features(l)
	}
	for err = f.say(l...); err == nil && code/100 == 1; err = f.say(l...) {
		if code, l, err = s.reply(); err != nil {
			return err
		}
	}
	return err
}

// features leaves out what does not work through the proxy.
func features(l []string) []string {
	out := l[:0:0]
	for _, x := range l {
		word, _, _ := strings.Cut(strings.ToUpper(strings.TrimSpace(x)), " ")
		if word != "AUTH" && word != "PBSZ" && word != "PROT" && word != "HOST" && word != "SSCN" && word != "CCC" {
			out = append(out, x)
		}
	}
	return out
}

func (f *ftpClient) noData() {
	if f.listener != nil {
		_ = f.listener.Close()
	}
	f.listener, f.target = nil, netip.AddrPort{}
}

// wait opens a port for the next file.
func (f *ftpClient) wait(verb, rest string) error {
	f.noData()
	if strings.EqualFold(rest, "ALL") {
		return f.say("200 Good")
	}
	if !f.c.here.IsValid() || verb == "PASV" && !f.c.here.Is4() {
		return f.say("425 Use EPSV")
	}
	from, to := f.p.settings.Load().DataPorts[0], f.p.settings.Load().DataPorts[1]
	count := to - from + 1
	for i, first := 0, rand.IntN(max(count, 1)); i < count; i++ {
		port := from + (first+i)%count
		l, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(f.c.here, uint16(port))))
		if err != nil {
			continue
		}
		f.listener = l
		if verb == "EPSV" {
			return f.say(fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", port))
		}
		return f.say(fmt.Sprintf("227 Entering Passive Mode (%s,%d,%d)", strings.ReplaceAll(f.c.here.String(), ".", ","), port>>8, port&255))
	}
	return f.say("425 Too many files at the same time. Try again")
}

// goTo remembers where the client waits for the next file. That is only ever
// its own address.
func (f *ftpClient) goTo(verb, rest string) error {
	f.noData()
	var a netip.AddrPort
	ok := false
	if verb == "PORT" {
		a, ok = sixNumbers(rest)
	} else if len(rest) > 1 {
		if p := strings.Split(rest, rest[:1]); len(p) == 5 {
			ip, err := netip.ParseAddr(p[2])
			n, err2 := strconv.ParseUint(p[3], 10, 16)
			a, ok = netip.AddrPortFrom(ip, uint16(n)), err == nil && err2 == nil
		}
	}
	if !ok || a.Addr() != f.c.addr || a.Port() < 1024 {
		return f.say("501 Give an address of your own device")
	}
	f.target = a
	return f.say("200 Good")
}

// data opens the connection for a file with the client.
func (f *ftpClient) data() (net.Conn, error) {
	if f.target.IsValid() {
		return net.DialTimeout("tcp", f.target.String(), connectWithin)
	}
	if f.listener == nil {
		return nil, errFTPData
	}
	_ = f.listener.SetDeadline(time.Now().Add(greetWithin))
	for {
		c, err := f.listener.AcceptTCP()
		if err != nil {
			return nil, err
		}
		if a := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap(); a == f.c.addr {
			return c, nil
		}
		_ = c.Close()
	}
}

// move passes a file or a list of files on.
func (f *ftpClient) move(s *ftpServer, verb, command string) error {
	defer f.noData()
	if f.listener == nil && !f.target.IsValid() {
		return f.say("425 Use PASV or EPSV first")
	}
	there, err := s.passive()
	if err != nil {
		if !errors.Is(err, errFTPData) {
			return err
		}
		return f.say("425 " + sentence(err))
	}
	defer there.Close()
	code, l, err := s.ask(command)
	if err != nil {
		return err
	}
	if err = f.say(l...); err != nil || code/100 != 1 {
		return err
	}
	var refused error
	if here, err := f.data(); err == nil {
		to, from := here, there
		if verb == "STOR" || verb == "STOU" || verb == "APPE" {
			to, from = there, here
		}
		var file io.Reader = from
		if types := f.p.settings.Load().FileTypes; len(types) > 0 && (to == there || verb == "RETR") {
			name := strings.TrimSpace(strings.TrimPrefix(command, verb))
			_ = from.SetReadDeadline(time.Now().Add(ftpReply))
			var ext string
			ext, file, err = begin(types, path.Base(name), "", from, true, nil)
			_ = from.SetReadDeadline(time.Time{})
			if ext != "" {
				err = f.p.refuse(f.c, "ftp://"+s.host+"/"+strings.TrimPrefix(name, "/"), whyFile(ext))
				refused = err
			}
		}
		if err == nil {
			_, err = io.Copy(to, file)
		}
		_ = here.Close()
		if t, ok := there.(*net.TCPConn); ok && err != nil {
			_ = t.SetLinger(0) // so that the server notices that something is missing
		}
	}
	_ = there.Close()
	if _, l, err = s.reply(); err != nil {
		return err
	}
	if refused != nil {
		return f.say("550 " + sentence(refused))
	}
	return f.say(l...)
}
