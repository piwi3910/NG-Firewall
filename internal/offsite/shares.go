package offsite

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"path"
	"strings"
	"time"

	"github.com/cloudsoda/go-smb2"
	"github.com/jlaffaye/ftp"
	"github.com/willscott/go-nfs-client/nfs"
	"github.com/willscott/go-nfs-client/nfs/rpc"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

const connecting = 20 * time.Second

// under returns name in a folder that can be empty.
func under(folder, name string) string {
	if folder == "" {
		return name
	}
	return path.Join(folder, name)
}

// ---- FTP ----

// ftpData ends an encrypted connection in good order. What we never read, such as
// the tickets for later sessions, would else make the system cut it off, and the
// server takes that for a broken transfer.
type ftpData struct{ *tls.Conn }

func (c ftpData) Close() error {
	if c.CloseWrite() == nil {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.Copy(io.Discard, c.Conn)
	}
	return c.Conn.Close()
}

type ftpPlace struct{ c *ftp.ServerConn }

func openFTP(ctx context.Context, p api.BackupPlace) (place, error) {
	address := model.ServerAddress(model.Str(p.Server), "21")
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errors.New("the address is not valid")
	}
	// The library only heeds ctx while it connects, so the connections get its end.
	end, _ := ctx.Deadline()
	dial := func(network, address string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: connecting}).DialContext(ctx, network, address)
		if err == nil {
			err = c.SetDeadline(end)
		}
		return c, err
	}
	o := []ftp.DialOption{ftp.DialWithTimeout(connecting)}
	if p.Type == api.BackupPlaceTypeFtps {
		t := trust(model.Str(p.Certificate))
		t.ServerName = host
		// Many servers only take a data connection that continues the session of the first one.
		t.ClientSessionCache = tls.NewLRUClientSessionCache(4)
		// With a function of our own, the library leaves encryption to us, except
		// for the first connection when that begins without.
		plain, first := dial, port != "990"
		if first {
			o = append(o, ftp.DialWithExplicitTLS(t))
		} else {
			o = append(o, ftp.DialWithTLS(t))
		}
		dial = func(network, address string) (net.Conn, error) {
			c, err := plain(network, address)
			if err != nil || first {
				first = false
				return c, err
			}
			return ftpData{tls.Client(c, t)}, nil
		}
	}
	c, err := ftp.Dial(address, append(o, ftp.DialWithDialFunc(dial))...)
	if err != nil {
		return nil, ftpError(distrust(err))
	}
	if err := c.Login(model.Str(p.Username), model.Str(p.Password)); err != nil {
		_ = c.Quit()
		if code(err) == ftp.StatusNotLoggedIn {
			// Some say that they only want encryption this way.
			return nil, fmt.Errorf("the server does not accept the user name or password: %w", err)
		}
		return nil, ftpError(distrust(err))
	}
	if f := model.Str(p.Folder); f != "" {
		if err := c.ChangeDir(f); err != nil {
			_ = c.Quit()
			if code(err) == ftp.StatusFileUnavailable {
				return nil, fmt.Errorf("the folder %s does not exist", f)
			}
			return nil, ftpError(err)
		}
	}
	return &ftpPlace{c}, nil
}

func code(err error) int {
	var e *textproto.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return 0
}

func ftpError(err error) error {
	switch code(err) {
	case 0:
		return err
	case 500, 502, 504, 530, 534:
		return fmt.Errorf("the server offers no encryption, or wants another kind: %w", err)
	}
	return fmt.Errorf("the server answered: %w", err)
}

func (f *ftpPlace) put(_ context.Context, name string, data []byte) error {
	// As with SFTP, half a copy must not look whole.
	if err := f.c.Stor(name+".part", bytes.NewReader(data)); err != nil {
		return err
	}
	if f.c.Rename(name+".part", name) == nil {
		return nil
	}
	_ = f.c.Delete(name)
	return f.c.Rename(name+".part", name)
}

func (f *ftpPlace) list(context.Context) ([]string, error) {
	l, err := f.c.List("")
	var out []string
	for _, e := range l {
		out = append(out, path.Base(e.Name))
	}
	return out, err
}

func (f *ftpPlace) remove(_ context.Context, name string) error { return f.c.Delete(name) }

func (f *ftpPlace) close() { _ = f.c.Quit() }

// ---- SMB ----

type smbPlace struct {
	session *smb2.Session
	share   *smb2.Share
	folder  string
	stop    func()
}

// Answers of Windows, as in [MS-ERREF].
var smbErrors = map[uint32]string{
	0xC000006D: "the server does not accept the user name or password",
	0xC000006E: "the server does not let this user sign in",
	0xC0000064: "the server does not know this user",
	0xC000006A: "the server does not accept the user name or password",
	0xC0000071: "the password of this user is too old",
	0xC0000072: "this user is disabled",
	0xC0000234: "this user is locked",
	0xC00000CC: "the server has no shared folder with this name",
	0xC0000022: "the server does not let this user do that",
	0xC0000034: "the folder does not exist",
	0xC000003A: "the folder does not exist",
	0xC000007F: "the disk of the server is full",
}

func smbError(err error) error {
	var e *smb2.ResponseError
	if errors.As(err, &e) {
		if s := smbErrors[e.Code]; s != "" {
			return errors.New(s)
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		return errors.New(smbErrors[0xC0000034])
	}
	if errors.Is(err, os.ErrPermission) {
		return errors.New(smbErrors[0xC0000022])
	}
	return err
}

func openSMB(ctx context.Context, p api.BackupPlace) (place, error) {
	address := model.ServerAddress(model.Str(p.Server), "445")
	conn, err := (&net.Dialer{Timeout: connecting}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	// Ending the connection ends whatever waits for it.
	cancel := context.AfterFunc(ctx, func() { conn.Close() })
	stop := func() { cancel(); conn.Close() }
	user, domain := model.Str(p.Username), ""
	if d, u, ok := strings.Cut(user, `\`); ok {
		domain, user = d, u
	}
	d := &smb2.Dialer{
		// What we write must not be changed on the way, also when the server does not care.
		Negotiator: smb2.Negotiator{RequireMessageSigning: true},
		Initiator:  &smb2.NTLMInitiator{User: user, Password: model.Str(p.Password), Domain: domain},
	}
	session, err := d.DialConn(ctx, conn, address)
	if err != nil {
		stop()
		return nil, smbError(err)
	}
	session = session.WithContext(ctx)
	share, err := session.Mount(model.Str(p.Share))
	if err != nil {
		_ = session.Logoff()
		stop()
		return nil, smbError(err)
	}
	return &smbPlace{session, share.WithContext(ctx), strings.Trim(strings.ReplaceAll(model.Str(p.Folder), `\`, "/"), "/"), stop}, nil
}

func (s *smbPlace) put(_ context.Context, name string, data []byte) error {
	part, to := under(s.folder, name+".part"), under(s.folder, name)
	if err := s.share.WriteFile(part, data, 0o600); err != nil {
		return smbError(err)
	}
	if s.share.Rename(part, to) == nil {
		return nil
	}
	_ = s.share.Remove(to)
	return smbError(s.share.Rename(part, to))
}

func (s *smbPlace) list(context.Context) ([]string, error) {
	l, err := s.share.ReadDir(s.folder)
	var out []string
	for _, f := range l {
		out = append(out, f.Name())
	}
	return out, smbError(err)
}

func (s *smbPlace) remove(_ context.Context, name string) error {
	return smbError(s.share.Remove(under(s.folder, name)))
}

func (s *smbPlace) close() {
	_ = s.share.Umount()
	_ = s.session.Logoff()
	s.stop()
}

// ---- NFS ----

// nfsPlace speaks version 3 by itself, so the firewall needs no file system of the kernel.
type nfsPlace struct {
	mount  *nfs.Mount
	target *nfs.Target
	folder string
	stop   func() bool
}

func openNFS(ctx context.Context, p api.BackupPlace) (place, error) {
	host := strings.Trim(model.Str(p.Server), "[]")
	// The library waits for the system when nothing answers, which takes minutes.
	c, err := (&net.Dialer{Timeout: connecting}).DialContext(ctx, "tcp", net.JoinHostPort(host, "111"))
	if err != nil {
		return nil, fmt.Errorf("no NFS of version 3 there: %w", err)
	}
	c.Close()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	name, err := os.Hostname()
	if err != nil {
		name = "firewall"
	}
	share := model.Str(p.Share)
	type mounted struct {
		m   *nfs.Mount
		t   *nfs.Target
		err error
	}
	// The library knows no end either, so it may go on alone.
	done := make(chan mounted, 1)
	go func() {
		m, err := nfs.DialMount(host, 0)
		if err != nil {
			done <- mounted{err: fmt.Errorf("no NFS of version 3 there: %w", err)}
			return
		}
		t, err := m.Mount(share, rpc.NewAuthUnix(name, 0, 0).Auth())
		if err != nil {
			m.Close()
		}
		done <- mounted{m, t, err}
	}()
	var x mounted
	select {
	case x = <-done:
	case <-ctx.Done():
		go func() {
			if x := <-done; x.err == nil {
				x.t.Close()
				x.m.Close()
			}
		}()
		return nil, ctx.Err()
	}
	if err := x.err; err != nil {
		switch err.Error() {
		case "MNT3ERR_ACCES", "MNT3ERR_PERM":
			err = errors.New("the server does not let this firewall use the share. Add the address of the firewall there")
		case "MNT3ERR_NOENT", "MNT3ERR_NOTDIR":
			err = fmt.Errorf("the server does not export %s", share)
		}
		return nil, err
	}
	n := &nfsPlace{x.m, x.t, strings.Trim(model.Str(p.Folder), "/"), nil}
	n.stop = context.AfterFunc(ctx, n.hangUp)
	return n, nil
}

func (n *nfsPlace) hangUp() {
	n.target.Close()
	n.mount.Close()
}

func (n *nfsPlace) at(name string) string { return "/" + under(n.folder, name) }

func (n *nfsPlace) put(_ context.Context, name string, data []byte) error {
	part := n.at(name + ".part")
	_ = n.target.Remove(part) // what an earlier try left
	f, err := n.target.OpenFile(part, 0o600)
	if err != nil {
		return nfsError(err)
	}
	_, err = f.Write(data)
	if err := errors.Join(err, f.Close()); err != nil {
		return nfsError(err)
	}
	return nfsError(n.target.Rename(part, n.at(name)))
}

func (n *nfsPlace) list(context.Context) ([]string, error) {
	l, err := n.target.ReadDirPlus(n.at(""))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("the folder %s does not exist", n.folder)
	}
	var out []string
	for _, e := range l {
		out = append(out, e.Name())
	}
	return out, nfsError(err)
}

func nfsError(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return errors.New("the server does not let the firewall write or read there. It comes as root, which many servers turn into the user nobody")
	}
	return err
}

func (n *nfsPlace) remove(_ context.Context, name string) error {
	return nfsError(n.target.Remove(n.at(name)))
}

func (n *nfsPlace) close() {
	_ = n.mount.Unmount() // ends with ctx at the latest
	n.stop()
	n.hangUp()
}
