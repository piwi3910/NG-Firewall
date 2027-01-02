// Package broker is the side of the SSL VPN portal that runs in the control service.
// It knows who signed in, decides what they may open, and writes the audit record.
package broker

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
	ssh "github.com/azrtydxb/Kuvryn-Guard/internal/bastion/broker"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/portal"
	"github.com/azrtydxb/Kuvryn-Guard/internal/visitors"
)

// silence is how long the service can be quiet before it counts as down.
const silence = 20 * time.Second

// Broker answers the service behind the portal on a socket of its own.
type Broker struct {
	// Visitors knows who signed in, SSH opens servers, and Contents the addresses of
	// objects. Set them before the engine starts.
	Visitors *visitors.Manager
	SSH      *ssh.Broker
	Contents func(model.Config) objects.Contents
	// Record writes to the audit record.
	Record func(user, address, action, detail string, err error)

	socket string

	mu       sync.Mutex
	server   *http.Server
	sessions []portal.Session // of the last report
	reported time.Time
}

// New returns a broker that listens in runDir while the portal is on.
func New(runDir string, v *visitors.Manager, s *ssh.Broker) *Broker {
	return &Broker{Visitors: v, SSH: s, socket: filepath.Join(runDir, "portal.sock"), Record: func(string, string, string, string, error) {}}
}

// Prepare is part of engine.Follower.
func (b *Broker) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower.
func (b *Broker) Running(c model.Config) {
	_, on := model.Portal(c)
	b.mu.Lock()
	defer b.mu.Unlock()
	if on == (b.server != nil) {
		return
	}
	if !on {
		_ = b.server.Close()
		b.server, b.sessions, b.reported = nil, nil, time.Time{}
		return
	}
	mux := http.NewServeMux()
	ssh.Handle(mux, "/page", b.page)
	ssh.Handle(mux, "/open", b.open)
	ssh.Handle(mux, "/report", b.report)
	ssh.Handle(mux, "/code", b.code)
	var err error
	if b.server, err = ssh.Serve(b.socket, mux); err != nil {
		slog.Error("the SSL VPN portal cannot work", "error", err)
	}
}

func link(host string, port int, path string) string {
	if port != 443 {
		host += ":" + strconv.Itoa(port)
	}
	return "https://" + host + "/" + strings.TrimPrefix(path, "/")
}

// apps lists what somebody may open, by name.
func apps(c model.Config, p visitors.Person) []portal.App {
	set, _ := model.Portal(c)
	out := []portal.App{}
	if !model.MayUse(c, p.User, p.Groups, api.AccessPortal) {
		return out
	}
	for _, a := range model.PortalApps(c) {
		if !model.IsAnyOf(c, model.List(a.Users), p.User, p.Groups) {
			continue
		}
		x := portal.App{Kind: portal.VNC, Name: a.Name, Label: model.Str(a.Label), Description: model.Str(a.Description), Files: model.Bool(a.Files)}
		switch model.AppKind(a) {
		case api.PortalAppKindRdp:
			x.Kind = portal.RDP
		case api.PortalAppKindWebsite:
			x.Kind, x.Link = portal.Website, link(model.AppHost(c, a), *set.Port, model.Str(a.Path))
		}
		out = append(out, x)
	}
	for _, s := range model.PortalSSH(c) {
		if ssh.MayOnPortal(c, s.Name, p.User, p.Groups) {
			out = append(out, portal.App{Kind: portal.SSH, Name: s.Name, Description: model.Str(s.Description), Files: model.Bool(s.PortalFiles)})
		}
	}
	for _, s := range model.ForVisitors(c) {
		users := model.List(s.Users)
		if model.OfPortal(s.Name) || !model.OnPortal(s) || len(model.List(s.HostNames)) == 0 || !model.MayUse(c, p.User, p.Groups, api.AccessWebsites) ||
			len(users) > 0 && !model.IsAnyOf(c, users, p.User, p.Groups) {
			continue
		}
		x := portal.App{Kind: portal.Website, Name: model.PolicyOf(s.Name), Description: model.List(s.HostNames)[0], Link: link(model.List(s.HostNames)[0], s.Port, model.Str(s.Path))}
		if !slices.ContainsFunc(out, func(o portal.App) bool { return o.Link == x.Link }) {
			out = append(out, x)
		}
	}
	for i := range out {
		if out[i].Label == "" {
			out[i].Label = out[i].Name
		}
	}
	slices.SortStableFunc(out, func(x, y portal.App) int { return strings.Compare(strings.ToLower(x.Label), strings.ToLower(y.Label)) })
	return out
}

func refuse(text string) error { return &bastion.Refusal{Message: text} }

var errOver = refuse("your sign-in has ended. Sign in again")

func (b *Broker) page(q portal.Visitor) (portal.Page, error) {
	p, c, ok := b.Visitors.OnPortal(q.Token)
	if !ok {
		return portal.Page{}, errOver
	}
	set, _ := model.Portal(c)
	title := model.Str(set.Title)
	if title == "" {
		title = model.Str(set.HostName)
	}
	return portal.Page{Title: title, User: p.User, Until: p.Until, Apps: apps(c, p), SSH: withSSH(c, p)}, nil
}

// withSSH reports whether somebody may use the SSH bastion too.
func withSSH(c model.Config, p visitors.Person) bool {
	_, on := model.Bastion(c)
	return on && model.MayUse(c, p.User, p.Groups, api.AccessBastion)
}

func (b *Broker) code(q portal.Code) (portal.Program, error) {
	p, c, ok := b.Visitors.OnPortal(q.Token)
	if !ok {
		return portal.Program{}, errOver
	}
	if !withSSH(c, p) {
		return portal.Program{}, refuse("you may not use the SSH bastion. Ask an administrator of the firewall")
	}
	from, err := b.SSH.Enter(auth.Login{User: p.User, Provider: p.Provider, Groups: p.Groups}, p.Address, q.Code, q.Confirm)
	return portal.Program{User: p.User, Address: from}, err
}

// find returns the app that somebody wants, if they may.
func find(c model.Config, p visitors.Person, kind portal.Kind, name string) bool {
	return kind != portal.Website && slices.ContainsFunc(apps(c, p), func(a portal.App) bool {
		return a.Name == name && (a.Kind == kind || kind == portal.Files && a.Kind == portal.SSH && a.Files || kind == portal.Join && a.Kind == portal.SSH)
	})
}

func (b *Broker) open(q portal.Open) (portal.Way, error) {
	p, c, ok := b.Visitors.OnPortal(q.Token)
	if !ok {
		return portal.Way{}, errOver
	}
	way := portal.Way{Address: p.Address, User: p.User}
	// The same answer for what does not exist, so that nobody can find out.
	if !find(c, p, q.Kind, q.Name) {
		err := refuse("there is no such app for you here")
		b.Record(p.User, p.Address, "Open an app on the SSL VPN portal", bastion.Clean(q.Name), err)
		return portal.Way{}, err
	}
	if q.Kind == portal.SSH || q.Kind == portal.Files {
		// The broker of the bastion writes the record, as soon as it says where to go.
		way.SSH = b.SSH.Admit(auth.Login{User: p.User, Provider: p.Provider, Groups: p.Groups}, p.Address, q.Name)
		return way, nil
	}
	if q.Kind == portal.Join {
		var err error
		for _, s := range model.PortalSSH(c) {
			if s.Name != q.Name {
				continue
			}
			if err = b.SSH.MayWatch(auth.Login{User: p.User, Provider: p.Provider, Groups: p.Groups}, p.Address, s); model.Bool(s.Approval) {
				err = refuse("an administrator approves each session on this server, so its terminal cannot be shared")
			}
		}
		b.Record(p.User, p.Address, "Join a terminal on the SSL VPN portal", q.Name+", of "+bastion.Clean(q.Of), err)
		return way, err
	}
	for _, a := range model.PortalApps(c) {
		if a.Name == q.Name {
			way.To, way.WithoutNLA = b.address(c, a), model.Bool(a.WithoutNla)
		}
	}
	var err error
	if way.To == "" {
		err = refuse("this app leads nowhere. Ask an administrator of the firewall")
	}
	b.Record(p.User, p.Address, "Open an app on the SSL VPN portal", q.Name+", screen", err)
	return way, err
}

// address finds the server of a screen. Nothing is the answer for the firewall itself.
func (b *Broker) address(c model.Config, a api.PortalApp) string {
	host := a.Address
	if slices.ContainsFunc(c.Addresses, func(o api.Address) bool { return o.Name == host }) {
		ranges := b.Contents(c)[host]
		if len(ranges) == 0 {
			return ""
		}
		host = ranges[0].From.String()
	}
	if ip, err := netip.ParseAddr(host); err == nil && model.Forbidden(c, ip) {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(model.AppPort(a)))
}

func (b *Broker) report(q portal.Report) (portal.Orders, error) {
	now := time.Now()
	b.mu.Lock()
	var gone []portal.Session
	for _, s := range b.sessions {
		if (s.Kind == portal.VNC || s.Kind == portal.RDP) && !slices.ContainsFunc(q.Sessions, func(n portal.Session) bool { return n.ID == s.ID }) {
			gone = append(gone, s)
		}
	}
	b.sessions, b.reported = q.Sessions, now
	b.mu.Unlock()
	o := portal.Orders{End: map[string]string{}}
	for _, s := range q.Sessions {
		if p, c, ok := b.Visitors.OnPortal(s.Token); !ok {
			o.End[s.ID] = "You are signed out"
		} else if !find(c, p, s.Kind, s.Name) {
			o.End[s.ID] = "You may no longer use this"
		}
	}
	for _, s := range gone {
		b.Record(s.User, s.Address, "Close an app on the SSL VPN portal", fmt.Sprintf("%s, after %s", s.Name, now.Sub(s.Started).Round(time.Second)), nil)
	}
	return o, nil
}

// Status describes the portal.
func (b *Broker) Status() api.PortalStatus {
	people, c := b.Visitors.Portal()
	_, on := model.Portal(c)
	b.mu.Lock()
	defer b.mu.Unlock()
	out := api.PortalStatus{Enabled: on, Running: on && time.Since(b.reported) < silence, Users: []api.PortalUser{}, Sessions: []api.PortalSession{}}
	if !on {
		return out
	}
	out.Address = model.Ptr("https://" + model.PortalHost(c))
	for _, p := range people {
		u := api.PortalUser{User: p.User, Address: p.Address, Since: p.Since, Until: p.Until.UTC(), Apps: len(apps(c, p))}
		if p.Provider != "" {
			u.Source = &p.Provider
		}
		out.Users = append(out.Users, u)
	}
	if out.Running {
		for _, s := range b.sessions {
			out.Sessions = append(out.Sessions, api.PortalSession{User: s.User, App: s.Name, Kind: api.PortalSessionKind(s.Kind), Started: s.Started})
		}
	}
	return out
}
