package server

import (
	"cmp"
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/behaviour"
	"github.com/azrtydxb/Kuvryn-Guard/internal/classify"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/feeds"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/report"
	"github.com/azrtydxb/Kuvryn-Guard/internal/telemetry"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

const (
	lookEvery        = 20 * time.Second
	saveReportsEvery = 10 * time.Minute
	countriesEvery   = 24 * time.Hour
)

// Reports knows what passed the firewall, and who the addresses are.
type Reports struct {
	store     *report.Store
	who       atomic.Pointer[directory]
	countries atomic.Pointer[feeds.Lookup]
	mailed    string // file with the time of the last email
	retry     time.Time
	// Behaviour learns from the same connections what is usual.
	Behaviour *behaviour.Manager
}

// NewReports continues with what is in dir.
func NewReports(dir, mailed string) *Reports {
	return &Reports{store: report.Open(dir), mailed: mailed}
}

// Save writes what is new to disk.
func (r *Reports) Save() { r.store.Save() }

// directory is what is known about addresses for a moment.
type directory struct {
	noSites bool
	inside  []diag.Inside
	name    func(address string) (name, mac string)
	users   map[string]string // by address, or by hardware address
	zones   map[string]string // by interface
}

func (s *Server) look(ctx context.Context, c model.Config) *directory {
	d := &directory{noSites: model.Bool(c.Reporting.NoSites), inside: inside(c), name: s.deviceNames(ctx, c), users: map[string]string{}, zones: map[string]string{}}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			d.zones[i] = z.Name
		}
	}
	for _, x := range c.Devices {
		for _, m := range model.List(x.Macs) {
			if u := model.Str(x.User); u != "" {
				d.users[strings.ToLower(m)] = u
			}
		}
	}
	for _, k := range s.engine.Identities().All(c) {
		d.users[k.Addr.String()] = k.User
	}
	return d
}

func (d *directory) own(a netip.Addr) bool {
	return slices.ContainsFunc(d.inside, func(i diag.Inside) bool { return i.Own == a })
}

// local says whether an address is on this side of the firewall. Networks
// behind another router inside are not on an interface.
func (d *directory) local(a netip.Addr) bool {
	return !d.own(a) && (a.IsPrivate() || slices.ContainsFunc(d.inside, func(i diag.Inside) bool { return i.Network.Contains(a) }))
}

const (
	outward  = "out"
	inward   = "in"
	among    = "between"
	firewall = "firewall"
)

// parties says who two addresses are.
type parties struct {
	direction           string
	device, name, user  string
	peer                netip.Addr
	backwards           bool // the device is the one that answers
	site, host, country string
}

func (r *Reports) parties(d *directory, source, dest netip.Addr, host string) parties {
	var p parties
	from, to := d.local(source), d.local(dest)
	device := source
	switch {
	case from && to:
		p.direction, p.peer = among, dest
	case from && d.own(dest):
		p.direction, p.peer = firewall, dest
	case from:
		p.direction, p.peer = outward, dest
	case to:
		p.direction, p.peer, p.backwards, device = inward, source, true, dest
	default:
		p.direction, p.peer, device = firewall, source, netip.Addr{}
	}
	if device.IsValid() {
		a := device.String()
		name, mac := d.name(a)
		p.device, p.name = a, name
		if mac != "" {
			p.device = mac
		}
		if p.user = d.users[a]; p.user == "" {
			p.user = d.users[mac]
		}
	}
	p.country = r.countries.Load().Country(p.peer)
	if d.noSites {
		return p
	}
	if host = strings.ToLower(strings.TrimSuffix(host, ".")); host != "" {
		p.host, p.site = host, siteOf(host)
	} else {
		p.host = p.peer.String()
		if p.direction == outward || p.direction == among {
			p.site = p.host
		}
	}
	return p
}

// siteOf returns the part of a name that somebody registered.
func siteOf(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

// Flow counts a connection. It is called when it ends, and each minute until then.
func (r *Reports) Flow(f telemetry.Flow) {
	d := r.who.Load()
	if d == nil {
		return
	}
	p := r.parties(d, f.Tuple.Source.Unmap(), f.Reply.Source.Unmap(), f.Host)
	// What a policy refused is counted when it happens. Questions to the
	// firewall itself and its own connections would hide the rest.
	if p.direction == firewall || f.Action == string(api.PolicyActionDeny) || f.Action == string(api.PolicyActionReject) {
		return
	}
	c := report.Count{Sent: int64(f.Delta[0].Bytes), Received: int64(f.Delta[1].Bytes)}
	if p.backwards {
		c.Sent, c.Received = c.Received, c.Sent
	}
	if f.Start.Equal(f.Began) {
		c.Count = 1
	}
	k := p.key(report.Connections)
	k[report.From], k[report.To] = d.zones[f.In], d.zones[f.Out]
	k[report.Policy], k[report.App], k[report.Action] = f.Policy, f.App, string(api.EventActionAllow)
	k[report.Port] = portName(f.Tuple.Name(), int(f.Reply.SourcePort))
	k[report.Decryption], k[report.Reason] = f.Decryption, f.Reason
	r.store.Add(f.End, k, c)
	if x, ok := d.habit(p, f.Tuple.Source.Unmap()); ok && r.Behaviour != nil {
		x.At, x.New, x.Sent, x.Received = f.End, c.Count == 1, c.Sent, c.Received
		x.Protocol, x.Port = f.Tuple.Name(), int(f.Reply.SourcePort)
		r.Behaviour.Flow(x)
	}
	r.store.Called(p.device, p.name, f.End)
}

// habit begins what a device is known by for unusual behaviour. ok is false for
// what no device inside began, and for one whose hardware address is not known
// yet: it would count as another device.
func (d *directory) habit(p parties, source netip.Addr) (f behaviour.Flow, ok bool) {
	near := slices.ContainsFunc(d.inside, func(i diag.Inside) bool { return i.Network.Contains(source) })
	if p.device == "" || p.backwards || near && p.device == source.String() {
		return f, false
	}
	return behaviour.Flow{Device: p.device, Name: p.name, Addr: source, Peer: p.peer, Outward: p.direction == outward, Country: p.country}, true
}

func (p parties) key(kind string) report.Key {
	var k report.Key
	k[report.Kind], k[report.Direction] = kind, p.direction
	k[report.Device], k[report.User], k[report.Country] = p.device, p.user, p.country
	k[report.Site], k[report.Host] = p.site, p.host
	return k
}

func portName(protocol string, port int) string {
	if port == 0 {
		return protocol
	}
	return protocol + " " + strconv.Itoa(port)
}

// Describe adds to an event who its addresses are.
func (r *Reports) Describe(e *api.Event) {
	d := r.who.Load()
	if d == nil || e.Source == nil || e.Device != nil {
		return
	}
	source, err := netip.ParseAddr(*e.Source)
	dest, err2 := netip.ParseAddr(model.Str(e.Destination))
	if err != nil || err2 != nil {
		return
	}
	p := r.parties(d, source, dest, model.Str(e.ServerName))
	set := func(to **string, v string) {
		if v != "" {
			*to = &v
		}
	}
	direction := api.EventDirection(p.direction)
	e.Direction = &direction
	set(&e.Device, p.device)
	set(&e.DeviceName, p.name)
	set(&e.User, p.user)
	set(&e.Country, p.country)
	set(&e.From, d.zones[model.Str(e.In)])
	set(&e.To, d.zones[model.Str(e.Out)])
	if d.noSites {
		e.ServerName = nil
	} else if e.ServerName != nil {
		set(&e.Site, p.site)
	}
}

// Event counts what is not a connection that passed.
func (r *Reports) Event(e api.Event) {
	d := r.who.Load()
	if d == nil {
		return
	}
	kind := ""
	switch e.Kind {
	case api.EventKindConnection:
		kind = report.Connections
	case api.EventKindIps:
		kind = report.Attacks
	case api.EventKindThreat:
		kind = report.Threats
	default:
		return
	}
	source, err := netip.ParseAddr(model.Str(e.Source))
	dest, err2 := netip.ParseAddr(model.Str(e.Destination))
	if err != nil || err2 != nil {
		return
	}
	p := r.parties(d, source, dest, model.Str(e.ServerName))
	k, c := p.key(kind), report.Count{Count: 1}
	k[report.From], k[report.To] = d.zones[model.Str(e.In)], d.zones[model.Str(e.Out)]
	k[report.Policy], k[report.App] = model.Str(e.Policy), model.Str(e.App)
	k[report.Port] = portName(model.Str(e.Protocol), model.Int(e.DestinationPort))
	k[report.Detail] = model.Str(e.Signature)
	if e.List != nil {
		k[report.Detail] = *e.List
	}
	if e.Severity != nil {
		k[report.Severity] = string(*e.Severity)
	}
	if e.Decryption != nil {
		k[report.Decryption], k[report.Reason] = string(*e.Decryption), model.Str(e.DecryptionReason)
	}
	k[report.Action] = string(api.EventActionAllow)
	if e.Action != nil && *e.Action != api.EventActionAllow && *e.Action != api.EventActionAlert {
		k[report.Action], c.Blocked = "blocked", 1
	}
	r.store.Add(e.Time, k, c)
	if x, ok := d.habit(p, source.Unmap()); ok && r.Behaviour != nil && kind == report.Connections && c.Blocked > 0 {
		x.At, x.Protocol, x.Port = e.Time, model.Str(e.Protocol), model.Int(e.DestinationPort)
		r.Behaviour.Refused(x)
	}
	r.store.Called(p.device, p.name, e.Time)
}

// Request counts a request to a published service.
func (r *Reports) Request(q proxyRequest) {
	d := r.who.Load()
	if d == nil {
		return
	}
	var k report.Key
	k[report.Kind], k[report.Service], k[report.Status], k[report.Direction] = report.Requests, q.Service, q.Status, inward
	source, _ := netip.ParseAddr(q.Source)
	source = source.Unmap()
	k[report.Country] = r.countries.Load().Country(source)
	if d.local(source) {
		name, mac := d.name(source.String())
		k[report.Device] = cmp.Or(mac, source.String())
		r.store.Called(k[report.Device], name, time.Now())
	}
	c := report.Count{Count: 1, Sent: q.Sent, Received: q.Received}
	k[report.Action] = string(api.EventActionAllow)
	if q.Status == "403" || q.Status == "429" {
		k[report.Action], c.Blocked = "blocked", 1
	}
	if !d.noSites {
		k[report.Site], k[report.Host] = q.Host, q.Source
	}
	r.store.Add(time.Now(), k, c)
}

func (s *Server) reporting() bool { return model.Reports(s.engine.View()) }

// RunReports keeps records while reporting is on, until ctx ends.
func (s *Server) RunReports(ctx context.Context, appsSocket, proxySocket string) {
	r := s.Reports
	go classify.Listen(ctx, appsSocket, func() bool { return s.reporting() || len(model.List(s.engine.Effective().WebFilters)) > 0 }, func(x classify.Report) {
		s.Traffic.Named(traffic.Conn{Protocol: traffic.Protocol(x.Protocol), Source: x.Source, Dest: x.Dest, SrcPort: x.SourcePort, DstPort: x.DestPort}, x.Host)
	})
	go followProxy(ctx, proxySocket, func() bool { v := s.engine.Effective(); return model.Reports(v) && len(model.Published(v)) > 0 }, r.Request)
	saved := time.Now()
	var asked time.Time
	for {
		c := s.engine.Effective()
		on := model.Reports(c)
		s.Traffic.FollowAll(on)
		s.followBehaviour(c)
		if on {
			days := report.DefaultDays
			if c.Reporting.KeepDays != nil {
				days = *c.Reporting.KeepDays
			}
			r.store.Keep(days)
			r.who.Store(s.look(ctx, c))
			if time.Since(asked) > countriesEvery {
				asked = time.Now()
				go func() {
					if l, err := s.engine.Objects().Lookup(ctx); err != nil {
						slog.Warn("reports will not show countries for now", "error", err)
					} else {
						r.countries.Store(l)
					}
				}()
			}
			s.mailReport(ctx, c)
		} else {
			r.who.Store(nil)
			r.countries.Store(nil)
			asked = time.Time{}
		}
		if time.Since(saved) > saveReportsEvery {
			saved = time.Now()
			r.Save()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(lookEvery):
		}
	}
}

// categories tells to which category an app belongs.
func categories(c model.Config) func(app string) string {
	of := map[string]string{}
	for _, a := range apps.Builtin() {
		of[a.Name] = a.Category
	}
	for _, a := range model.OwnApps(c) {
		of[a.Name] = "own"
	}
	return func(app string) string { return of[app] }
}

func (s *Server) GetTrafficReport(_ context.Context, r api.GetTrafficReportRequestObject) (api.GetTrafficReportResponseObject, error) {
	c := s.engine.Effective()
	q := report.Query{Range: "day", Search: model.Str(r.Params.Search), Limit: 10, Category: categories(c)}
	if r.Params.Range != nil {
		if !r.Params.Range.Valid() {
			return nil, fail(http.StatusBadRequest, "There is no range %q", *r.Params.Range)
		}
		q.Range = string(*r.Params.Range)
	}
	if r.Params.Kind != nil {
		q.Kind = string(*r.Params.Kind)
	}
	if r.Params.Limit != nil {
		q.Limit = min(max(*r.Params.Limit, 1), 1000)
	}
	for _, b := range model.List(r.Params.By) {
		if !b.Valid() {
			return nil, fail(http.StatusBadRequest, "Reports do not count by %q", b)
		}
		q.By = append(q.By, string(b))
	}
	label := s.labels(c)
	q.Label = label
	if q.Sort = model.Str(r.Params.Sort); !report.Sorts(q.Sort) {
		return nil, fail(http.StatusBadRequest, "Reports cannot be sorted by %q", q.Sort)
	}
	x := s.Reports.store.Read(q, time.Now())
	out := api.TrafficReport{Enabled: model.Reports(c), From: x.From, Until: x.Until, StepSeconds: int(x.Step.Seconds()), Total: reportCount(x.Total), Bars: []api.ReportCount{}, Lists: []api.ReportList{}}
	if t, ok := s.Reports.store.Since(); ok {
		out.Since = &t
	}
	for _, b := range x.Bars {
		out.Bars = append(out.Bars, reportCount(b))
	}
	for _, l := range x.Lists {
		o := api.ReportList{By: api.ReportField(l.By), Total: l.Total, Rows: []api.ReportRow{}}
		for _, w := range l.Rows {
			n := reportCount(w.Count)
			y := api.ReportRow{Key: w.Key, Count: n.Count, Blocked: n.Blocked, SentBytes: n.SentBytes, ReceivedBytes: n.ReceivedBytes, Devices: w.Devices, First: w.First, Last: w.Last}
			if t := label(l.By, w.Key); t != "" && t != w.Key {
				y.Label = &t
			}
			o.Rows = append(o.Rows, y)
		}
		out.Lists = append(out.Lists, o)
	}
	return api.GetTrafficReport200JSONResponse(out), nil
}

func reportCount(c report.Count) api.ReportCount {
	return api.ReportCount{Count: c.Count, Blocked: c.Blocked, SentBytes: c.Sent, ReceivedBytes: c.Received}
}

// labels gives names for people.
func (s *Server) labels(c model.Config) func(by, key string) string {
	titles := map[string]string{}
	for _, a := range apps.Builtin() {
		titles[a.Name] = a.Title
	}
	for _, a := range model.OwnApps(c) {
		titles[a.Name] = a.Title
	}
	kinds := map[string]string{"own": "Your own apps"}
	for _, x := range apps.Categories {
		kinds[x.Name] = x.Title
	}
	return func(by, key string) string {
		switch by {
		case "device":
			return s.Reports.store.NameOf(key)
		case "app":
			return titles[key]
		case "category":
			return kinds[key]
		case "direction":
			return map[string]string{outward: "To the internet", inward: "From the internet", among: "Between inside networks", firewall: "To this firewall"}[key]
		}
		return ""
	}
}
