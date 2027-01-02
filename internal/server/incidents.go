package server

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/incident"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// UseIncidents connects what looks for incidents to what it may know.
func (s *Server) UseIncidents(m *incident.Manager) {
	s.Incidents = m
	if s.Past != nil {
		m.Past = s.Past.History
	}
	m.Commit = s.describeCommit
	m.Graph = func() incident.Graph {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return s.dependencies(ctx)
	}
	if s.assistant != nil {
		m.Analyze = s.investigate("incident detection")
	}
}

// investigate starts a conversation for somebody.
func (s *Server) investigate(user string) incident.Start {
	return func(title, question, details string) (string, error) {
		c, err := s.assistant.Investigate(user, title, question, details)
		return c.Info.Id, err
	}
}

// describeCommit tells what a version of the configuration changed.
func (s *Server) describeCommit(version string) (incident.Commit, bool) {
	n, err := strconv.Atoi(version)
	if err != nil {
		return incident.Commit{}, false
	}
	v, err := s.engine.Version(n)
	if err != nil {
		return incident.Commit{}, false
	}
	c := incident.Commit{Version: n, User: v.Info.User, Comment: model.Str(v.Info.Comment), Time: v.Info.Time}
	for _, x := range v.Changes {
		// The section and the entry in it say what it is about. Deeper names are words
		// such as enabled.
		for _, p := range x.Path[:min(2, len(x.Path))] {
			if !slices.Contains(c.Touched, p) {
				c.Touched = append(c.Touched, p)
			}
		}
	}
	if all, err := s.engine.History(); err == nil {
		for _, x := range all { // the newest first
			if x.Version < n {
				c.Previous = x.Version
				break
			}
		}
	}
	return c, true
}

// dependencies tells what needs what, from the configuration and the network map.
func (s *Server) dependencies(ctx context.Context) incident.Graph {
	c := s.engine.Effective()
	var devices []api.DeviceStatus
	if s.Discovery != nil && s.Controllers != nil {
		if r, err := s.GetDevices(ctx, api.GetDevicesRequestObject{}); err == nil {
			devices = r.(api.GetDevices200JSONResponse)
		}
	}
	var equipment []api.MapEquipment
	if r, err := s.GetNetworkMap(ctx, api.GetNetworkMapRequestObject{}); err == nil {
		equipment = r.(api.GetNetworkMap200JSONResponse).Equipment
	}
	return dependencies(c, s.defaultInterfaces(ctx), devices, equipment, located(c))
}

func dependencies(c model.Config, out []string, devices []api.DeviceStatus, equipment []api.MapEquipment, at func(string) (string, string)) incident.Graph {
	g := incident.Graph{Names: map[string]string{}, Devices: map[string]string{}, Known: map[string][]string{"interface": {}, "sdwan-line": {}, "sdwan-site": {}, "certificate": {}}}
	known := func(kind, name string) { g.Known[kind] = append(g.Known[kind], name) }
	port := func(name string) string { return incident.On("interface", name) }
	for _, i := range c.Interfaces {
		known("interface", i.Name)
		for _, p := range append(model.List(i.Members), model.Str(i.Parent)) {
			if p != "" {
				g.Need(port(i.Name), port(p))
			}
		}
		if slices.Contains(out, i.Name) || model.DialsUp(i.Type) {
			g.Need(incident.Internet, port(i.Name))
		} else if overlay(i.Type) {
			g.Need(port(i.Name), incident.Internet)
		}
	}
	if c.Sdwan != nil {
		lines := model.List(c.Sdwan.Lines)
		for _, l := range lines {
			known("sdwan-line", l.Name)
			g.Need(incident.On("sdwan-line", l.Name), port(l.Interface))
			g.Need(incident.Internet, port(l.Interface))
		}
		for _, x := range model.List(c.Sdwan.Sites) {
			known("sdwan-site", x.Name)
			for _, l := range lines {
				g.Need(incident.On("sdwan-site", x.Name), incident.On("sdwan-line", l.Name))
			}
		}
	}
	// What is connected where.
	for _, e := range equipment {
		x := incident.On("equipment", e.Id)
		g.Names[x] = e.Name
		if a := model.Str(e.Above); a != "" {
			g.Need(x, incident.On("equipment", a))
		} else if r := model.Str(e.Root); r != "" {
			g.Need(x, port(r))
		}
		for _, mac := range e.Devices {
			g.Need(incident.On("device", strings.ToLower(mac)), x)
		}
	}
	for _, d := range devices {
		id := strings.ToLower(cmp.Or(model.Str(d.Mac), append(d.Addresses, "")[0]))
		if id == "" {
			continue
		}
		x := incident.On("device", id)
		names := append(slices.Clone(d.Addresses), model.Str(d.Mac), model.Str(d.Name), model.Str(d.Hostname))
		for _, n := range names {
			// The first one keeps a name that two claim. Anybody can call a device anything.
			if n = strings.ToLower(n); n != "" && g.Devices[n] == "" {
				g.Devices[n] = x
			}
		}
		if n := cmp.Or(model.Str(d.Name), model.Str(d.Hostname)); n != "" {
			g.Names[x] = n
		}
		if i := model.Str(d.Interface); i != "" && len(g.Needs[x]) == 0 {
			g.Need(x, port(i))
		}
	}
	// A host that somebody typed is a device, in a network here, or on the internet.
	reach := func(x, host string) {
		if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
		if d := g.Devices[strings.ToLower(host)]; d != "" {
			g.Need(x, d)
			return
		}
		if i, _ := at(host); i != "" {
			g.Need(x, port(i))
			return
		}
		if a, err := netip.ParseAddr(host); err != nil || a.IsGlobalUnicast() && !a.IsPrivate() {
			g.Need(x, incident.Internet)
		}
	}
	for _, m := range model.List(c.Monitors) {
		x := incident.On("monitor", m.Name)
		if i := model.Str(m.Interface); i != "" {
			g.Need(x, port(i))
		}
		switch m.Type {
		case api.MonitorTypeUps:
			g.Need(x, incident.Machine)
		case api.MonitorTypeDns:
			g.Need(x, incident.On("service", string(api.LogPartDns)))
		default:
			reach(x, m.Target)
		}
	}
	for _, x := range model.List(c.Certificates) {
		known("certificate", x.Name)
		switch x.Challenge {
		case api.CertificateChallengeHttp, api.CertificateChallengeTlsAlpn, api.CertificateChallengeDns:
			g.Need(incident.On("certificate", x.Name), incident.Internet)
		}
	}
	for _, x := range []api.LogPart{api.LogPartDns, api.LogPartDynamicDns, api.LogPartInternet, api.LogPartSdwan, api.LogPartCertificates, api.LogPartUpdates} {
		g.Need(incident.On("service", string(x)), incident.Internet)
	}
	g.Need(incident.On("service", "signatures"), incident.Internet)
	return g
}

// overlay tells the interfaces that reach the other side through the internet.
func overlay(t api.InterfaceType) bool {
	return slices.Contains([]api.InterfaceType{api.InterfaceTypeWireguard, api.InterfaceTypeIpsec, api.InterfaceTypeOpenvpn, api.InterfaceTypeTailscale, api.InterfaceTypeCloudflared, api.InterfaceTypeGre, api.InterfaceTypeIpip, api.InterfaceTypeSit, api.InterfaceTypeL2tp}, t)
}

func (s *Server) GetIncidents(context.Context, api.GetIncidentsRequestObject) (api.GetIncidentsResponseObject, error) {
	if s.Incidents == nil {
		return api.GetIncidents200JSONResponse{Incidents: []api.Incident{}}, nil
	}
	return api.GetIncidents200JSONResponse(s.Incidents.Status()), nil
}

func (s *Server) AnalyzeIncident(ctx context.Context, r api.AnalyzeIncidentRequestObject) (api.AnalyzeIncidentResponseObject, error) {
	if s.Incidents == nil || s.assistant == nil {
		return nil, fail(http.StatusNotFound, "There is no such incident")
	}
	id, err := s.Incidents.Ask(r.Id, s.investigate(from(ctx).Name))
	if err != nil {
		return nil, incidentError(err)
	}
	c, err := s.assistant.Get(id)
	return api.AnalyzeIncident202JSONResponse(c), err
}

func (s *Server) JudgeIncident(ctx context.Context, r api.JudgeIncidentRequestObject) (api.JudgeIncidentResponseObject, error) {
	if !r.Body.Verdict.Valid() {
		return nil, fail(http.StatusUnprocessableEntity, "Use real or false-alarm")
	}
	if s.Incidents == nil {
		return nil, fail(http.StatusNotFound, "There is no such incident")
	}
	title, err := s.Incidents.Judge(r.Id, r.Body.Verdict)
	from(ctx).detail = title
	return api.JudgeIncident204Response{}, incidentError(err)
}

func incidentError(err error) error {
	switch {
	case errors.Is(err, incident.ErrNotFound):
		return fail(http.StatusNotFound, "There is no such incident")
	case errors.Is(err, incident.ErrOff):
		return fail(http.StatusConflict, "Incident detection is off")
	}
	return err
}
