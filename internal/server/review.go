package server

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/report"
	"github.com/azrtydxb/Kuvryn-Guard/internal/review"
	"github.com/azrtydxb/Kuvryn-Guard/internal/system"
)

const (
	countEvery   = 30 * time.Second
	saveUseEvery = 10 * time.Minute

	// Where matches of policies are counted.
	inRules = "rules"
	inProxy = "proxy"
)

// CountUntilRestart adds what the counters of the rules say to u just before
// they start again.
func CountUntilRestart(u *review.Usage) func(ctx context.Context) func(bool) {
	return func(ctx context.Context) func(bool) {
		var counts map[string]int64
		if all, err := system.Counters(ctx); err == nil { // at the start there are none
			counts = review.Policies(all)
		}
		return u.Restart(inRules, counts)
	}
}

// counters reads the counters of the rules, and keeps in mind what they say
// about policies.
func (s *Server) counters(ctx context.Context) (all map[string]int64, err error) {
	if s.Usage == nil {
		return system.Counters(ctx)
	}
	err = s.Usage.Read(inRules, func() (map[string]int64, error) {
		all, err = system.Counters(ctx)
		return review.Policies(all), err
	})
	if s.Decryption != nil {
		chosen := map[string]int64{}
		for name := range s.Usage.Of() {
			if n := s.Decryption.Matches(name); n > 0 {
				chosen[name] = n
			}
		}
		s.Usage.Sample(inProxy, chosen)
	}
	return all, err
}

// WatchUse remembers how much policies are used, until ctx ends.
func (s *Server) WatchUse(ctx context.Context) {
	saved := time.Now()
	for {
		_, _ = s.counters(ctx) // without rules there is nothing to count
		if time.Since(saved) > saveUseEvery {
			s.Usage.Save()
			saved = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(countEvery):
		}
	}
}

// withUse adds how policies were used before the last commit.
func (s *Server) withUse(l []api.PolicyStatus) []api.PolicyStatus {
	if s.Usage == nil {
		return l
	}
	use := s.Usage.Of()
	for i, p := range l {
		u, ok := use[p.Name]
		if !ok {
			// It applies a rule set, so it is what its policies are.
			for name, x := range use {
				if strings.HasPrefix(name, p.Name+".") {
					u.Total, ok = u.Total+x.Total, true
					if x.Last.After(u.Last) {
						u.Last = x.Last
					}
					if u.Since.IsZero() || x.Since.Before(u.Since) {
						u.Since = x.Since
					}
				}
			}
		}
		if !ok {
			continue
		}
		l[i].Total, l[i].Since = &u.Total, &u.Since
		if !u.Last.IsZero() {
			l[i].Last = &u.Last
		}
	}
	return l
}

// policyPorts lists the ports that each policy was used for in some time. ok is
// false when there were too many to tell.
func (s *Server) policyPorts(c model.Config, span string, now time.Time) (ports map[string][]string, ok bool) {
	l := s.Reports.store.Read(report.Query{Range: span, Kind: report.Connections, By: []string{"policy+port"}, Limit: 1000, Category: categories(c)}, now).Lists[0]
	ports = map[string][]string{}
	for _, w := range l.Rows {
		p, port, _ := strings.Cut(w.Key, report.Between)
		ports[p] = append(ports[p], port)
	}
	return ports, l.Total <= len(l.Rows)
}

// securityUpdate is a newer version that fixes security problems, if any.
func (s *Server) securityUpdate() string {
	if s.Updates == nil {
		return ""
	}
	st := s.Updates.Status()
	for _, x := range []*api.UpdateFile{st.Held, st.Online} {
		if x != nil && x.Newer && model.Bool(x.Security) {
			return x.Version
		}
	}
	return ""
}

// facts gathers what the security check wants to know besides the configuration.
func (s *Server) facts(of model.Config, now time.Time) review.Facts {
	f := review.Facts{Now: now, SecurityUpdate: s.securityUpdate(), Empty: map[string]bool{}, Ports: map[string][]string{}, Behind: s.behind(of)}
	if s.Usage != nil {
		f.Usage = s.Usage.Of()
	}
	for _, o := range s.engine.Objects().Status("") {
		tried := o.Updated != nil || o.Error != nil
		if o.Count == 0 && tried && slices.Contains([]string{"dns", "feed", "country"}, o.Type) {
			f.Empty[o.Name] = true
		}
	}
	c := s.engine.Effective()
	if s.Reports == nil || !model.Reports(c) {
		return f
	}
	since, ok := s.Reports.store.Since()
	if !ok || now.Sub(since) < enoughTime {
		return f
	}
	month := now.AddDate(0, 0, -30)
	if f.PortsSince = since; since.Before(month) {
		f.PortsSince = month
	}
	ports, whole := s.policyPorts(c, "month", now)
	if !whole {
		return f
	}
	for name, l := range ports {
		// A policy that changed lately was not seen for long enough.
		if len(l) > fewPorts || slices.Contains(l, report.Others) || slices.Contains(l, "") || now.Sub(f.Usage[name].Since) < enoughTime {
			continue
		}
		slices.Sort(l)
		f.Ports[name] = l
	}
	return f
}

// sameAddresses reports whether an interface gets its addresses in the same way in
// both. What only concerns the network card changes none.
func sameAddresses(a, b model.Config, name string) bool {
	port := func(c model.Config) any {
		i, ok := model.FindInterface(c, name)
		if !ok {
			return nil
		}
		i.Description, i.Mtu, i.FlowControl, i.Xdp, i.Lldp = nil, nil, nil, nil, nil
		return i
	}
	return reflect.DeepEqual(port(a), port(b))
}

// behind lists the zones of c that have private addresses only. Where c has
// other settings for a zone than what runs, the addresses of now say nothing.
func (s *Server) behind(c model.Config) map[string]bool {
	now, _ := s.engine.Running()
	out := map[string]bool{}
	for _, z := range c.Zones {
		if slices.ContainsFunc(z.Interfaces, func(i string) bool { return !sameAddresses(c, now, i) }) {
			continue
		}
		var all []netip.Addr
		for _, name := range z.Interfaces {
			i, err := net.InterfaceByName(name)
			if err != nil {
				continue
			}
			as, _ := i.Addrs()
			for _, a := range as {
				if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().IsGlobalUnicast() {
					all = append(all, p.Addr())
				}
			}
		}
		out[z.Name] = len(all) > 0 && !slices.ContainsFunc(all, model.FromOutside)
	}
	return out
}

func (s *Server) review(c model.Config) review.Report { return review.Look(c, s.facts(c, time.Now())) }

// openFindings lists what lowers the score of c, the most important first.
func (s *Server) openFindings(c model.Config) []review.Finding {
	return slices.DeleteFunc(s.review(c).Findings, func(f review.Finding) bool {
		return f.Kind != api.SecurityFindingKindSecurity || model.Bool(f.Accepted) || f.Importance == api.ImportanceLow
	})
}

func (s *Server) GetSecurityCheck(_ context.Context, r api.GetSecurityCheckRequestObject) (api.GetSecurityCheckResponseObject, error) {
	c, _ := s.engine.Running()
	facts := s.facts(c, time.Now())
	x := review.Look(c, facts)
	if model.Bool(r.Params.Draft) {
		before := map[string]api.Importance{}
		for _, f := range x.Findings {
			before[f.Id] = f.Importance
		}
		draft := s.engine.DraftConfig()
		facts.Behind = s.behind(draft)
		x = review.Look(draft, facts)
		for i, f := range x.Findings {
			if _, was := before[f.Id]; !was {
				x.Findings[i].New = model.Ptr(true)
			}
		}
	}
	out := api.SecurityReport{Score: x.Score, Checks: x.Checks, Findings: []api.SecurityFinding{}}
	for _, f := range x.Findings {
		out.Findings = append(out.Findings, f.SecurityFinding)
	}
	if len(facts.Usage) > 0 {
		first := facts.Now
		for _, u := range facts.Usage {
			first = slices.MinFunc([]time.Time{first, u.Since}, time.Time.Compare)
		}
		out.PoliciesSince = &first
	}
	return api.GetSecurityCheck200JSONResponse(out), nil
}

func (s *Server) ApplyAdvice(ctx context.Context, r api.ApplyAdviceRequestObject) (api.ApplyAdviceResponseObject, error) {
	revision := s.engine.Draft().Revision
	c := s.engine.RawDraft()
	l := s.review(c).Findings
	i := slices.IndexFunc(l, func(f review.Finding) bool { return f.Id == r.Body.Finding })
	switch {
	case i < 0:
		return nil, fail(http.StatusNotFound, "The draft has no finding %q. It may be solved already", r.Body.Finding)
	case l[i].Fix == nil:
		return nil, fail(http.StatusConflict, "%s. This needs a decision of yours: %s", l[i].Title, l[i].Text)
	}
	l[i].Fix(&c)
	d, err := s.engine.SetDraft(revision, c, s.guards(ctx)...)
	return api.ApplyAdvice200JSONResponse(d), err
}
