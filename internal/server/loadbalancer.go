package server

import (
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// askProxy sends one command to the proxy and returns its answer.
func askProxy(ctx context.Context, command string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "unix", render.ProxySocket)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	_ = conn.SetDeadline(end)
	if _, err := io.WriteString(conn, command+"\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(conn)
	if err == nil && len(b) == 0 {
		err = errors.New("the answer is empty")
	}
	return string(b), err
}

// published asks the proxy about all services. Without any, it does not run.
func (s *Server) published(ctx context.Context, c model.Config) ([]api.PublishedStatus, []statRow, error) {
	services := model.Published(c)
	if len(services) == 0 {
		return []api.PublishedStatus{}, nil, nil
	}
	text, err := askProxy(ctx, "show stat")
	if err != nil {
		return nil, nil, fail(http.StatusServiceUnavailable, "The proxy does not answer: %v", err)
	}
	rows := statRows(text)
	return publishedStatus(services, rows), rows, nil
}

func (s *Server) GetPublishedStatus(ctx context.Context, _ api.GetPublishedStatusRequestObject) (api.GetPublishedStatusResponseObject, error) {
	l, _, err := s.published(ctx, s.engine.Effective())
	return api.GetPublishedStatus200JSONResponse(l), err
}

func (s *Server) GetLoadBalancers(ctx context.Context, _ api.GetLoadBalancersRequestObject) (api.GetLoadBalancersResponseObject, error) {
	c := s.engine.Effective()
	backends, rows, err := s.published(ctx, c)
	if err != nil {
		return nil, err
	}
	out := api.GetLoadBalancers200JSONResponse{Running: len(rows) > 0, Frontends: frontends(model.Listeners(c), rows), Backends: backends}
	if info, err := askProxy(ctx, "show info"); out.Running && err == nil {
		for l := range strings.Lines(info) {
			k, v, _ := strings.Cut(l, ":")
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				continue
			}
			switch k {
			case "Uptime_sec":
				out.UptimeSeconds = &n
			case "CurrConns":
				out.Connections = &n
			case "Maxconn":
				out.MaxConnections = &n
			}
		}
	}
	return out, nil
}

// statRow is a line of the statistics of HAProxy: a frontend, a backend or a server.
type statRow map[string]string

func statRows(text string) []statRow {
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(text, "# ")))
	r.FieldsPerRecord = -1
	head, err := r.Read()
	if err != nil {
		return nil
	}
	var out []statRow
	for {
		row, err := r.Read()
		if err != nil {
			return out
		}
		m := statRow{}
		for i, h := range head {
			if i < len(row) && row[i] != "" {
				m[h] = row[i]
			}
		}
		out = append(out, m)
	}
}

// num adds the values with these names.
func (r statRow) num(names ...string) int64 {
	var sum int64
	for _, k := range names {
		n, _ := strconv.ParseInt(r[k], 10, 64)
		sum += n
	}
	return sum
}

// some is a value that HAProxy may leave out.
func (r statRow) some(name string) *int64 {
	n, err := strconv.ParseInt(r[name], 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func (r statRow) answers() *api.HttpAnswers {
	if _, ok := r["hrsp_2xx"]; !ok || r["mode"] != "http" {
		return nil
	}
	return &api.HttpAnswers{Ok: r.num("hrsp_1xx", "hrsp_2xx"), Redirect: r.num("hrsp_3xx"), ClientError: r.num("hrsp_4xx"), ServerError: r.num("hrsp_5xx")}
}

func (r statRow) times() *api.ProxyTimes {
	if _, ok := r["ttime"]; !ok {
		return nil
	}
	return &api.ProxyTimes{Queue: r.num("qtime"), Connect: r.num("ctime"), Response: r.num("rtime"), Total: r.num("ttime")}
}

func (r statRow) state() api.PublishedServerStatusState {
	switch st := r["status"]; {
	case strings.HasPrefix(st, "MAINT"):
		return api.PublishedServerStatusStateDisabled
	case strings.HasPrefix(st, "DRAIN"), (strings.HasPrefix(st, "UP") || st == "no check") && r["weight"] == "0":
		return api.PublishedServerStatusStateDraining
	case strings.HasPrefix(st, "UP"):
		return api.PublishedServerStatusStateUp
	case st == "no check":
		return api.PublishedServerStatusStateUnchecked
	}
	return api.PublishedServerStatusStateDown
}

// publishedStatus sorts the statistics by service. What a service sends to other
// servers, such as for some paths, has a backend of its own with :: in its name.
func publishedStatus(services []api.PublishedService, rows []statRow) []api.PublishedStatus {
	out := []api.PublishedStatus{}
	at := map[string]int{}
	for i, x := range services {
		at[render.BackendOf(x.Name)] = i
		p := api.PublishedStatus{Name: x.Name, Mode: model.Ptr(string(x.Mode)), Servers: []api.PublishedServerStatus{}}
		if x.Pool != nil && !model.Made(x.Pool.Name) {
			p.Pool = &x.Pool.Name
		}
		out = append(out, p)
	}
	for _, r := range rows {
		i, main := at[r["pxname"]]
		route := ""
		if !main {
			var base string
			var ok bool
			if base, route, ok = strings.Cut(r["pxname"], "::"); !ok {
				continue
			}
			if i, ok = at[base]; !ok {
				continue
			}
		}
		p := &out[i]
		switch sv := r["svname"]; sv {
		case "FRONTEND":
		case "BACKEND":
			p.Connections += r.num("scur")
			p.TotalConnections += r.num("stot")
			p.BytesIn += r.num("bin")
			p.BytesOut += r.num("bout")
			for to, n := range map[**int64]int64{&p.PerSecond: r.num("rate"), &p.Queued: r.num("qcur"), &p.Errors: r.num("econ", "eresp"), &p.Retries: r.num("wretr", "wredis")} {
				*to = model.Ptr(deref(*to) + n)
			}
			if a := r.answers(); a != nil {
				if b := p.Answers; b != nil {
					a.Ok, a.Redirect, a.ClientError, a.ServerError = a.Ok+b.Ok, a.Redirect+b.Redirect, a.ClientError+b.ClientError, a.ServerError+b.ServerError
				}
				p.Answers = a
			}
			if main {
				p.Up = strings.HasPrefix(r["status"], "UP")
				p.Times, p.ChangedSeconds, p.DownSeconds = r.times(), r.some("lastchg"), r.some("downtime")
			}
		default:
			// A name that stands for several servers has a place for each that DNS could have.
			if r["srid"] != "" && r["status"] == "MAINT (resolution)" && r.num("stot") == 0 {
				continue
			}
			x := api.PublishedServerStatus{Name: sv, Address: r["addr"], State: r.state(), Connections: r.num("scur"), TotalConnections: r.num("stot"),
				Queued: r.some("qcur"), MaxConnections: r.some("slim"), PerSecond: r.some("rate"), Weight: r.some("weight"), BytesIn: r.some("bin"), BytesOut: r.some("bout"),
				Errors: model.Ptr(r.num("econ", "eresp")), Answers: r.answers(), Times: r.times(), Failures: r.some("chkdown"), ChangedSeconds: r.some("lastchg"), DownSeconds: r.some("downtime"),
				CheckMilliseconds: r.some("check_duration")}
			if r["bck"] == "1" {
				x.Backup = model.Ptr(true)
			}
			if main {
				// Servers that follow Kubernetes are no entries here, so nobody can turn them off.
				followed := services[i].Pool != nil && services[i].Pool.Kubernetes != nil
				if n := render.EntryOf(services[i].Servers, sv); n != "" && !followed {
					x.Entry = &n
				}
			} else {
				x.Name = route + "/" + sv
			}
			if why := strings.TrimSpace(r["check_desc"] + " " + r["last_chk"]); why != "" && x.State == api.PublishedServerStatusStateDown {
				x.Check = &why
			}
			p.Servers = append(p.Servers, x)
		}
	}
	return out
}

func deref(n *int64) int64 {
	if n == nil {
		return 0
	}
	return *n
}

func frontends(l []model.Listener, rows []statRow) []api.FrontendStatus {
	out := []api.FrontendStatus{}
	by := map[string]statRow{}
	for _, r := range rows {
		if r["svname"] == "FRONTEND" {
			by[r["pxname"]] = r
		}
	}
	for _, x := range l {
		r := by[fmt.Sprintf("port_%d", x.Local)]
		// What looks at the name first also counts what stays encrypted. Both have to be open.
		door := r
		if front, ok := by[fmt.Sprintf("front_%d", x.Local)]; ok {
			door = front
		}
		f := api.FrontendStatus{Zone: x.Zone, Port: x.Port, Mode: "http", Services: []string{}, Up: r["status"] == "OPEN" && door["status"] == "OPEN",
			Connections: door.num("scur"), MostConnections: door.some("smax"), MaxConnections: door.some("slim"), PerSecond: door.num("rate"), TotalConnections: door.num("stot"),
			BytesIn: door.num("bin"), BytesOut: door.num("bout"), Denied: r.num("dreq", "dresp", "dcon", "dses"), Errors: r.num("ereq"), Answers: r.answers()}
		if x.Address.IsValid() {
			f.Address = model.Ptr(x.Address.String())
		}
		if len(x.Services) > 0 {
			f.Mode = string(x.Mode())
		}
		if f.Answers != nil {
			f.RequestsPerSecond, f.TotalRequests = r.some("req_rate"), r.some("req_tot")
		}
		for _, s := range x.All() {
			if n := model.PolicyOf(s.Name); !slices.Contains(f.Services, n) {
				f.Services = append(f.Services, n)
			}
		}
		out = append(out, f)
	}
	slices.SortStableFunc(out, func(a, b api.FrontendStatus) int {
		return cmp.Or(cmp.Compare(a.Zone, b.Zone), cmp.Compare(a.Port, b.Port))
	})
	return out
}

// TurnServer takes a server out of a load balancer, or puts it back.
func (s *Server) TurnServer(ctx context.Context, r api.TurnServerRequestObject) (api.TurnServerResponseObject, error) {
	words := map[api.ServerTurnState]string{api.ServerTurnStateOn: "gets traffic", api.ServerTurnStateDrain: "drains", api.ServerTurnStateOff: "is off"}
	word, ok := words[r.Body.State]
	if !ok {
		return nil, fail(http.StatusBadRequest, "Use on, drain or off")
	}
	from(ctx).detail = r.Name + " " + r.Entry + " " + string(r.Body.State)
	change := func(c *model.Config) error {
		for i := range model.List(c.ServerPools) {
			p := &(*c.ServerPools)[i]
			for k := range p.Servers {
				if x := &p.Servers[k]; p.Name == r.Name && x.Name == r.Entry {
					x.Draining, x.Disabled = nil, nil
					switch r.Body.State {
					case api.ServerTurnStateDrain:
						x.Draining = model.Ptr(true)
					case api.ServerTurnStateOff:
						x.Disabled = model.Ptr(true)
					}
					return nil
				}
			}
		}
		return fail(http.StatusNotFound, "The load balancer %s has no server %s", r.Name, r.Entry)
	}
	_, err := s.engine.Change(ctx, from(ctx).Name, fmt.Sprintf("Server %s of %s %s", r.Entry, r.Name, word), 0, guarded(guarded(change, watch(ctx)), s.managed))
	if err != nil && !errors.Is(err, engine.ErrNoChanges) {
		return nil, err
	}
	return api.TurnServer204Response{}, nil
}

// The names of measurements of a service, which has its name after them.
const (
	pastRequests = "lb requests "
	pastErrors   = "lb errors "
	pastResponse = "lb response "
	pastServers  = "lb up "
	// maxPastServices leaves room in the history for everything else.
	maxPastServices = 30
)

// balancing remembers what the servers did when they were last asked.
type balancing struct {
	states  map[string]api.PublishedServerStatusState
	working map[string]bool
	failed  bool
}

// measureServers adds the measurements of published services to now, and the
// counters that become speeds. It tells when a server goes down or comes back.
func (s *Server) measureServers(b *balancing, now, counters map[string]float64) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	l, rows, err := s.published(ctx, s.engine.Effective())
	if err != nil {
		// It may only be starting. What is known stays, so nothing is told twice.
		if !b.failed {
			slog.Warn("the load balancer does not answer", "error", err)
		}
		b.failed = true
		return
	}
	b.failed = false
	for _, e := range b.changes(l, unsure(rows)) {
		events.Publish(e[0], e[1], e[2])
	}
	for _, p := range l[:min(len(l), maxPastServices)] {
		counters[pastRequests+p.Name] = float64(p.TotalConnections)
		errs := deref(p.Errors)
		if p.Answers != nil {
			errs = p.Answers.ServerError
		}
		counters[pastErrors+p.Name] = float64(errs)
		if p.Times != nil {
			n := p.Times.Response
			if p.Answers == nil {
				n = p.Times.Connect
			}
			now[pastResponse+p.Name] = float64(n)
		}
		if up, all := working(p); all > 0 {
			now[pastServers+p.Name] = 100 * float64(up) / float64(all)
		}
	}
}

// working counts the servers that can get traffic, among those that should.
func working(p api.PublishedStatus) (up, all int) {
	for _, x := range p.Servers {
		switch x.State {
		case api.PublishedServerStatusStateUp, api.PublishedServerStatusStateUnchecked:
			up, all = up+1, all+1
		case api.PublishedServerStatusStateDown:
			all++
		}
	}
	return up, all
}

// unsure lists the servers whose state is about to be known, by backend and name.
// After it starts, HAProxy takes each server for a good one until its checks say
// something else, and a server that fails is up until it failed often enough.
func unsure(rows []statRow) map[string]bool {
	out := map[string]bool{}
	for _, r := range rows {
		if st := r["status"]; strings.HasPrefix(st, "UP") && (st != "UP" || r["check_status"] == "" || strings.Contains(r["check_status"], "INI")) {
			out[r["pxname"]+" "+r["svname"]] = true
		}
	}
	return out
}

// changes returns the kind, name and text of what happened since the last call.
// Several policies can use one load balancer, which is told once.
func (b *balancing) changes(l []api.PublishedStatus, unsure map[string]bool) [][3]string {
	states, works := map[string]api.PublishedServerStatusState{}, map[string]bool{}
	text := map[string][3]string{}
	for _, p := range l {
		pool := cmp.Or(model.Str(p.Pool), p.Name)
		// What is not sure yet counts as it was.
		p.Servers = slices.Clone(p.Servers)
		for i, x := range p.Servers {
			if old, ok := b.states[pool+" "+x.Name]; ok && unsure[render.BackendOf(p.Name)+" "+x.Name] && old == api.PublishedServerStatusStateDown {
				p.Servers[i].State = old
			}
		}
		if up, all := working(p); all > 0 {
			works[pool] = works[pool] || up > 0
		}
		for _, x := range p.Servers {
			k := pool + " " + x.Name
			// One policy can see it down a moment before the others.
			if old, ok := states[k]; !ok || old != api.PublishedServerStatusStateDown {
				states[k] = x.State
				text[k] = [3]string{pool, x.Name + " (" + x.Address + ")", model.Str(x.Check)}
			}
		}
	}
	var out [][3]string
	for _, k := range slices.Sorted(maps.Keys(states)) {
		t := text[k]
		switch old, is := b.states[k], states[k]; {
		case old == is:
		case is == api.PublishedServerStatusStateDown && old != "":
			why := ""
			if t[2] != "" {
				why = ": " + t[2]
			}
			out = append(out, [3]string{"load-balancer-server-down", t[0], fmt.Sprintf("The server %s of the load balancer %s is down%s", t[1], t[0], why)})
		case is == api.PublishedServerStatusStateUp && old == api.PublishedServerStatusStateDown:
			out = append(out, [3]string{"load-balancer-server-up", t[0], fmt.Sprintf("The server %s of the load balancer %s works again", t[1], t[0])})
		}
	}
	for _, pool := range slices.Sorted(maps.Keys(works)) {
		if old, known := b.working[pool]; known && old != works[pool] {
			if works[pool] {
				out = append(out, [3]string{"load-balancer-up", pool, fmt.Sprintf("The load balancer %s has a working server again", pool)})
			} else {
				out = append(out, [3]string{"load-balancer-down", pool, fmt.Sprintf("No server of the load balancer %s works", pool)})
			}
		}
	}
	b.states, b.working = states, works
	return out
}
