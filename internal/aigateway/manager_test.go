package aigateway

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/aigateway/front"
	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func example() model.Config {
	return model.Config{
		Users:   []api.User{{Name: "kim"}, {Name: "sam"}},
		Groups:  []api.Group{{Name: "kids", Members: &[]string{"kim"}}},
		Devices: []api.Device{{Name: "printer", Addresses: &[]string{"192.0.2.50"}}},
		AiGateway: &api.AiGateway{
			Enabled: model.Ptr(true), From: &[]string{"lan"},
			Providers: &[]api.AiProvider{{Name: "claude", Type: "anthropic", Key: model.Ptr("secret-key")}, {Name: "home", Type: "other", Address: model.Ptr("http://192.0.2.20:11434/v1")}},
			Models:    &[]api.AiModel{{Name: "fast", Targets: &[]string{"claude/haiku", "home/org/small"}}},
			Profiles: &[]api.AiProfile{
				{Name: "off", Disabled: model.Ptr(true)},
				{Name: "children", Users: &[]string{"kids"}, Sources: &[]string{"house"}, Models: &[]string{"fast"}, RequestsPerMinute: model.Ptr(5), Budget: &api.AiBudget{Period: model.Ptr(api.AiBudgetPeriodDay), Dollars: model.Ptr(2)}},
				{Name: "house", Sources: &[]string{"house"}},
			},
		},
	}
}

func TestSettings(t *testing.T) {
	b, _ := json.Marshal(settings(example(), time.Now()))
	for _, want := range []string{
		`{"name":"claude","catalogue_key":"anthropic","upstream_api_key":"secret-key"}`,
		`{"name":"home","kind":"static","api_base":"http://192.0.2.20:11434/v1","protocol":"openai"}`,
		`"targets":[{"provider":"claude","model":"haiku"},{"provider":"home","model":"org/small"}]`,
		`{"name":"children","models":["fast"],"requests_per_min":5,"budget":{"window":"daily","cost_total_micros":2000000}}`,
		`{"name":"house","models":["*"]}`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in %s", want, b)
		}
	}
	if p := Private(*example().AiGateway); len(p) != 1 || p[0] != "192.0.2.20" {
		t.Error(p)
	}
}

func TestRules(t *testing.T) {
	c := example()
	g := c.AiGateway
	c.TimeRanges = &[]api.TimeRange{{Name: "night", Periods: []api.TimePeriod{{Name: "all", Start: model.Ptr("22:00"), End: model.Ptr("06:00")}}}}
	*g.Models = append(*g.Models, api.AiModel{Name: "big", Targets: &[]string{"claude/opus"}, Balance: model.Ptr(api.AiBalanceSpread)})
	g.PromptClasses = &[]api.AiPromptClass{{Name: "code", Examples: &[]string{"fix this"}, Certainty: model.Ptr(20)}, {Name: "chat", Examples: &[]string{"hello"}}}
	g.ToolServers = &[]api.AiToolServer{{Name: "files", Address: "http://192.0.2.30/mcp", Key: model.Ptr("k"), Header: model.Ptr("X-Key")}, {Name: "old", Address: "https://old.example/mcp", Disabled: model.Ptr(true)}}
	(*g.Profiles)[1].Tools = &[]string{"files"}
	g.Rules = &[]api.AiRule{
		{Name: "sleep", Profiles: &[]string{"children"}, During: &[]string{"night"}, Refuse: model.Ptr(true)},
		{Name: "off", Disabled: model.Ptr(true), Targets: &[]string{"home/x"}},
		{Name: "kinds", Models: &[]string{"fast"}, PromptClasses: &[]string{"code", "chat"}, MinTokens: model.Ptr(5), Targets: &[]string{"claude/opus"}, Balance: model.Ptr(api.AiBalanceFastest)},
	}
	day := time.Date(2027, 1, 1, 12, 0, 0, 0, model.Location(c))
	b, _ := json.Marshal(settings(c, day))
	for _, want := range []string{
		`"name":"fast","targets":[{"provider":"claude","model":"haiku"},{"provider":"home","model":"org/small"}],"rules":[{"when":{"class":"code","min_prompt_tokens":5},"targets":[{"provider":"claude","model":"opus"}],"balance":"lowest-latency","tag":"kinds"},{"when":{"class":"chat",`,
		`{"name":"big","targets":[{"provider":"claude","model":"opus"}],"balance":"weighted"}`,
		`"classes":[{"name":"code","examples":["fix this"],"min_margin":0.2},{"name":"chat","examples":["hello"]}]`,
		`{"name":"files","url":"http://192.0.2.30/mcp","upstream_api_key":"k","auth_header":"X-Key","auth_scheme":"","enabled":true},{"name":"old","url":"https://old.example/mcp","enabled":false}`,
		`{"name":"children","models":["fast"],"tool_servers":["files"],`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in %s", want, b)
		}
	}
	if strings.Contains(string(b), "sleep") {
		t.Error("the rule for the night holds at noon")
	}
	b, _ = json.Marshal(settings(c, day.Add(11*time.Hour)))
	if want := `"rules":[{"callers":["children"],"when":{},"deny":{"status":403,"message":"A rule of`; strings.Count(string(b), want) != 2 {
		t.Errorf("no %s for both models in %s", want, b)
	}
	if p := Private(*g); !slices.Equal(p, []string{"192.0.2.20", "192.0.2.30", "old.example"}) {
		t.Error(p)
	}
}

func TestPeople(t *testing.T) {
	at := func(s, user string) identity.Known {
		return identity.Known{Entry: identity.Entry{Addr: netip.MustParseAddr(s), User: user}}
	}
	r, _ := ipset.Parse("192.0.2.0/24")
	s := people(example(), []identity.Known{at("192.0.2.1", "kim"), at("198.51.100.1", "kim"), at("192.0.2.2", "sam")}, objects.Contents{"house": {r}})
	b, _ := json.Marshal(s)
	want := `{"secret":"","profiles":[{"name":"children","ranges":["192.0.2.1-192.0.2.1"],"models":["fast","haiku","org/small"]},{"name":"house","ranges":["192.0.2.0-192.0.2.255"]}],"names":{"192.0.2.1":"kim","192.0.2.2":"sam","192.0.2.50":"printer","198.51.100.1":"kim"},"settled":false}`
	if string(b) != want {
		t.Error(string(b))
	}
}

// proxy behaves like Fast LLM Proxy.
type proxy struct {
	digest *string
	puts   int
	refuse bool
	seen   http.Header
	path   string
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.seen, p.path = r.Header.Clone(), r.URL.RequestURI()
	switch r.Method + " " + r.URL.Path {
	case "GET /admin/settings":
		_ = json.NewEncoder(w).Encode(map[string]any{"digest": p.digest})
	case "PUT /admin/settings":
		if p.puts++; p.refuse {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":{"message":"no such thing"}}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		d := fmt.Sprintf("%x", sha256.Sum256(b))
		p.digest = &d
	case "GET /livez", "POST /admin/prices/sync":
	case "GET /admin/timeseries":
		_, _ = io.WriteString(w, `[{"at":"2027-01-01T08:00:00Z","requests":6,"upstream_errors":1,"refused_budget":2,"refused_unattributed":3,"unpriced_requests":6,"prompt_tokens":10,"completion_tokens":5,"cost_micros":1000000,"p50_ms":120},
			{"at":"2027-01-01T08:15:00Z","requests":4,"cost_micros":500000,"p50_ms":null}]`)
	case "GET /admin/usage":
		_, _ = io.WriteString(w, `[{"key":"kim","requests":5,"prompt_tokens":10,"completion_tokens":5,"cost_micros":1500000},{"key":null,"requests":2}]`)
	case "GET /admin/budgets":
		_, _ = io.WriteString(w, `[{"principal":"children","cost_total_micros":2000000,"cost_used_micros":500000,"window_start":"2027-01-01T00:00:00Z"}]`)
	case "POST /admin/prompt-classes/evaluate":
		_, _ = io.WriteString(w, `{"classes":[{"class":"code","examples":4,"precision":0.5,"recall":0.75,"collides":true,"nearest":[["chat",0.9]]},{"class":"chat","examples":2,"precision":1,"recall":1,"collides":false,"nearest":[["code",0.9]]}]}`)
	case "GET /admin/providers":
		_, _ = io.WriteString(w, `[{"id":"1","name":"home"}]`)
	case "GET /admin/providers/1/available-models":
		_, _ = io.WriteString(w, `{"models":[{"upstream_model":"org/small"},{"upstream_model":"org/large"}]}`)
	default:
		w.WriteHeader(404)
	}
}

func TestManager(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to give files to the container")
	}
	dir := t.TempDir()
	p := &proxy{}
	up := httptest.NewServer(p)
	defer up.Close()
	u, _ := url.Parse(up.URL)
	f := front.New(u)
	l, err := net.Listen("unix", filepath.Join(dir, "sock"))
	if err != nil {
		t.Fatal(err)
	}
	control := httptest.NewUnstartedServer(f.Control())
	control.Listener = l
	control.Start()
	defer control.Close()

	m := New(filepath.Join(dir, "ai"), filepath.Join(dir, "sock"))
	placed := 0
	m.admin, m.proxy, m.Placed = up.URL, up.URL, func() { placed++ }
	c := example()
	m.Running(c)
	step := func() api.AiGatewayStatus { m.step(context.Background(), c); return m.Status() }
	if s := step(); !s.Working || !*s.Settled || s.Error != nil || p.puts != 1 || placed != 1 {
		t.Fatal(s, p.puts, placed)
	}
	if step(); p.puts != 1 || placed != 1 {
		t.Error("it sends the same settings again")
	}
	if s, err := ReadSecrets(filepath.Join(dir, "ai", "secrets.json")); err != nil || len(s.Key) != 64 {
		t.Error(s, err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "ai", "secrets.json")); st.Mode().Perm() != 0o600 {
		t.Error("others can read the secrets")
	}
	p.digest = nil // it lost its database
	if step(); p.puts != 2 {
		t.Error("it did not get its settings again")
	}

	u2, err := m.Usage(context.Background(), api.HistoryRangeDay)
	if err != nil {
		t.Fatal(err)
	}
	if p.seen.Get(front.AdminHeader) == "" {
		t.Error("it does not say who it is")
	}
	if u2.Total.Requests != 7 || u2.TotalRefused != 5 || u2.TotalFailed != 1 || u2.Unpriced != 3 || u2.Total.Dollars != 1.5 || u2.StepSeconds != 900 || len(u2.Requests) != 2 {
		t.Errorf("%+v", u2)
	}
	if len(u2.People) != 2 || u2.People[0].Key != "kim" || u2.People[1].Key != "" || u2.Budgets[0].Profile != "children" || *u2.Budgets[0].Dollars != 2 || u2.Budgets[0].DollarsUsed != 0.5 {
		t.Errorf("%+v", u2)
	}
	if l, err := m.Models(context.Background(), "home"); err != nil || strings.Join(l, " ") != "org/large org/small" {
		t.Error(l, err)
	}
	if _, err := m.Models(context.Background(), "nobody"); !errors.Is(err, ErrUnknown) {
		t.Error(err)
	}
	if _, err := New(filepath.Join(dir, "other"), "").Usage(context.Background(), api.HistoryRangeDay); !errors.Is(err, ErrOff) {
		t.Error(err)
	}

	p.refuse, p.digest = true, nil
	if s := step(); s.Error == nil || !strings.Contains(*s.Error, "no such thing") || p.puts != 3 {
		t.Error(s, p.puts)
	}
	if s := step(); s.Error == nil || !strings.Contains(*s.Error, "no such thing") || p.puts != 3 {
		t.Error("it tries again at once, or forgot the error", s, p.puts)
	}
	m.Running(model.Config{})
	if s := m.Status(); s.Enabled || s.Working || s.Error != nil {
		t.Error(s)
	}
	if _, err := m.Usage(context.Background(), api.HistoryRangeDay); !errors.Is(err, ErrOff) {
		t.Error("it shows usage while it is off:", err)
	}
}
