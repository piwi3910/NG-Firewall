package aigateway

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// What the gateway was used for, for our own pages and the command line.

var (
	// ErrOff says that there is nothing to ask.
	ErrOff = errors.New("the AI gateway is off")
	// ErrStarting says that the gateway does not answer yet.
	ErrStarting = errors.New("the AI gateway is starting. Try again in a moment")
	// ErrUnknown says that the gateway has no such provider.
	ErrUnknown = errors.New("the AI gateway does not know this provider. Commit it first")
)

// spans are how far back each range goes, and the seconds between two values.
var spans = map[api.HistoryRange]struct {
	long time.Duration
	step int
}{
	api.HistoryRangeHour: {time.Hour, 60}, api.HistoryRangeDay: {24 * time.Hour, 900},
	api.HistoryRangeWeek: {7 * 24 * time.Hour, 3600}, api.HistoryRangeMonth: {31 * 24 * time.Hour, 21600},
}

const micros = 1e6 // parts of a dollar, which the gateway counts in

// ask is call for somebody who looks at a page.
func (m *Manager) ask(ctx context.Context, method, path string, out any) error {
	m.mu.Lock()
	on, s := m.config != nil, m.secrets
	m.mu.Unlock()
	if !on {
		return ErrOff
	}
	if s.Caller == "" {
		return ErrStarting
	}
	err := m.call(ctx, s, method, path, nil, out)
	var no *refusal
	if err != nil && ctx.Err() == nil && !errors.As(err, &no) {
		return ErrStarting
	}
	return err
}

// Usage counts requests, tokens and money.
func (m *Manager) Usage(ctx context.Context, r api.HistoryRange) (api.AiUsage, error) {
	span, ok := spans[r]
	if !ok {
		span = spans[api.HistoryRangeDay]
	}
	out := api.AiUsage{Requests: []float64{}, Failed: []float64{}, Refused: []float64{}, Tokens: []float64{}, Dollars: []float64{}, Milliseconds: []float64{}, Budgets: []api.AiBudgetStatus{}}
	until := time.Now()
	since := until.Add(-span.long)
	window := url.Values{"since": {since.UTC().Format(time.RFC3339)}, "until": {until.UTC().Format(time.RFC3339)}}
	with := func(key, value string) string {
		v := url.Values{key: {value}}
		for k, l := range window {
			v[k] = l
		}
		return v.Encode()
	}
	var points []struct {
		At           time.Time `json:"at"`
		Requests     int64     `json:"requests"`
		Errors       int64     `json:"upstream_errors"`
		NotAllowed   int64     `json:"refused_authorisation"`
		TooFast      int64     `json:"refused_rate_limit"`
		OverBudget   int64     `json:"refused_budget"`
		Unknown      int64     `json:"refused_unattributed"` // without a profile or for an unknown model, not in requests
		NoBackend    int64     `json:"refused_no_backend"`
		Input        int64     `json:"prompt_tokens"`
		Output       int64     `json:"completion_tokens"`
		Cost         int64     `json:"cost_micros"`
		Unpriced     int64     `json:"unpriced_requests"`
		Milliseconds *float64  `json:"p50_ms"`
	}
	if err := m.ask(ctx, http.MethodGet, "/admin/timeseries?"+with("bucket", strconv.Itoa(span.step)), &points); err != nil {
		return out, err
	}
	out.From, out.StepSeconds = since, span.step
	if len(points) > 0 {
		out.From = points[0].At
	}
	if len(points) > 1 { // the gateway rounds the step
		out.StepSeconds = int(points[1].At.Sub(points[0].At).Seconds())
	}
	var cost int64
	for _, p := range points {
		refused := p.NotAllowed + p.TooFast + p.OverBudget
		failed := p.Errors + p.NoBackend
		served := max(0, p.Requests-refused-failed)
		out.Total.Requests += served
		out.Total.InputTokens += p.Input
		out.Total.OutputTokens += p.Output
		cost += p.Cost
		out.TotalFailed += failed
		out.TotalRefused += refused + p.Unknown
		out.Unpriced += max(0, min(served, p.Unpriced-refused-failed))
		out.Requests, out.Failed, out.Refused = append(out.Requests, float64(served)), append(out.Failed, float64(failed)), append(out.Refused, float64(refused+p.Unknown))
		out.Tokens, out.Dollars = append(out.Tokens, float64(p.Input+p.Output)), append(out.Dollars, float64(p.Cost)/micros)
		half := -1.0
		if p.Milliseconds != nil {
			half = *p.Milliseconds
		}
		out.Milliseconds = append(out.Milliseconds, half)
	}
	out.Total.Dollars = float64(cost) / micros
	by := func(what string) ([]api.AiUsed, error) {
		var rows []struct {
			Key      *string `json:"key"`
			Requests int64   `json:"requests"`
			Input    int64   `json:"prompt_tokens"`
			Output   int64   `json:"completion_tokens"`
			Cost     int64   `json:"cost_micros"`
		}
		err := m.ask(ctx, http.MethodGet, "/admin/usage?"+with("group_by", what), &rows)
		l := []api.AiUsed{}
		for _, x := range rows {
			l = append(l, api.AiUsed{Key: model.Str(x.Key), Requests: x.Requests, InputTokens: x.Input, OutputTokens: x.Output, Dollars: float64(x.Cost) / micros})
		}
		return l, err
	}
	var err error
	for what, l := range map[string]*[]api.AiUsed{"frontend_model": &out.Models, "principal": &out.Profiles, "subject": &out.People} {
		if *l, err = by(what); err != nil {
			return out, err
		}
	}
	var budgets []struct {
		Profile    string    `json:"principal"`
		Tokens     *int64    `json:"tokens_total"`
		TokensUsed int64     `json:"tokens_used"`
		Cost       *int64    `json:"cost_total_micros"`
		CostUsed   int64     `json:"cost_used_micros"`
		Since      time.Time `json:"window_start"`
	}
	if err := m.ask(ctx, http.MethodGet, "/admin/budgets", &budgets); err != nil {
		return out, err
	}
	for _, b := range budgets {
		s := api.AiBudgetStatus{Profile: b.Profile, Since: b.Since, Tokens: b.Tokens, TokensUsed: b.TokensUsed, DollarsUsed: float64(b.CostUsed) / micros}
		if b.Cost != nil {
			s.Dollars = model.Ptr(float64(*b.Cost) / micros)
		}
		out.Budgets = append(out.Budgets, s)
	}
	slices.SortFunc(out.Budgets, func(a, b api.AiBudgetStatus) int { return strings.Compare(a.Profile, b.Profile) })
	return out, nil
}

// Models asks a provider what it offers.
func (m *Manager) Models(ctx context.Context, provider string) ([]string, error) {
	var providers []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := m.ask(ctx, http.MethodGet, "/admin/providers", &providers); err != nil {
		return nil, err
	}
	for _, p := range providers {
		if p.Name != provider {
			continue
		}
		var offered struct {
			Models []struct {
				Name string `json:"upstream_model"`
			} `json:"models"`
		}
		if err := m.ask(ctx, http.MethodGet, "/admin/providers/"+url.PathEscape(p.ID)+"/available-models", &offered); err != nil {
			return nil, err
		}
		out := []string{}
		for _, x := range offered.Models {
			out = append(out, x.Name)
		}
		slices.Sort(out)
		return slices.Compact(out), nil
	}
	return nil, ErrUnknown
}

// Classes says how well the gateway tells kinds of questions apart.
func (m *Manager) Classes(ctx context.Context) ([]api.AiClassReport, error) {
	c := m.running()
	if c == nil {
		return nil, ErrOff
	}
	out := []api.AiClassReport{}
	if g, _ := model.AiGateway(*c); len(model.Items(g.PromptClasses)) == 0 {
		return out, nil
	}
	var said struct {
		Note    string `json:"note"`
		Classes []struct {
			Name      string  `json:"class"`
			Examples  int     `json:"examples"`
			Precision float32 `json:"precision"`
			Recall    float32 `json:"recall"`
			Collides  bool    `json:"collides"`
			Nearest   [][]any `json:"nearest"`
		} `json:"classes"`
	}
	if err := m.ask(ctx, http.MethodPost, "/admin/prompt-classes/evaluate", &said); err != nil {
		return nil, err
	}
	if len(said.Classes) == 0 && said.Note != "" {
		// It starts again with the part for this after the first one was added.
		return nil, ErrStarting
	}
	for _, x := range said.Classes {
		r := api.AiClassReport{Name: x.Name, Examples: x.Examples, Recognized: x.Recall, Trust: x.Precision}
		if x.Collides && len(x.Nearest) > 0 && len(x.Nearest[0]) > 0 {
			if s, ok := x.Nearest[0][0].(string); ok {
				r.Like = &s
			}
		}
		out = append(out, r)
	}
	return out, nil
}
