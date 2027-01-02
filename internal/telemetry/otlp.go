package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	logBatch = 500
	logEvery = 2 * time.Second
)

// The parts of OTLP that are used, in its JSON form. Large numbers are text.
type (
	otlpValue struct {
		String string `json:"stringValue"`
	}
	otlpAttr struct {
		Key   string    `json:"key"`
		Value otlpValue `json:"value"`
	}
	otlpResource struct {
		Attributes []otlpAttr `json:"attributes"`
	}
	otlpScope struct {
		Name string `json:"name"`
	}
	otlpPoint struct {
		Attributes []otlpAttr `json:"attributes,omitempty"`
		Start      string     `json:"startTimeUnixNano,omitempty"`
		Time       string     `json:"timeUnixNano"`
		Value      float64    `json:"asDouble"`
	}
	otlpGauge struct {
		Points []otlpPoint `json:"dataPoints"`
	}
	otlpSum struct {
		Points      []otlpPoint `json:"dataPoints"`
		Temporality int         `json:"aggregationTemporality"`
		Monotonic   bool        `json:"isMonotonic"`
	}
	otlpMetric struct {
		Name        string     `json:"name"`
		Description string     `json:"description"`
		Gauge       *otlpGauge `json:"gauge,omitempty"`
		Sum         *otlpSum   `json:"sum,omitempty"`
	}
	otlpLog struct {
		Time       string     `json:"timeUnixNano"`
		Severity   int        `json:"severityNumber"`
		Text       string     `json:"severityText"`
		Body       otlpValue  `json:"body"`
		Attributes []otlpAttr `json:"attributes"`
	}
)

func attributes(fs []Field) []otlpAttr {
	var out []otlpAttr
	for _, f := range fs {
		out = append(out, otlpAttr{f.Key, otlpValue{strings.ToValidUTF8(f.Value, "\uFFFD")}})
	}
	return out
}

func nano(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }

func resource(host string) otlpResource {
	return otlpResource{attributes([]Field{{"service.name", "ngfw"}, {"host.name", host}})}
}

func metricsBody(ms []Metric, host string, start, now time.Time) (any, int) {
	var out []otlpMetric
	n := 0
	for _, m := range ms {
		var ps []otlpPoint
		for _, s := range m.Samples {
			p := otlpPoint{Attributes: attributes(s.Labels), Time: nano(now), Value: s.Value}
			if m.Counter {
				p.Start = nano(start)
			}
			ps = append(ps, p)
		}
		if len(ps) == 0 {
			continue
		}
		n += len(ps)
		x := otlpMetric{Name: m.Name, Description: m.Help}
		if m.Counter {
			x.Sum = &otlpSum{ps, 2, true} // 2 is cumulative
		} else {
			x.Gauge = &otlpGauge{ps}
		}
		out = append(out, x)
	}
	return map[string]any{"resourceMetrics": []any{map[string]any{
		"resource":     resource(host),
		"scopeMetrics": []any{map[string]any{"scope": otlpScope{"ngfw"}, "metrics": out}},
	}}}, n
}

var otlpSeverity = map[int]struct {
	number int
	text   string
}{critical: {21, "FATAL"}, major: {17, "ERROR"}, warning: {13, "WARN"}, notice: {10, "INFO2"}, info: {9, "INFO"}}

func logsBody(rs []Record, host string) any {
	var out []otlpLog
	for _, r := range rs {
		sev := otlpSeverity[r.Severity]
		out = append(out, otlpLog{
			Time: nano(r.Time), Severity: sev.number, Text: sev.text, Body: otlpValue{strings.ToValidUTF8(r.String(), "\uFFFD")},
			Attributes: append(attributes([]Field{{"kind", string(r.Kind)}}), attributes(r.Fields)...),
		})
	}
	return map[string]any{"resourceLogs": []any{map[string]any{
		"resource":  resource(host),
		"scopeLogs": []any{map[string]any{"scope": otlpScope{"ngfw"}, "logRecords": out}},
	}}}
}

// errRefused means that sending the same again does not help.
var errRefused = errors.New("refused")

type otlpClient struct {
	http          *http.Client
	url           string
	authorization string
}

func (o *otlpClient) post(ctx context.Context, path string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("%w: %w", errRefused, err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(o.url, "/")+path, bytes.NewReader(b))
	if err != nil {
		return errors.New("the address is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	if o.authorization != "" {
		req.Header.Set("Authorization", o.authorization)
	}
	resp, err := o.http.Do(req)
	if err != nil {
		return plain(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	switch c := resp.StatusCode; {
	case c < 300:
		return nil
	case c == http.StatusTooManyRequests || c == http.StatusRequestTimeout || c >= 500:
		return fmt.Errorf("the service answered %s", resp.Status)
	default:
		return fmt.Errorf("%w: the service answered %s", errRefused, resp.Status)
	}
}

// openTelemetry sends measurements at set times and log entries in batches,
// each on their own, until ctx ends.
func (m *Manager) openTelemetry(ctx context.Context, s *sink, d api.OpenTelemetry, host string) {
	conf, err := tlsConfig(d.Certificate)
	if err != nil {
		s.fail(err)
		return
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: conf, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second}
	defer tr.CloseIdleConnections()
	o := &otlpClient{url: model.Str(d.Url), authorization: model.Str(d.Authorization), http: &http.Client{
		Transport: tr,
		// Another place must not get the key.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if !model.Bool(d.NoMetrics) {
			m.sendMetrics(ctx, s, o, d, host)
		}
	}()
	if len(s.kinds) > 0 {
		sendLogs(ctx, s, o, host)
	}
	<-done
}

func (m *Manager) sendMetrics(ctx context.Context, s *sink, o *otlpClient, d api.OpenTelemetry, host string) {
	every := time.Minute
	if n := model.Int(d.IntervalSeconds); n > 0 {
		every = time.Duration(n) * time.Second
	}
	start := time.Now()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		// The next measurement replaces one that failed.
		body, n := metricsBody(m.Metrics(ctx), host, start, time.Now())
		if err := o.post(ctx, "/v1/metrics", body); ctx.Err() != nil {
			return
		} else if err != nil {
			s.drop(n)
			s.fail(fmt.Errorf("measurements: %w", err))
		} else {
			s.ok(n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func sendLogs(ctx context.Context, s *sink, o *otlpClient, host string) {
	for {
		var batch []Record
		select {
		case <-ctx.Done():
			return
		case r := <-s.logs:
			batch = append(batch, r)
		}
		full := time.After(logEvery)
	collect:
		for len(batch) < logBatch {
			select {
			case <-ctx.Done():
				return
			case r := <-s.logs:
				batch = append(batch, r)
			case <-full:
				break collect
			}
		}
		for failures := 0; ; failures++ {
			err := o.post(ctx, "/v1/logs", logsBody(batch, host))
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				s.ok(len(batch))
				break
			}
			s.fail(fmt.Errorf("log entries: %w", err))
			if errors.Is(err, errRefused) {
				s.drop(len(batch))
				break
			}
			if !pause(ctx, failures) {
				return
			}
		}
	}
}
