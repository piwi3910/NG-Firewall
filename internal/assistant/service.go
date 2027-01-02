package assistant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// The part of the Chat Completions API of OpenAI that the assistant needs.
// Many services and programs speak it. They differ in details, so this asks
// for little and accepts much.

const maxAnswer = 16 << 20 // bytes

type message struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
	// Calls stay as the service wrote them. Some put more in them, and want it back.
	Calls  []json.RawMessage `json:"tool_calls,omitempty"`
	CallID string            `json:"tool_call_id,omitempty"`
	// What some services want back next to the calls they led to.
	Reasoning        json.RawMessage `json:"reasoning_content,omitempty"`
	ReasoningDetails json.RawMessage `json:"reasoning_details,omitempty"`
}

type function struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

type toolParam struct {
	Type     string   `json:"type"`
	Function function `json:"function"`
}

type toolCall struct {
	ID    string
	Name  string
	Input []byte
}

type answer struct {
	message message // for the history
	text    string
	calls   []toolCall
	reason  string // why it ended
	used    int    // tokens to count
	size    int    // tokens of the conversation
	wrote   int    // tokens of this answer alone
}

// refused is an answer of the service that is an error.
type refused struct {
	status int
	said   string
	wait   time.Duration
}

func (e *refused) Error() string { return fmt.Sprintf("the service answered %d: %s", e.status, e.said) }

var errRedirect = stopped("The service sends requests to another address. Enter that address for the assistant, if you trust it.")

type service struct {
	url, key string
	http     *http.Client
	pause    time.Duration // before the first new try
}

func newService(set api.Assistant) *service {
	return &service{
		url: model.ServiceBase(model.Str(set.Url)), key: model.Str(set.ApiKey), pause: time.Second,
		http: &http.Client{
			// A model on a small machine can think for minutes.
			Timeout: 30 * time.Minute,
			// A redirect could take the key and the configuration elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
		},
	}
}

// send asks the service, and again when it is busy for a moment.
func (s *service) send(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	for try := 0; ; try++ {
		b, err := s.once(ctx, method, path, body)
		wait := s.pause << (2 * try)
		if errors.Is(err, errRedirect) {
			return nil, err
		}
		var r *refused
		if errors.As(err, &r) {
			if r.status != http.StatusTooManyRequests && r.status < 500 {
				return nil, err
			}
			wait = max(wait, r.wait)
		}
		if err == nil || try == 2 || wait > time.Minute || ctx.Err() != nil {
			return b, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (s *service) once(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, method, s.url+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if s.key != "" {
		r.Header.Set("Authorization", "Bearer "+s.key)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	a, err := s.http.Do(r)
	if err != nil {
		return nil, err
	}
	defer func() { _ = a.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(a.Body, maxAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxAnswer {
		return nil, stopped("The answer of the service is too long.")
	}
	if a.StatusCode != http.StatusOK {
		sec, _ := strconv.Atoi(a.Header.Get("Retry-After"))
		return nil, &refused{status: a.StatusCode, said: said(b), wait: time.Duration(max(sec, 0)) * time.Second}
	}
	return b, nil
}

// said finds the message in an error, which looks different at each service.
func said(b []byte) string {
	var x struct {
		Error   json.RawMessage
		Message string
		Detail  json.RawMessage
	}
	if json.Unmarshal(b, &x) != nil {
		return ""
	}
	for _, raw := range []json.RawMessage{x.Error, x.Detail} {
		var in struct{ Message string }
		var s string
		if json.Unmarshal(raw, &in) == nil && in.Message != "" {
			return in.Message
		}
		if json.Unmarshal(raw, &s) == nil && s != "" {
			return s
		}
	}
	return x.Message
}

// words returns the text of a content, which is a string or a list of parts.
func words(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct{ Type, Text string }
	_ = json.Unmarshal(raw, &parts)
	var b strings.Builder
	for _, p := range parts {
		if p.Type == "text" {
			b.WriteString(p.Text)
		}
	}
	return b.String()
}

var errOther = stopped("The address answers, but not as an OpenAI-compatible service does. Check the address of the assistant. It usually ends with /v1.")

// chat sends the conversation and returns what the model says next.
func (s *service) chat(ctx context.Context, name string, history []message) (answer, error) {
	body, err := json.Marshal(map[string]any{"model": name, "messages": history, "tools": toolParams, "stream": false})
	if err != nil {
		return answer{}, err
	}
	b, err := s.send(ctx, http.MethodPost, "/chat/completions", body)
	if err != nil {
		return answer{}, err
	}
	var x struct {
		Choices []struct {
			Message struct {
				Content          json.RawMessage
				Refusal          string
				Calls            []json.RawMessage `json:"tool_calls"`
				Reasoning        json.RawMessage   `json:"reasoning_content"`
				ReasoningDetails json.RawMessage   `json:"reasoning_details"`
			}
			Reason string `json:"finish_reason"`
		}
		Usage struct {
			Prompt     int `json:"prompt_tokens"`
			Completion int `json:"completion_tokens"`
			Details    struct {
				Cached int `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
		}
	}
	if json.Unmarshal(b, &x) != nil || len(x.Choices) == 0 {
		return answer{}, errOther
	}
	c := x.Choices[0]
	a := answer{text: words(c.Message.Content), reason: c.Reason, size: x.Usage.Prompt + x.Usage.Completion, wrote: x.Usage.Completion}
	if a.size <= 0 {
		// Without a count the daily limit would not work.
		a.size, a.wrote = (len(body)+len(b))/4, len(b)/4
	}
	// What the service still had in its cache costs little.
	a.used = max(a.size-max(x.Usage.Details.Cached, 0), 0)
	if c.Message.Refusal != "" || c.Reason == "content_filter" {
		a.reason = "content_filter"
		return a, nil
	}
	a.message = message{Role: "assistant", Content: a.text}
	for i, raw := range c.Message.Calls {
		t, kept, err := readCall(raw, fmt.Sprintf("call_%d_%d", len(history), i))
		if err != nil {
			return a, errOther
		}
		a.calls = append(a.calls, t)
		a.message.Calls = append(a.message.Calls, kept)
	}
	if len(a.calls) > 0 {
		a.message.Reasoning, a.message.ReasoningDetails = c.Message.Reasoning, c.Message.ReasoningDetails
		if a.text == "" {
			a.message.Content = nil
		}
	}
	return a, nil
}

// readCall returns a call and how it goes back to the service. Some programs
// leave out the id, or write the input as an object.
func readCall(raw json.RawMessage, id string) (toolCall, json.RawMessage, error) {
	var x struct {
		ID       string
		Function struct {
			Name      string
			Arguments json.RawMessage
		}
	}
	if err := json.Unmarshal(raw, &x); err != nil {
		return toolCall{}, nil, err
	}
	input := x.Function.Arguments
	var s string
	if json.Unmarshal(input, &s) == nil {
		input = []byte(s)
	}
	if len(bytes.TrimSpace(input)) == 0 {
		input = []byte("{}")
	}
	if x.ID == "" {
		x.ID = id
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return toolCall{}, nil, err
		}
		m["id"], _ = json.Marshal(id)
		raw, _ = json.Marshal(m)
	}
	return toolCall{ID: x.ID, Name: x.Function.Name, Input: input}, raw, nil
}

// models lists the names that the service knows.
func (s *service) models(ctx context.Context) ([]string, error) {
	b, err := s.send(ctx, http.MethodGet, "/models", nil)
	if err != nil {
		return nil, err
	}
	var x struct{ Data []struct{ ID string } }
	if json.Unmarshal(b, &x) != nil || x.Data == nil {
		return nil, errOther
	}
	out := []string{}
	for _, m := range x.Data {
		if model.ModelName(m.ID) {
			out = append(out, m.ID)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Models asks the service in the draft which models it has, which also shows
// whether its address and key are right.
func (m *Manager) Models(ctx context.Context) (api.AssistantModels, error) {
	set := model.Assistant(m.engine.DraftConfig())
	if !model.SafeService(model.Str(set.Url)) {
		return api.AssistantModels{}, ErrNoService
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	s := newService(set)
	s.pause = time.Hour // somebody waits for this
	names, err := s.models(ctx)
	if err != nil {
		slog.Warn("the service of the assistant does not list its models", "error", m.cleaner().clean(err.Error()))
		why := m.explain(err)
		var r *refused
		if errors.As(err, &r) && (r.status == http.StatusNotFound || r.status == http.StatusMethodNotAllowed) {
			why = "The address is wrong, or this service does not list its models. The address usually ends with /v1. If it is right, enter the name of the model yourself."
		}
		return api.AssistantModels{Models: []string{}, Error: &why}, nil
	}
	return api.AssistantModels{Models: names}, nil
}

// How services say that a model has no functions, or that they are off.
var aboutTools = regexp.MustCompile(`(?i)\btools?\b|tool[_-]|function call`)

// explain turns an error into something an administrator can act on.
func (m *Manager) explain(err error) string {
	var s stopped
	var r *refused
	switch {
	case errors.As(err, &s):
		return string(s)
	case errors.Is(err, ErrSpent):
		return "The assistant used its tokens for today. Raise the daily limit, or go on tomorrow."
	case errors.As(err, &r):
		text := ""
		switch {
		case r.status == http.StatusUnauthorized || r.status == http.StatusForbidden:
			text = "The service refused the key. Check the key of the assistant."
		case r.status == http.StatusPaymentRequired:
			text = "The account at the service has no credit left."
		case r.status == http.StatusNotFound:
			text = "The service does not know this address or this model. Check both. The address usually ends with /v1."
		case r.status == http.StatusTooManyRequests:
			text = "The service has too many requests from this account. Try again later."
		case r.status >= 500:
			text = fmt.Sprintf("The service has a problem of its own (%d). Try again later.", r.status)
		case aboutRoom.MatchString(r.said):
			text = "The conversation does not fit in what the service lets this model read. Raise that limit in the service, or start a new conversation and ask for less at once. In vLLM it is --max-model-len."
		case aboutTools.MatchString(r.said):
			text = "The service does not let this model call functions, which the assistant needs. Turn that on in the service, or choose another model. vLLM needs the options --enable-auto-tool-choice and --tool-call-parser."
		default:
			text = fmt.Sprintf("The service refused the request (%d). The model must be able to call functions, and to read long texts.", r.status)
		}
		// The key can be in it.
		if x := strings.Join(strings.Fields(plain(m.cleaner().clean(r.said))), " "); x != "" {
			if y := []rune(x); len(y) > 300 {
				x = string(y[:299]) + "…"
			}
			text += fmt.Sprintf(" It says: “%s”", x)
		}
		return text
	}
	return "The service cannot be reached. Check its address, and the internet connection and DNS of the firewall."
}
