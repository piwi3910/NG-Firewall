package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// The services behind the apps. Tests put their own in place.
var (
	telegramAPI = "https://api.telegram.org"
	pushoverAPI = "https://api.pushover.net"
)

// refusal is an answer that stays the same when we ask again soon. Services
// block senders that do so.
type refusal struct{ error }

// rings reports whether a message makes a sound for somebody, so that several
// events at once are better one message.
func rings(a api.AlertTarget) bool {
	return !model.Mails(a) && a.Type != api.AlertTargetTypeWebhook && a.Type != api.AlertTargetTypePagerduty
}

type urgency int

const (
	quiet   urgency = iota // no sound
	normal                 //
	serious                // also when the phone is set to be quiet, where the app allows that
)

// Kinds of events, with everything that starts with them.
var (
	seriousKinds = []string{"fault", "power", "attack", "quarantine", "cluster", "line-down", "load-balancer-down", "storage-down", "storage-drive-failed", "threat", "malware", "watchdog-gave-up", "watchdog-restart"}
	quietKinds   = []string{"commit", "update", "certificate-received", "line-slow"}
)

func urgencyOf(e api.AlertEvent) urgency {
	is := func(kinds []string) bool {
		return slices.ContainsFunc(kinds, func(k string) bool { return e.Event == k || strings.HasPrefix(e.Event, k+"-") })
	}
	if e.Importance != nil {
		return map[api.AlertEventImportance]urgency{api.AlertEventImportanceLow: quiet, api.AlertEventImportanceNormal: normal, api.AlertEventImportanceHigh: serious}[*e.Importance]
	}
	switch {
	case model.Bool(e.Resolved), is(quietKinds):
		return quiet
	case is(seriousKinds):
		return serious
	}
	return normal
}

// together puts events in one message.
func together(l []api.AlertEvent, zone *time.Location, longest int) (title, text string, u urgency) {
	title, _ = os.Hostname()
	var lines []string
	for _, e := range l {
		s := e.Message
		if time.Since(e.Time) > 2*time.Minute { // the phone shows when it arrived
			s = e.Time.In(zone).Format("15:04") + " " + s
		}
		lines = append(lines, s)
		u = max(u, urgencyOf(e))
	}
	text = strings.Join(lines, "\n")
	if len(text) > longest {
		const more = "\n…"
		text = strings.ToValidUTF8(text[:longest-len(more)], "") + more
	}
	return title, text, u
}

// call sends v as JSON and reads the answer into out.
func call(ctx context.Context, service, to, token string, v, out any) error {
	return request(ctx, service, http.MethodPost, to, token, v, out)
}

func request(ctx context.Context, service, method, to, token string, v, out any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, method, to, bytes.NewReader(b))
	if err != nil {
		return errors.New("the address is not valid") // err would show it
	}
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return do(r, service, out)
}

func do(r *http.Request, service string, out any) error {
	r.Header.Set("User-Agent", "Kuvryn-Guard")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address, which holds a secret
		}
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 == 2 {
		if out != nil && json.Unmarshal(body, out) != nil {
			return fmt.Errorf("%s gave an answer that makes no sense", service)
		}
		return nil
	}
	said := reason(body)
	if said == "" {
		said = resp.Status
	}
	err = fmt.Errorf("%s answered: %s", service, said)
	if c := resp.StatusCode; c >= 400 && c < 500 && c != http.StatusTooManyRequests && c != http.StatusRequestTimeout {
		return refusal{err}
	}
	return err
}

// reason finds the explanation in the answer of a service. Each has its own way.
func reason(body []byte) string {
	var why map[string]any
	if json.Unmarshal(body, &why) != nil {
		if s := strings.TrimSpace(string(body)); len(s) < 100 && !strings.ContainsAny(s, "<\n") {
			return s // Slack
		}
		return ""
	}
	if e, ok := why["error"].(map[string]any); ok {
		why = e
	}
	for _, k := range []string{"description", "errorDescription", "error_description", "message", "errors", "error"} {
		switch v := why[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case []any:
			return strings.Trim(fmt.Sprint(v), "[]")
		}
	}
	return ""
}

func toPhone(ctx context.Context, a api.AlertTarget, l []api.AlertEvent, zone *time.Location) error {
	switch a.Type {
	case api.AlertTargetTypeNtfy:
		server, topic, ok := model.NtfyTopic(model.Str(a.Url))
		if !ok {
			return errors.New("the address of the topic is not valid")
		}
		title, text, u := together(l, zone, 3500)
		m := map[string]any{"topic": topic, "title": title, "message": text, "priority": map[urgency]int{quiet: 2, normal: 3, serious: 4}[u]}
		if u == serious {
			m["tags"] = []string{"warning"}
		} else if len(l) == 1 && model.Bool(l[0].Resolved) {
			m["tags"] = []string{"white_check_mark"}
		}
		return call(ctx, "ntfy", server, model.Str(a.Token), m, nil)
	case api.AlertTargetTypeTelegram:
		title, text, u := together(l, zone, 3500)
		return each(a, func(chat string) error {
			return call(ctx, "Telegram", telegramAPI+"/bot"+model.Str(a.Token)+"/sendMessage", "",
				map[string]any{"chat_id": chat, "text": title + "\n" + text, "disable_notification": u == quiet, "link_preview_options": map[string]bool{"is_disabled": true}}, nil)
		})
	case api.AlertTargetTypePushover:
		title, text, u := together(l, zone, 1000)
		return each(a, func(user string) error {
			return call(ctx, "Pushover", pushoverAPI+"/1/messages.json", "",
				map[string]any{"token": model.Str(a.Token), "user": user, "title": title, "message": text, "priority": map[urgency]int{quiet: -1, normal: 0, serious: 1}[u]}, nil)
		})
	default:
		return toChat(ctx, a, l, zone)
	}
}

// each sends to everybody. Who got the message does not get it again when it
// fails for another, unless it fails for all.
func each(a api.AlertTarget, send func(to string) error) error {
	var errs []error
	l := model.List(a.Recipients)
	for _, to := range l {
		if err := send(to); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", to, err))
		}
	}
	if len(errs) == 0 {
		return nil
	}
	err := errors.Join(errs...)
	if len(errs) < len(l) {
		return partly{err}
	}
	return err
}

// partly is a message that did not reach everybody.
type partly struct{ error }

func (p partly) Unwrap() error { return p.error }

// Chats lists who wrote to a Telegram bot in the last day.
func Chats(ctx context.Context, token string) ([]api.TelegramChat, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	type chat struct {
		ID        int64  `json:"id"`
		Title     string `json:"title"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
	}
	type message struct {
		Chat chat `json:"chat"`
	}
	var answer struct {
		Result []struct {
			Message *message `json:"message"`
			Channel *message `json:"channel_post"`
			Member  *message `json:"my_chat_member"`
		} `json:"result"`
	}
	if !model.TelegramToken(token) {
		return nil, errors.New("this is not a token of a bot. It looks like 123456789:AAF…")
	}
	if err := call(ctx, "Telegram", telegramAPI+"/bot"+token+"/getUpdates", "", map[string]any{}, &answer); err != nil {
		return nil, err
	}
	out := []api.TelegramChat{}
	for _, u := range answer.Result {
		for _, m := range []*message{u.Message, u.Channel, u.Member} {
			if m == nil {
				continue
			}
			id := strconv.FormatInt(m.Chat.ID, 10)
			if slices.ContainsFunc(out, func(c api.TelegramChat) bool { return c.Id == id }) {
				continue
			}
			name := strings.TrimSpace(m.Chat.Title + " " + m.Chat.FirstName + " " + m.Chat.LastName)
			if name == "" {
				name = id
			}
			out = append(out, api.TelegramChat{Id: id, Title: name})
		}
	}
	return out, nil
}
