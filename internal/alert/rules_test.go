package alert

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func denied(from string, port int) api.Event {
	return api.Event{Time: time.Now(), Kind: api.EventKindPolicy, Action: model.Ptr(api.EventActionDeny), Policy: model.Ptr("guests"), Source: &from, Destination: model.Ptr("192.0.2.9"), DestinationPort: &port}
}

func TestRules(t *testing.T) {
	rule := api.NotificationRule{Name: "ssh", Log: model.Ptr("action:blocked port:22"), To: &[]string{"me"}}
	commits := []api.AlertKind{api.AlertKindCommit}
	for name, c := range map[string]struct {
		rule func(r *api.NotificationRule)
		to   func(a *api.AlertTarget)
		do   func(m *Manager)
		want string
	}{
		"one entry, with the name of the device": {do: func(m *Manager) {
			m.Seen(denied("10.0.0.5", 80))
			m.Seen(denied("10.0.0.5", 22))
		}, want: "0s ssh: blocked from laptop (10.0.0.5) to 192.0.2.9 port 22 policy guests"},
		"the rest follows after ten minutes": {do: func(m *Manager) {
			for range 4 {
				m.Seen(denied("10.0.0.6", 22))
				time.Sleep(time.Minute)
			}
		}, want: "0s ssh: blocked from 10.0.0.6 to 192.0.2.9 port 22 policy guests|10m0s ssh: 3 times in 2 minutes. The last: blocked from 10.0.0.6 to 192.0.2.9 port 22 policy guests"},
		"only after three in five minutes": {rule: func(r *api.NotificationRule) {
			r.Count, r.Minutes, r.Text = model.Ptr(3), model.Ptr(5), model.Ptr("Somebody tries SSH")
		}, do: func(m *Manager) {
			for range 3 { // too slow
				m.Seen(denied("10.0.0.6", 22))
				time.Sleep(4 * time.Minute)
			}
			time.Sleep(time.Hour)
			for range 3 {
				m.Seen(denied("10.0.0.6", 22))
				time.Sleep(time.Second)
			}
		}, want: "1h12m2s Somebody tries SSH: 3 times in a minute. The last: blocked from 10.0.0.6 to 192.0.2.9 port 22 policy guests"},
		"an event": {rule: func(r *api.NotificationRule) { r.Log, r.Events = nil, &commits }, do: func(m *Manager) {
			for range 2 {
				m.Receive(events.Event{Time: time.Now(), Kind: "commit", Text: "version 2"})
			}
			m.Receive(events.Event{Time: time.Now(), Kind: "link-down", Text: "dsl is down"})
		}, want: "0s version 2|0s version 2"},
		"nothing twice": {rule: func(r *api.NotificationRule) { r.Log, r.Events = nil, &commits }, to: func(a *api.AlertTarget) { a.RulesOnly = nil }, do: func(m *Manager) {
			m.Receive(events.Event{Time: time.Now(), Kind: "commit", Text: "version 2"})
		}, want: "0s version 2"},
		"outside of its time range": {rule: func(r *api.NotificationRule) { r.During = &[]string{"later"} }, do: func(m *Manager) {
			m.Seen(denied("10.0.0.5", 22))
			time.Sleep(2 * time.Hour)
			m.Seen(denied("10.0.0.5", 22))
		}, want: "2h0m0s ssh: blocked from laptop (10.0.0.5) to 192.0.2.9 port 22 policy guests"},
		"a channel outside of its time range": {to: func(a *api.AlertTarget) { a.During, a.RulesOnly = &[]string{"later"}, nil }, do: func(m *Manager) {
			time.Sleep(2 * time.Hour)
			m.Receive(events.Event{Time: time.Now(), Kind: "commit", Text: "first"})
			time.Sleep(21*time.Hour + 30*time.Minute)
			m.Receive(events.Event{Time: time.Now(), Kind: "commit", Text: "second"})
		}, want: "2h0m0s first"},
		"turned off": {rule: func(r *api.NotificationRule) { r.Disabled = model.Ptr(true) }, do: func(m *Manager) { m.Seen(denied("10.0.0.5", 22)) }},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := New()
				m.Device = func(_ context.Context, a string) string { return map[string]string{"10.0.0.5": "laptop"}[a] }
				var got []string
				start := time.Now()
				m.send = func(_ context.Context, _ api.AlertTarget, l []api.AlertEvent, _ *time.Location) error {
					for _, e := range l {
						got = append(got, fmt.Sprintf("%s %s", time.Since(start), e.Message))
					}
					return nil
				}
				r, a := rule, api.AlertTarget{Name: "me", Type: api.AlertTargetTypeEmail, RulesOnly: model.Ptr(true)}
				if c.rule != nil {
					c.rule(&r)
				}
				if c.to != nil {
					c.to(&a)
				}
				m.Follow(t.Context(), model.Config{Alerts: &[]api.AlertTarget{a}, NotificationRules: &[]api.NotificationRule{r},
					TimeRanges: &[]api.TimeRange{{Name: "later", Periods: []api.TimePeriod{{Name: "x", Start: model.Ptr("01:00"), End: model.Ptr("23:00")}}}}})
				ctx, stop := context.WithCancel(t.Context())
				go m.Run(ctx)
				c.do(m)
				time.Sleep(3 * time.Hour)
				synctest.Wait()
				if s := strings.Join(got, "|"); s != c.want {
					t.Errorf("sent %s", s)
				}
				if c.want != "" && fmt.Sprint(model.List(m.Recent()[len(m.Recent())-1].SentTo)) != "[me]" {
					t.Errorf("the page shows %+v", m.Recent())
				}
				stop()
				synctest.Wait()
			})
		})
	}
}

func TestChats(t *testing.T) {
	var path, auth, body, method string
	code, answer := 200, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(r.URL.Path, "token") && code == 200 {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, answer)
			return
		}
		path, auth, body, method = r.URL.Path, r.Header.Get("Authorization"), string(b), r.Method
		w.WriteHeader(code)
		fmt.Fprint(w, answer)
	}))
	defer s.Close()
	for _, p := range []*string{&whatsappAPI, &twilioAPI, &pagerdutyAPI, &microsoftID, &graphAPI, &googleID, &gmailAPI} {
		defer func(old string) { *p = old }(*p)
		*p = s.URL
	}
	googleID = s.URL + "/token"
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	key, _ := json.Marshal(map[string]string{"client_email": "fw@x.iam.gserviceaccount.com", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))})
	e := api.AlertEvent{Time: time.Now(), Event: "link-down", Name: model.Ptr("dsl"), Message: "<!channel> [x](http://y)\ndown"}
	send := func(a api.AlertTarget) error {
		a.Url, a.Token = model.Ptr(s.URL+"/hook"), model.Ptr("tk")
		if a.Type == api.AlertTargetTypeGoogle {
			a.Token = model.Ptr(string(key))
		}
		return Send(t.Context(), a, []api.AlertEvent{e}, time.UTC)
	}
	phone, me := &[]string{"+971501234567"}, &[]string{"me@example.com"}
	for _, c := range []struct {
		a          api.AlertTarget
		path, auth string
		has        []string
	}{
		{api.AlertTarget{Type: api.AlertTargetTypeSlack}, "/hook", "", []string{`\u0026lt;!channel\u0026gt;`}},
		{api.AlertTarget{Type: api.AlertTargetTypeTeams}, "/hook", "", []string{`"type":"AdaptiveCard"`, `\\[x](http`}},
		{api.AlertTarget{Type: api.AlertTargetTypeGoogleChat}, "/hook", "", []string{`‹!channel›`}},
		{api.AlertTarget{Type: api.AlertTargetTypeDiscord}, "/hook", "", []string{`"parse":[]`, `\\[x](http`}},
		{api.AlertTarget{Type: api.AlertTargetTypeMatrix, Recipients: &[]string{"!r:x"}}, "/hook/_matrix/client/v3/rooms/!r:x/send/m.room.message/", "Bearer tk", []string{`"msgtype":"m.text"`}},
		{api.AlertTarget{Type: api.AlertTargetTypeGotify}, "/hook/message", "Bearer tk", []string{`"priority":5`}},
		{api.AlertTarget{Type: api.AlertTargetTypeWhatsapp, Account: model.Ptr("12345"), Template: model.Ptr("firewall"), Recipients: phone}, "/12345/messages", "Bearer tk",
			[]string{`"to":"971501234567"`, `"name":"firewall"`, `"code":"en"`, ` · down"`}},
		{api.AlertTarget{Type: api.AlertTargetTypeSms, Account: model.Ptr("AC1"), Sender: model.Ptr("+12025550123"), Recipients: phone}, "/Accounts/AC1/Messages.json",
			"Basic " + base64.StdEncoding.EncodeToString([]byte("AC1:tk")), []string{"To=" + url.QueryEscape("+971501234567")}},
		{api.AlertTarget{Type: api.AlertTargetTypeMicrosoft365, Account: model.Ptr("app"), Tenant: model.Ptr("t"), Sender: model.Ptr("fw@example.com"), Recipients: me}, "/v1.0/users/fw@example.com/sendMail", "Bearer tok",
			[]string{`"address":"me@example.com"`, `"contentType":"Text"`}},
		{api.AlertTarget{Type: api.AlertTargetTypeGoogle, Sender: model.Ptr("fw@example.com"), Recipients: me}, "/gmail/v1/users/me/messages/send", "Bearer tok", []string{`"raw":"RnJvbTog`}},
		{api.AlertTarget{Type: api.AlertTargetTypePagerduty}, "/hook/v2/enqueue", "", []string{`"event_action":"trigger"`, `/link/dsl"`, `"severity":"warning"`}},
	} {
		if err := send(c.a); err != nil || !strings.HasPrefix(path, c.path) || auth != c.auth {
			t.Errorf("%s: %v %s %s", c.a.Type, err, path, auth)
		}
		if (method == http.MethodPut) != (c.a.Type == api.AlertTargetTypeMatrix) {
			t.Errorf("%s: %s", c.a.Type, method)
		}
		for _, x := range c.has {
			if !strings.Contains(body, x) {
				t.Errorf("%s: %q is missing in %s", c.a.Type, x, body)
			}
		}
	}
	// The end of a problem ends the incident that it opened.
	e.Event, e.Resolved = "link-up", model.Ptr(true)
	if err := send(api.AlertTarget{Type: api.AlertTargetTypePagerduty}); err != nil || !strings.Contains(body, `"event_action":"resolve"`) || !strings.Contains(body, `/link/dsl"`) {
		t.Errorf("%v %s", err, body)
	}
	for _, c := range []struct {
		code      int
		answer    string
		want      string
		permanent bool
	}{
		{400, `{"error":{"message":"Template name does not exist","code":132001}}`, "Template name does not exist", true},
		{404, `no_service`, "no_service", true},
		{429, `{"message":"slow down"}`, "slow down", false},
		{500, `<html>`, "500", false},
	} {
		code, answer = c.code, c.answer
		if err := send(api.AlertTarget{Type: api.AlertTargetTypeSlack}); err == nil || !strings.Contains(err.Error(), c.want) || errors.As(err, new(refusal)) != c.permanent {
			t.Errorf("%d: %v", c.code, err)
		}
	}
	code, answer = 401, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.\r\nTrace ID: 1"}`
	if err := send(api.AlertTarget{Type: api.AlertTargetTypeMicrosoft365, Tenant: model.Ptr("t")}); !errors.As(err, new(refusal)) || !strings.HasSuffix(err.Error(), "secret provided.") {
		t.Error(err)
	}
}
