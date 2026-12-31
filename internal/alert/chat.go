package alert

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
	"golang.org/x/oauth2/jwt"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// The services of others. Tests put their own in place.
var (
	whatsappAPI  = "https://graph.facebook.com/v26.0"
	twilioAPI    = "https://api.twilio.com/2010-04-01"
	pagerdutyAPI = "https://events.pagerduty.com"
	microsoftID  = "https://login.microsoftonline.com"
	graphAPI     = "https://graph.microsoft.com"
	googleID     = "https://oauth2.googleapis.com/token"
	gmailAPI     = "https://gmail.googleapis.com"
)

func (u urgency) String() string {
	return map[urgency]string{quiet: "low", normal: "normal", serious: "high"}[u]
}

// Text in a message can come from strangers, such as the path of a request. It
// must not call everybody in the chat or show a link as something else.
var (
	forSlack    = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	forGoogle   = strings.NewReplacer("<", "‹", ">", "›")
	forMarkdown = strings.NewReplacer("\\", "\\\\", "[", "\\[", "*", "\\*", "_", "\\_", "`", "\\`", "~", "\\~", "|", "\\|", "\n", "\n\n")
	forDiscord  = strings.NewReplacer("\\", "\\\\", "[", "\\[", "*", "\\*", "_", "\\_", "`", "\\`", "~", "\\~", "|", "\\|")
)

func toChat(ctx context.Context, a api.AlertTarget, l []api.AlertEvent, zone *time.Location) error {
	to := model.Str(a.Url)
	switch a.Type {
	case api.AlertTargetTypeSlack:
		title, text, _ := together(l, zone, 3000)
		return call(ctx, "Slack", to, "", map[string]any{"text": "*" + forSlack.Replace(title) + "*\n" + forSlack.Replace(text)}, nil)
	case api.AlertTargetTypeTeams:
		title, text, u := together(l, zone, 10000)
		block := func(text string, more map[string]any) map[string]any {
			m := map[string]any{"type": "TextBlock", "text": text, "wrap": true}
			for k, v := range more {
				m[k] = v
			}
			return m
		}
		color := map[urgency]string{quiet: "Default", normal: "Accent", serious: "Attention"}[u]
		return call(ctx, "Teams", to, "", map[string]any{"type": "message", "attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.2", "body": []any{
				block(forMarkdown.Replace(title), map[string]any{"weight": "Bolder", "color": color}), block(forMarkdown.Replace(text), nil),
			}},
		}}}, nil)
	case api.AlertTargetTypeGoogleChat:
		title, text, _ := together(l, zone, 3500)
		return call(ctx, "Google Chat", to, "", map[string]any{"text": "*" + forGoogle.Replace(title) + "*\n" + forGoogle.Replace(text)}, nil)
	case api.AlertTargetTypeDiscord:
		// Discord takes 2,000 letters, and some of them become two.
		title, text, _ := together(l, zone, 900)
		return call(ctx, "Discord", to, "", map[string]any{"content": "**" + forDiscord.Replace(title) + "**\n" + forDiscord.Replace(text), "allowed_mentions": map[string]any{"parse": []string{}}}, nil)
	case api.AlertTargetTypeMatrix:
		title, text, u := together(l, zone, 10000)
		kind := "m.text"
		if u == quiet {
			kind = "m.notice"
		}
		return each(a, func(room string) error {
			return request(ctx, "Matrix", http.MethodPut, strings.TrimRight(to, "/")+"/_matrix/client/v3/rooms/"+url.PathEscape(room)+"/send/m.room.message/"+rand.Text(), model.Str(a.Token),
				map[string]any{"msgtype": kind, "body": title + "\n" + text}, nil)
		})
	case api.AlertTargetTypeGotify:
		title, text, u := together(l, zone, 10000)
		return call(ctx, "Gotify", strings.TrimRight(to, "/")+"/message", model.Str(a.Token),
			map[string]any{"title": title, "message": text, "priority": map[urgency]int{quiet: 1, normal: 5, serious: 8}[u]}, nil)
	case api.AlertTargetTypeWhatsapp:
		title, text, _ := together(l, zone, 900)
		language := model.Str(a.Language)
		if language == "" {
			language = "en"
		}
		// Meta refuses a value with line breaks or many spaces.
		text = strings.Join(strings.Fields(strings.ReplaceAll(title+": "+text, "\n", " · ")), " ")
		return each(a, func(phone string) error {
			return call(ctx, "WhatsApp", whatsappAPI+"/"+model.Str(a.Account)+"/messages", model.Str(a.Token), map[string]any{
				"messaging_product": "whatsapp", "to": strings.TrimPrefix(phone, "+"), "type": "template",
				"template": map[string]any{"name": model.Str(a.Template), "language": map[string]string{"code": language},
					"components": []any{map[string]any{"type": "body", "parameters": []any{map[string]string{"type": "text", "text": text}}}}},
			}, nil)
		})
	case api.AlertTargetTypeSms:
		// Each part of an SMS costs money.
		title, text, _ := together(l, zone, 300)
		return each(a, func(phone string) error {
			form := url.Values{"To": {phone}, "From": {model.Str(a.Sender)}, "Body": {title + ": " + text}}
			r, err := http.NewRequestWithContext(ctx, http.MethodPost, twilioAPI+"/Accounts/"+model.Str(a.Account)+"/Messages.json", strings.NewReader(form.Encode()))
			if err != nil {
				return err
			}
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetBasicAuth(model.Str(a.Account), model.Str(a.Token))
			return do(r, "Twilio", nil)
		})
	}
	return fmt.Errorf("%q is not a way to send a message", a.Type)
}

// toPagerduty opens an incident, or ends it when the problem is over.
func toPagerduty(ctx context.Context, a api.AlertTarget, e api.AlertEvent) error {
	host, _ := os.Hostname()
	// The begin and the end of a problem differ in the last word, such as
	// link-down and link-up.
	about := e.Event + "/" + model.Str(e.Name)
	if i := strings.LastIndexByte(e.Event, '-'); i > 0 {
		about = e.Event[:i] + "/" + model.Str(e.Name)
	}
	if e.Event == LogEvent {
		about = "rule/" + model.Str(e.Rule)
	}
	to := model.Str(a.Url)
	if to == "" {
		to = pagerdutyAPI
	}
	m := map[string]any{"routing_key": model.Str(a.Token), "event_action": "trigger", "dedup_key": host + "/" + about}
	if model.Bool(e.Resolved) {
		m["event_action"] = "resolve"
	} else {
		text := e.Message
		if len(text) > 1000 {
			text = strings.ToValidUTF8(text[:1000], "")
		}
		m["payload"] = map[string]any{"summary": text, "source": host, "timestamp": e.Time.UTC().Format(time.RFC3339), "class": e.Event,
			"severity": map[urgency]string{quiet: "info", normal: "warning", serious: "critical"}[urgencyOf(e)]}
	}
	return call(ctx, "PagerDuty", strings.TrimRight(to, "/")+"/v2/enqueue", "", m, nil)
}

func mails(a api.AlertTarget) bool {
	return a.Type == api.AlertTargetTypeEmail || a.Type == api.AlertTargetTypeMicrosoft365 || a.Type == api.AlertTargetTypeGoogle
}

// Mail sends a message to the recipients of a, which must be one of the types for mail.
func Mail(ctx context.Context, a api.AlertTarget, subject, text string) error {
	switch a.Type {
	case api.AlertTargetTypeEmail:
		return mailTo(ctx, a, subject, text)
	case api.AlertTargetTypeMicrosoft365:
		c := clientcredentials.Config{ClientID: model.Str(a.Account), ClientSecret: model.Str(a.Token), Scopes: []string{graphAPI + "/.default"},
			TokenURL: microsoftID + "/" + model.Str(a.Tenant) + "/oauth2/v2.0/token"}
		t, err := token(ctx, "Microsoft", c.TokenSource(ctx))
		if err != nil {
			return err
		}
		to := []any{}
		for _, r := range model.List(a.Recipients) {
			to = append(to, map[string]any{"emailAddress": map[string]string{"address": r}})
		}
		return call(ctx, "Microsoft", graphAPI+"/v1.0/users/"+url.PathEscape(model.Str(a.Sender))+"/sendMail", t, map[string]any{
			"message":         map[string]any{"subject": oneLine(subject), "body": map[string]string{"contentType": "Text", "content": text}, "toRecipients": to},
			"saveToSentItems": false,
		}, nil)
	case api.AlertTargetTypeGoogle:
		k, err := model.GoogleKey(model.Str(a.Token))
		if err != nil {
			return err
		}
		c := jwt.Config{Email: k.Email, PrivateKey: []byte(k.PrivateKey), PrivateKeyID: k.ID, Subject: model.Str(a.Sender),
			Scopes: []string{"https://www.googleapis.com/auth/gmail.send"}, TokenURL: googleID}
		t, err := token(ctx, "Google", c.TokenSource(ctx))
		if err != nil {
			return err
		}
		m, err := compose(a, subject, text)
		if err != nil {
			return err
		}
		return call(ctx, "Google", gmailAPI+"/gmail/v1/users/me/messages/send", t, map[string]string{"raw": base64.URLEncoding.EncodeToString(m)}, nil)
	}
	return fmt.Errorf("%s does not send mail", a.Name)
}

func token(_ context.Context, service string, s oauth2.TokenSource) (string, error) {
	t, err := s.Token()
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		why := re.ErrorDescription
		if why == "" {
			why = reason(re.Body)
		}
		why, _, _ = strings.Cut(why, "\r\n") // Microsoft adds numbers for its support
		err = fmt.Errorf("%s does not accept the application: %s", service, why)
		if c := re.Response.StatusCode; c >= 400 && c < 500 && c != http.StatusTooManyRequests {
			return "", refusal{err}
		}
		return "", err
	}
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", err
	}
	return t.AccessToken, nil
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
