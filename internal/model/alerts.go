package model

import (
	"encoding/json"
	"errors"
	"net"
	"net/mail"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// MailServer splits the address of a mail server. The port follows from the
// encryption when it is not given.
func MailServer(a api.AlertTarget) (host, port string) {
	s := Str(a.Server)
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p
	}
	if a.Security != nil {
		switch *a.Security {
		case api.AlertTargetSecurityTls:
			return s, "465"
		case api.AlertTargetSecurityNone:
			return s, "25"
		}
	}
	return s, "587"
}

// NtfyTopic splits the address of a topic of ntfy, such as https://ntfy.sh/topic.
func NtfyTopic(s string) (server, topic string, ok bool) {
	if !updateAddress(s) {
		return "", "", false
	}
	i := strings.LastIndexByte(s, '/')
	// The last slash must not be one of those before the name of the server.
	return s[:i+1], s[i+1:], i > strings.Index(s, "//")+1 && topicRE.MatchString(s[i+1:])
}

var (
	topicRE    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	botRE      = regexp.MustCompile(`^[0-9]{5,20}:[A-Za-z0-9_-]{20,100}$`)
	chatRE     = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{3,40})$`)
	pushoverRE = regexp.MustCompile(`^[A-Za-z0-9]{30}$`)
)

// TelegramToken reports whether s looks like the token of a bot.
func TelegramToken(s string) bool { return botRE.MatchString(s) }

func mailAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}

// ServiceKey is what we need of the key file of a service account of Google.
type ServiceKey struct {
	Email      string `json:"client_email"`
	PrivateKey string `json:"private_key"`
	ID         string `json:"private_key_id"`
}

// GoogleKey reads the key file of a service account.
func GoogleKey(s string) (k ServiceKey, err error) {
	if json.Unmarshal([]byte(s), &k) != nil || !mailAddress(k.Email) || !strings.Contains(k.PrivateKey, "PRIVATE KEY") {
		return k, errors.New("this is not the JSON key file of a service account")
	}
	return k, nil
}

var (
	phoneRE       = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)
	smsFromRE     = regexp.MustCompile(`^(\+[1-9][0-9]{6,14}|[A-Za-z0-9 ]{1,11})$`)
	digitsRE      = regexp.MustCompile(`^[0-9]{5,20}$`)
	twilioRE      = regexp.MustCompile(`^AC[0-9a-f]{32}$`)
	templateRE    = regexp.MustCompile(`^[a-z0-9_]{1,512}$`)
	languageRE    = regexp.MustCompile(`^[a-z]{2,3}(_[A-Z]{2})?$`)
	integrationRE = regexp.MustCompile(`^[A-Za-z0-9]{32}$`)
	guidRE        = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	roomRE        = regexp.MustCompile(`^![^\s:]+(:\S+)?$`)
)

func (v *checker) mailing(a api.AlertTarget, p func(string) []string) {
	if !mailAddress(Str(a.Sender)) {
		v.add(p("sender"), "Enter the e-mail address to send from")
	}
	if len(List(a.Recipients)) == 0 {
		v.add(p("recipients"), "Add an e-mail address")
	}
	for _, r := range List(a.Recipients) {
		if !mailAddress(r) {
			v.add(p("recipients"), "%q is not an e-mail address", r)
		}
	}
}

// notificationRules checks who is told about what.
func (v *checker) notificationRules() {
	seen := map[string]bool{}
	for _, r := range List(v.c.NotificationRules) {
		p := func(f string) []string { return at("notificationRules", r.Name, f) }
		if !nameRE.MatchString(r.Name) {
			v.add(at("notificationRules", r.Name), "%q is not a valid name. %s", r.Name, nameRule)
		}
		if seen[r.Name] {
			v.add(at("notificationRules", r.Name), "%q is used twice", r.Name)
		}
		seen[r.Name] = true
		for _, e := range List(r.Events) {
			if !e.Valid() {
				v.add(p("events"), "%q is not an event", e)
			}
		}
		switch log := strings.TrimSpace(Str(r.Log)) != ""; {
		case log && len(List(r.Events)) > 0:
			v.add(p("log"), "Choose events or a search in the log, not both. Make a second rule for the other")
		case !log && len(List(r.Events)) == 0:
			v.add(p("events"), "Choose what to look for: events, or a search in the log")
		}
		for f, x := range map[string]struct {
			n        *int
			from, to int
		}{"count": {r.Count, 1, 100000}, "minutes": {r.Minutes, 1, 1440}, "quietMinutes": {r.QuietMinutes, 0, 10080}} {
			if x.n != nil && (*x.n < x.from || *x.n > x.to) {
				v.add(p(f), "This must be between %d and %d", x.from, x.to)
			}
		}
		if len(List(r.To)) == 0 {
			v.add(p("to"), "Choose who to tell")
		}
		for _, to := range List(r.To) {
			if !slices.ContainsFunc(List(v.c.Alerts), func(a api.AlertTarget) bool { return a.Name == to }) {
				v.add(p("to"), "There is no channel named %q", to)
			}
		}
		if r.Importance != nil && !r.Importance.Valid() {
			v.add(p("importance"), "%q is not an importance", *r.Importance)
		}
		if t := Str(r.Text); len(t) > 300 || strings.ContainsAny(t, "\r\n") {
			v.add(p("text"), "Use one line of at most 300 letters")
		}
	}
}

func (v *checker) alerts() {
	seen := map[string]bool{}
	for _, a := range List(v.c.Alerts) {
		p := func(f string) []string { return at("alerts", a.Name, f) }
		if !nameRE.MatchString(a.Name) {
			v.add(at("alerts", a.Name), "%q is not a valid name. %s", a.Name, nameRule)
		}
		if seen[a.Name] {
			v.add(at("alerts", a.Name), "%q is used twice", a.Name)
		}
		seen[a.Name] = true
		if a.Events != nil {
			for _, e := range *a.Events {
				if !e.Valid() {
					v.add(p("events"), "%q is not an event", e)
				}
			}
		}
		switch a.Type {
		case api.AlertTargetTypeWebhook:
			if !updateAddress(Str(a.Url)) {
				v.add(p("url"), "Enter an http or https address")
			}
		case api.AlertTargetTypeEmail:
			host, port := MailServer(a)
			if _, err := netip.ParseAddr(host); err != nil && !HostName(host) {
				v.add(p("server"), "Enter the mail server, such as smtp.gmail.com:587")
			} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				v.add(p("server"), "%q is not a port", port)
			}
			v.mailing(a, p)
			if a.Security != nil && *a.Security == api.AlertTargetSecurityNone && Str(a.Password) != "" {
				v.add(p("security"), "A password must not be sent without encryption")
			}
		case api.AlertTargetTypeNtfy:
			if _, _, ok := NtfyTopic(Str(a.Url)); !ok {
				v.add(p("url"), "Enter the address of a topic, such as https://ntfy.sh/fw-k3v9x2mq7t")
			}
			if Str(a.Token) != "" && strings.HasPrefix(Str(a.Url), "http://") {
				v.add(p("url"), "A token must not be sent without encryption. Use an https address")
			}
		case api.AlertTargetTypeTelegram:
			if !TelegramToken(Str(a.Token)) {
				v.add(p("token"), "Enter the token of your bot. The user BotFather in Telegram gives it")
			}
			v.recipients(a, p("recipients"), chatRE, "Send your bot a message, then add the chat", "%q is not the number of a chat")
		case api.AlertTargetTypePushover:
			if !pushoverRE.MatchString(Str(a.Token)) {
				v.add(p("token"), "Enter the API token of an application that you made at pushover.net. It has 30 letters and digits")
			}
			v.recipients(a, p("recipients"), pushoverRE, "Add your user key, which pushover.net shows", "%q is not a user key, which has 30 letters and digits")
		case api.AlertTargetTypeMicrosoft365:
			v.mailing(a, p)
			if t := Str(a.Tenant); !guidRE.MatchString(t) && (!HostName(t) || !strings.Contains(t, ".")) {
				v.add(p("tenant"), "Enter the directory (tenant) ID, which the overview of the application shows")
			}
			if !guidRE.MatchString(Str(a.Account)) {
				v.add(p("account"), "Enter the application (client) ID, which the overview of the application shows")
			}
			if Str(a.Token) == "" {
				v.add(p("token"), "Enter the value of a client secret of the application")
			}
		case api.AlertTargetTypeGoogle:
			v.mailing(a, p)
			if _, err := GoogleKey(Str(a.Token)); err != nil {
				v.add(p("token"), "Paste all of the JSON key file of the service account")
			}
		case api.AlertTargetTypeWhatsapp:
			if !digitsRE.MatchString(Str(a.Account)) {
				v.add(p("account"), "Enter the phone number ID that Meta shows for your business number. It is not the number itself")
			}
			if Str(a.Token) == "" {
				v.add(p("token"), "Enter a permanent access token of a system user at Meta")
			}
			if !templateRE.MatchString(Str(a.Template)) {
				v.add(p("template"), "Enter the name of an approved template. It has small letters, digits and underscores")
			}
			if l := Str(a.Language); l != "" && !languageRE.MatchString(l) {
				v.add(p("language"), "%q is not a language such as en or en_US", l)
			}
			v.recipients(a, p("recipients"), phoneRE, "Add a phone number, such as +971501234567", "%q is not a phone number such as +971501234567")
		case api.AlertTargetTypeSms:
			if !twilioRE.MatchString(Str(a.Account)) {
				v.add(p("account"), "Enter the account SID of Twilio. It starts with AC")
			}
			if Str(a.Token) == "" {
				v.add(p("token"), "Enter the auth token of Twilio")
			}
			if !smsFromRE.MatchString(Str(a.Sender)) {
				v.add(p("sender"), "Enter your number at Twilio, such as +12025550123")
			}
			v.recipients(a, p("recipients"), phoneRE, "Add a phone number, such as +971501234567", "%q is not a phone number such as +971501234567")
		case api.AlertTargetTypeSlack, api.AlertTargetTypeTeams, api.AlertTargetTypeGoogleChat, api.AlertTargetTypeDiscord:
			if !webAddress(Str(a.Url)) {
				v.add(p("url"), "Enter the https address of the webhook")
			}
		case api.AlertTargetTypeMatrix:
			if !webAddress(Str(a.Url)) {
				v.add(p("url"), "Enter the https address of your Matrix server, such as https://matrix.example.com")
			}
			if Str(a.Token) == "" {
				v.add(p("token"), "Enter the access token of the user who writes")
			}
			v.recipients(a, p("recipients"), roomRE, "Add the ID of a room, such as !abc:example.com", "%q is not the ID of a room, which starts with !")
		case api.AlertTargetTypeGotify:
			if !updateAddress(Str(a.Url)) {
				v.add(p("url"), "Enter the address of your Gotify server")
			}
			if Str(a.Token) == "" {
				v.add(p("token"), "Enter the token of an application in Gotify")
			}
		case api.AlertTargetTypePagerduty:
			if !integrationRE.MatchString(Str(a.Token)) {
				v.add(p("token"), "Enter the integration key of an Events API v2 integration. It has 32 letters and digits")
			}
			if u := Str(a.Url); u != "" && !webAddress(u) {
				v.add(p("url"), "%q is not an https address", u)
			}
		default:
			v.add(p("type"), "%q is not a type", a.Type)
		}
	}
}

func (v *checker) recipients(a api.AlertTarget, p []string, is *regexp.Regexp, none, wrong string) {
	if len(List(a.Recipients)) == 0 {
		v.add(p, "%s", none)
	}
	for _, r := range List(a.Recipients) {
		if !is.MatchString(r) {
			v.add(p, wrong, r)
		}
	}
}
