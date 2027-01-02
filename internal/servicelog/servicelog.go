// Package servicelog puts what the services of the firewall write to the system
// journal in the log of the firewall, such as the addresses that DHCP gives out.
package servicelog

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/audit"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

const (
	history = 5000 // messages to read from before the start
	// perMinute is how many messages of one service count in a minute. A service
	// in trouble, or a busy website whose requests are logged, would otherwise
	// push out what the others said.
	perMinute = 300
	longest   = 1000 // characters of a message
)

// Reader follows the journal.
type Reader struct {
	log   *traffic.Log
	audit *audit.Log
	// Clean gives what hides secrets that are in the configuration now.
	Clean func() func(string) string
	// Tell hears about each message of a service.
	Tell func(api.Event)

	hide    func(string) string
	hideAt  time.Time
	minute  time.Time
	counts  map[api.LogPart]int
	refresh time.Duration
}

// New returns a reader that adds to the services of l.
func New(l *traffic.Log, a *audit.Log) *Reader {
	return &Reader{log: l, audit: a, counts: map[api.LogPart]int{}, refresh: time.Second}
}

// Start fills the log with what is known from before, which is before.
func (r *Reader) Start(before []api.Event) {
	before = append(before, r.log.Find(traffic.Query{Kind: api.EventKindSystem, Limit: 2000})...)
	if r.audit != nil {
		for _, a := range r.audit.Read(audit.Query{Limit: 1000}) {
			before = append(before, traffic.Did(a))
		}
	}
	// What was added meanwhile is in the two other logs too, except news of the VPN.
	r.log.Services.Fill(before, func(e api.Event) bool {
		return e.Kind == api.EventKindService && *e.Part == api.LogPartVpn
	})
}

// VPN adds news of a VPN peer that no service writes itself.
func (r *Reader) VPN(name, text string) {
	e := api.Event{Time: time.Now(), Kind: api.EventKindService, Part: model.Ptr(api.LogPartVpn), Level: model.Ptr(api.EventLevelInfo), Name: &name, Text: &text}
	r.log.Services.Add(e)
	if r.Tell != nil {
		r.Tell(e)
	}
}

// Run reads the journal until ctx ends.
func (r *Reader) Run(ctx context.Context) {
	args := []string{"--lines=" + strconv.Itoa(history), "--since=-7d"}
	for _, u := range traffic.Units() {
		args = append(args, "--unit="+u)
	}
	var before []api.Event
	cursor := ""
	if err := read(ctx, args, func(e entry) {
		cursor = e.Cursor
		if x, ok := r.event(e); ok {
			before = append(before, x)
		}
	}); err != nil && ctx.Err() == nil {
		slog.Warn("earlier messages of services cannot be read", "error", err)
	}
	r.Start(before)
	for ctx.Err() == nil {
		// Patterns of units only find those that wrote something already, so this
		// reads everything and picks.
		args := []string{"--follow", "--lines=0"}
		if cursor != "" {
			args = []string{"--follow", "--no-tail", "--after-cursor=" + cursor}
		}
		err := read(ctx, args, func(e entry) {
			cursor = e.Cursor
			if x, ok := r.event(e); ok && r.fits(&x, time.Now()) {
				r.log.Services.Add(x)
				if r.Tell != nil {
					r.Tell(x)
				}
			}
		})
		if ctx.Err() == nil {
			slog.Debug("the journal ended", "error", err)
			cursor = "" // it may be the reason
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
}

// fits keeps a service from filling the log. The last message that counts in a
// minute says so.
func (r *Reader) fits(e *api.Event, now time.Time) bool {
	if now.Sub(r.minute) >= time.Minute {
		r.minute = now
		clear(r.counts)
	}
	r.counts[*e.Part]++
	n := r.counts[*e.Part]
	if n == perMinute {
		e.Level = model.Ptr(api.EventLevelWarning)
		e.Text = model.Ptr(fmt.Sprintf("More than %d messages in a minute. The rest of this minute is only in the system journal", perMinute-1))
	}
	return n <= perMinute
}

func read(ctx context.Context, args []string, take func(entry)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", append([]string{"--quiet", "--no-pager", "--output=json",
		"--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,UNIT,_PID"}, args...)...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	err = parse(pipe, take)
	cancel()
	_ = cmd.Wait()
	return err
}

// entry is a line of journalctl --output=json.
type entry struct {
	Cursor   string          `json:"__CURSOR"`
	Time     string          `json:"__REALTIME_TIMESTAMP"`
	Message  json.RawMessage `json:"MESSAGE"`
	Priority string          `json:"PRIORITY"`
	Program  string          `json:"SYSLOG_IDENTIFIER"`
	Unit     string          `json:"_SYSTEMD_UNIT"`
	About    string          `json:"UNIT"` // the unit that systemd itself writes about
	Process  string          `json:"_PID"`
}

func parse(in io.Reader, take func(entry)) error {
	rd := bufio.NewReaderSize(in, 1<<16)
	for {
		line, err := rd.ReadBytes('\n')
		var e entry
		// A field that comes twice is a list, which no service of ours does.
		if len(line) > 1 && json.Unmarshal(line, &e) == nil {
			take(e)
		}
		if err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
	}
}

// text reads a message, which is a list of bytes when it is not plain text.
func (e entry) text() string {
	var s string
	if json.Unmarshal(e.Message, &s) == nil {
		return s
	}
	var n []uint16
	if json.Unmarshal(e.Message, &n) != nil {
		return ""
	}
	b := make([]byte, len(n))
	for i, x := range n {
		b[i] = byte(x)
	}
	return string(b)
}

var (
	// Our own programs, and others that write the time and the level themselves.
	stamp   = regexp.MustCompile(`^(?:time="?)?\d{4}[/-]\d\d[/-]\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?Z?"?\s+`)
	level   = regexp.MustCompile(`^(?:level=)?\[?(DEBUG|INFO|INF|NOTICE|WARN|WARNING|WRN|ERROR|ERR|ALERT|FATAL|debug|info|notice|warning|warn|error|fatal)\]?\b:?\s*`)
	colours = regexp.MustCompile("\x1b\\[[0-9;]*m")
	kube    = regexp.MustCompile(`^[EF]\d{4} `) // how Kubernetes marks an error
)

// topics tell what a message of the control service is about, which does the
// work of many features itself. The first that fits counts.
var topics = []struct {
	re   *regexp.Regexp
	part api.LogPart
}{
	{regexp.MustCompile(`\b(backups? of (containers|virtual machines)|virtual machine (is backed up|goes on)|old backup|for a backup|of backups|(of|before) a restore)\b`), api.LogPartWorkloadBackup},
	{regexp.MustCompile(`(?i)dynamic dns`), api.LogPartDynamicDns},
	{regexp.MustCompile(`(?i)\bAI (gateway|models)\b`), api.LogPartAiGateway},
	{regexp.MustCompile(`(?i)\b(wireguard|openvpn|ipsec|tailscale|zerotier|pangolin|ngrok|vpn)\b`), api.LogPartVpn},
	{regexp.MustCompile(`\bSSH\b`), api.LogPartBastion},
	{regexp.MustCompile(`(?i)\b(radius|joined the network)\b`), api.LogPartWifiAccounts},
	{regexp.MustCompile(`(?i)\bguests?\b`), api.LogPartGuests},
	{regexp.MustCompile(`(?i)\bvisitors?\b`), api.LogPartReverseProxy},
	{regexp.MustCompile(`(?i)\b(controllers?|unifi)\b`), api.LogPartSwitches},
	{regexp.MustCompile(`(?i)\bcertificates?\b`), api.LogPartCertificates},
	{regexp.MustCompile(`(?i)\bnetwork ports?\b`), api.LogPartInterfaces},
}

// event makes an entry of the log of a message, unless it belongs to nothing
// of ours or is in the log already.
func (r *Reader) event(e entry) (api.Event, bool) {
	// Any program can claim to write about a unit, but only systemd is process 1.
	if e.Process != "1" {
		e.About = ""
	}
	unit := e.Unit
	if e.About != "" {
		unit = e.About
	}
	part, ok := traffic.PartOfUnit(unit)
	us, err := strconv.ParseInt(e.Time, 10, 64)
	if !ok || err != nil {
		return api.Event{}, false
	}
	text := strings.TrimSpace(strings.ToValidUTF8(colours.ReplaceAllString(e.text(), ""), ""))
	how := api.EventLevelInfo
	if p, err := strconv.Atoi(e.Priority); err == nil && p <= 3 {
		how = api.EventLevelError
	} else if err == nil && p == 4 {
		how = api.EventLevelWarning
	}
	text = stamp.ReplaceAllString(text, "")
	if m := level.FindStringSubmatch(text); m != nil {
		text = text[len(m[0]):]
		switch strings.ToUpper(m[1])[0] {
		case 'D':
			return api.Event{}, false
		case 'W':
			how = api.EventLevelWarning
		case 'E', 'A', 'F':
			how = api.EventLevelError
		}
	}
	if e.About == "" {
		switch strings.TrimSuffix(unit, ".service") {
		case "kvguardd":
			// The log has these from where they happen. The setup code is for the screen of the machine.
			if strings.HasPrefix(text, "event ") || strings.HasPrefix(text, "audit ") || strings.HasPrefix(text, "setup code") {
				return api.Event{}, false
			}
			for _, t := range topics {
				if t.re.MatchString(text) {
					part = t.part
					break
				}
			}
		case "kvguard-platform":
			// Kubernetes writes all day about what nobody needs to know.
			if kube.MatchString(text) {
				how = api.EventLevelError
			}
			if how != api.EventLevelError {
				return api.Event{}, false
			}
		case "kvguard-dnsmasq":
			if e.Program == "dnsmasq-dhcp" {
				part = api.LogPartDhcp
			}
		}
	}
	if text == "" {
		return api.Event{}, false
	}
	if r.Clean != nil {
		if now := time.Now(); r.hide == nil || now.Sub(r.hideAt) >= r.refresh {
			r.hide, r.hideAt = r.Clean(), now
		}
		text = r.hide(text)
	}
	if len(text) > longest {
		text = strings.ToValidUTF8(text[:longest], "") + "…"
	}
	name := e.Program
	if e.About != "" || name == "" {
		name = strings.TrimSuffix(unit, ".service")
	}
	return api.Event{Time: time.UnixMicro(us), Kind: api.EventKindService, Part: &part, Level: &how, Name: &name, Text: &text}, true
}
