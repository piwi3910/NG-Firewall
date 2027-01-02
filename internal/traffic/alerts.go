package traffic

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const ownerDelay = 500 * time.Millisecond

// Alerts receives the alerts of one Suricata engine on a socket at path until
// ctx ends.
func (l *Log) Alerts(ctx context.Context, path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	s, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { _ = s.Close() })
	go func() {
		for {
			c, err := s.Accept()
			if err != nil {
				if ctx.Err() == nil {
					slog.Error("alerts are no longer received", "error", err)
				}
				return
			}
			go l.alerts(c)
		}
	}()
	return nil
}

func (l *Log) alerts(c net.Conn) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		e, c, ok := l.alert(sc.Bytes())
		if !ok {
			continue
		}
		if l.explain(&e, c) {
			l.finish(e, c)
			continue
		}
		// The kernel collects reports for a moment before it sends them, so an
		// alert can come before the policy of its connection.
		time.AfterFunc(ownerDelay, func() {
			l.explain(&e, c)
			l.finish(e, c)
		})
	}
}

type suricataEvent struct {
	Timestamp string `json:"timestamp"`
	Type      string `json:"event_type"`
	Source    string `json:"src_ip"`
	SrcPort   int    `json:"src_port"`
	Dest      string `json:"dest_ip"`
	DstPort   int    `json:"dest_port"`
	Protocol  string `json:"proto"`
	App       string `json:"app_proto"`
	Alert     struct {
		Action    string `json:"action"`
		ID        int64  `json:"signature_id"`
		Signature string `json:"signature"`
		Category  string `json:"category"`
		Severity  int    `json:"severity"`
		Metadata  struct {
			Severity []string `json:"signature_severity"`
		} `json:"metadata"`
	} `json:"alert"`
}

// Severity reads the severity that a signature names, or derives one from the
// priority of its class.
func Severity(named string, priority int) api.IpsSeverity {
	if s := api.IpsSeverity(strings.ToLower(named)); s.Valid() {
		return s
	}
	switch priority {
	case 1:
		return api.IpsSeverityMajor
	case 2:
		return api.IpsSeverityMinor
	}
	return api.IpsSeverityInformational
}

// address writes an address the way the rest of the log does. Suricata does
// not shorten IPv6.
func address(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

// finish writes an alert, or lets it wait for the decrypting proxy.
func (l *Log) finish(e api.Event, c Conn) {
	if e.Decryption == nil {
		if l.joins(c, e) {
			return
		}
		l.explain(&e, c) // the proxy can have told just now
	}
	l.Add(e)
}

// explain adds the policy that allowed the connection, and reports whether it
// is known. The proxy can tell what it did before the kernel names the policy.
func (l *Log) explain(e *api.Event, c Conn) bool {
	o, ok := l.owner(c)
	if ok {
		e.Policy, e.In, e.Out = optional(o.policy), optional(o.in), optional(o.out)
		decrypted(e, o.decrypted)
		e.App = optional(o.app)
		if o.port != 0 {
			if model.Str(e.Source) == o.decrypted.Source {
				e.DestinationPort = &o.port
			} else {
				e.SourcePort = &o.port
			}
		}
	}
	return ok && (o.policy != "" || o.decrypted == nil)
}

func (l *Log) alert(line []byte) (api.Event, Conn, bool) {
	var s suricataEvent
	if err := json.Unmarshal(line, &s); err != nil || s.Type != "alert" {
		return api.Event{}, Conn{}, false
	}
	t, err := time.Parse("2006-01-02T15:04:05.999999-0700", s.Timestamp)
	if err != nil {
		t = time.Now()
	}
	proto := strings.ToLower(s.Protocol)
	if proto == "ipv6-icmp" {
		proto = "icmpv6"
	}
	c := Conn{proto, address(s.Source), address(s.Dest), s.SrcPort, s.DstPort}
	action := api.EventActionAlert
	if s.Alert.Action == "blocked" {
		action = api.EventActionBlock
	}
	e := event(api.EventKindIps, action, t, c)
	if s.App != "failed" {
		e.Application = optional(s.App)
	}
	named := ""
	if len(s.Alert.Metadata.Severity) > 0 {
		named = s.Alert.Metadata.Severity[0]
	}
	severity := Severity(named, s.Alert.Severity)
	e.Severity = &severity
	e.Signature, e.Category = optional(s.Alert.Signature), optional(s.Alert.Category)
	e.SignatureId = optional(strconv.FormatInt(s.Alert.ID, 10))
	return e, c, true
}
