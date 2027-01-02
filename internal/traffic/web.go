package traffic

import (
	"strconv"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/webfirewall"
)

// Web adds a suspicious request to a published service.
func (l *Log) Web(r webfirewall.Report) {
	e := api.Event{
		Time: r.Time, Kind: api.EventKindWeb, Action: &r.Action, Source: optional(r.Source), ServerName: optional(r.Host),
		Service: &r.Service, Request: optional(r.Method + " " + r.Path), Reference: &r.Reference, Findings: &r.Findings,
	}
	if len(r.Findings) > 0 {
		f := r.Findings[0]
		e.Signature, e.Severity, e.Category = &f.Message, &f.Severity, f.Category
		e.SignatureId = optional(strconv.Itoa(f.Rule))
	}
	l.Add(e)
}
