package model

import (
	"net/netip"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	// LinePing is asked to see whether an internet line works, and LinePingToo when it does not answer.
	LinePing    = "9.9.9.9"
	LinePingToo = "1.1.1.1"
	// LinePercent is how much of the promised speed is enough.
	LinePercent = 70
)

func (v *checker) internetLines() {
	keys(v, "internetLines", List(v.c.InternetLines), func(l api.InternetLine) string { return l.Interface }, nil, "")
	for _, l := range List(v.c.InternetLines) {
		p := func(f string) []string { return at("internetLines", l.Interface, f) }
		if _, ok := v.byName(l.Interface); !ok {
			v.add(at("internetLines", l.Interface), "%q is not an interface", l.Interface)
		}
		within(v, p("downloadMbit"), l.DownloadMbit, 1, 400000)
		within(v, p("uploadMbit"), l.UploadMbit, 1, 400000)
		within(v, p("alertBelowPercent"), l.AlertBelowPercent, 1, 100)
		if l.Test != nil && !l.Test.Valid() {
			v.add(p("test"), "%q is not one of the choices", *l.Test)
		}
		if t := Str(l.Time); t != "" {
			if _, err := time.Parse("15:04", t); err != nil || len(t) != 5 {
				v.add(p("time"), "%q is not a time, such as 04:30", t)
			}
			if len(List(l.During)) > 0 {
				v.add(p("time"), "Set a time or a time range, not both")
			}
		}
		if s := Str(l.Server); s != "" && !updateAddress(s) {
			v.add(p("server"), "Enter the address of a LibreSpeed server, such as https://speed.example.com")
		}
		if s := Str(l.Ping); s != "" {
			if a, err := netip.ParseAddr(s); err != nil || a.Zone() != "" {
				v.add(p("ping"), "Enter an IP address or an address object with one host")
			}
		}
	}
}
