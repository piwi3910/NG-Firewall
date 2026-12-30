package telemetry

import (
	"fmt"
	"strconv"
	"strings"
)

// Metric is something measured, with a value for each set of labels.
type Metric struct {
	Name, Help string
	// Counter says that the value only grows until the next start.
	Counter bool
	Samples []Sample
}

// Sample is one value.
type Sample struct {
	Labels []Field
	Value  float64
}

// Text writes metrics in the text format of Prometheus.
func Text(ms []Metric) string {
	var b strings.Builder
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	for _, m := range ms {
		if len(m.Samples) == 0 {
			continue
		}
		typ := "gauge"
		if m.Counter {
			typ = "counter"
		}
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", m.Name, m.Help, m.Name, typ)
		for _, s := range m.Samples {
			b.WriteString(m.Name)
			for i, l := range s.Labels {
				sep := ","
				if i == 0 {
					sep = "{"
				}
				fmt.Fprintf(&b, `%s%s="%s"`, sep, l.Key, escape.Replace(l.Value))
			}
			if len(s.Labels) > 0 {
				b.WriteByte('}')
			}
			b.WriteString(" " + strconv.FormatFloat(s.Value, 'g', -1, 64) + "\n")
		}
	}
	return b.String()
}
