package render

import (
	"fmt"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Time ranges are sets of moments in the kernel, worked out for some days ahead.
// kvguardd writes them again long before they run out. Days and hours in the rules
// themselves would be wrong after a change to summer time.
const timesAhead = 15

// clock is what tells the time. Tests set it.
var clock = time.Now

// timeSet names the set for a choice of time ranges.
func timeSet(names []string) string { return "t_" + strings.Join(names, ".") }

func moments(c model.Config, names []string) string {
	var out []string
	for _, w := range model.Windows(c, names, clock(), timesAhead) {
		out = append(out, fmt.Sprintf("%d-%d", w.From.Unix(), w.To.Unix()-1))
	}
	return strings.Join(out, ", ")
}

func (n *nft) timeSets() {
	for _, names := range model.UsedTimes(n.c) {
		n.line("  set %s {", timeSet(names))
		n.line("    typeof meta time")
		n.line("    flags interval")
		if l := moments(n.c, names); l != "" {
			n.line("    elements = { %s }", l)
		}
		n.line("  }")
	}
}

func updateTimeSets(b *strings.Builder, c model.Config) {
	for _, names := range model.UsedTimes(c) {
		fmt.Fprintf(b, "flush set %s %s\n", Table, timeSet(names))
		if l := moments(c, names); l != "" {
			fmt.Fprintf(b, "add element %s %s { %s }\n", Table, timeSet(names), l)
		}
	}
}

// during writes the match for time ranges, one of which must hold.
func during(names *[]string) string {
	if len(model.List(names)) == 0 {
		return ""
	}
	return "meta time @" + timeSet(*names) + " "
}

// each puts every one of the starts before every rule.
func each(starts, rules []string) []string {
	var out []string
	for _, s := range starts {
		for _, r := range rules {
			out = append(out, s+r)
		}
	}
	return out
}
