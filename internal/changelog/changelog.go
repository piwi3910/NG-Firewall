// Package changelog reads CHANGELOG.md, which comes with each version, so a
// firewall can say what is new without asking anybody.
package changelog

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// File is where the package puts it.
const File = "/usr/share/kvguard/CHANGELOG.md"

// Release is what one version brought.
type Release struct {
	Version string
	URL     string
	Date    string
	Text    string
	Changes []Change
}

// Change is one line of a release. URL is its pull request, if it has one.
type Change struct {
	Text string
	URL  string
}

var (
	heading = regexp.MustCompile(`^## \[([^\]]+)\]\((https://[^)\s]+)\)(?:, (\d{4}-\d{2}-\d{2}))?$`)
	change  = regexp.MustCompile(`^- (.*?)(?: \(\[#\d+\]\((https://[^)\s]+)\)\))?$`)
	number  = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:([+~]).*?(\d*))?$`)
)

// Parse reads the file, newest version first.
func Parse(text string) []Release {
	var all []Release
	for l := range strings.Lines(text) {
		l = strings.TrimRight(l, "\r\n")
		if m := heading.FindStringSubmatch(l); m != nil {
			all = append(all, Release{Version: m[1], URL: m[2], Date: m[3]})
			continue
		}
		if len(all) == 0 {
			continue // about the file itself
		}
		r := &all[len(all)-1]
		if m := change.FindStringSubmatch(l); m != nil {
			r.Changes = append(r.Changes, Change{m[1], m[2]})
		} else if len(r.Changes) == 0 {
			r.Text += l + "\n"
		}
	}
	for i := range all {
		all[i].Text = strings.TrimSpace(all[i].Text)
	}
	slices.SortStableFunc(all, func(a, b Release) int { return Compare(b.Version, a.Version) })
	return all
}

// Compare orders versions as Debian does, for the forms that we use: 0.2.8,
// 0.2.8+build512 after it, and 0.1.0~build248 before 0.1.0. Anything else, such
// as a build on a desk, counts as newer than all of them.
func Compare(a, b string) int {
	x, y := parts(a), parts(b)
	return slices.Compare(x, y)
}

// Known reports whether a version has one of these forms.
func Known(version string) bool { return number.MatchString(version) }

func parts(version string) []int {
	m := number.FindStringSubmatch(version)
	if m == nil {
		return []int{1 << 62}
	}
	n := func(s string) int {
		i, _ := strconv.Atoi(s) // digits, or nothing
		return i
	}
	side := map[string]int{"~": -1, "+": 1}[m[4]]
	return []int{n(m[1]), n(m[2]), n(m[3]), side, n(cmp.Or(m[5], "0"))}
}
