package changelog

import (
	"os"
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	got := Parse(`# Changelog

About the file.

## [0.2.9](https://example.com/0.2.9), 2027-01-02

- A change ([#7](https://example.com/7))
- One without a pull request (not [#7])

## [0.2.10](https://example.com/0.2.10), 2027-01-03

First.

Second.
`)
	if len(got) != 2 || got[0].Version != "0.2.10" || got[0].Text != "First.\n\nSecond." || got[0].Date != "2027-01-03" {
		t.Fatalf("got %+v", got)
	}
	want := []Change{{"A change", "https://example.com/7"}, {"One without a pull request (not [#7])", ""}}
	if got[1].Text != "" || !slices.Equal(got[1].Changes, want) {
		t.Errorf("got %+v", got[1])
	}
}

func TestCompare(t *testing.T) {
	order := []string{"0.1.0~build248", "0.1.0", "0.2.9", "0.2.9+build99", "0.2.9+build512", "0.2.10", "1.0.0", "development"}
	for i, a := range order {
		for j, b := range order {
			if got := Compare(a, b); (got < 0) != (i < j) || (got > 0) != (i > j) {
				t.Errorf("Compare(%s, %s) = %d", a, b, got)
			}
		}
	}
}

// A line that is written wrong would be missing on the firewall.
func TestOurs(t *testing.T) {
	b, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range Parse(string(b)) {
		if !Known(r.Version) || r.Date == "" || r.Text == "" && len(r.Changes) == 0 {
			t.Errorf("version %q has no number, no date or nothing new", r.Version)
		}
		for _, c := range r.Changes {
			if c.URL == "" {
				t.Errorf("%s: %q has no link to a pull request", r.Version, c.Text)
			}
		}
	}
}
