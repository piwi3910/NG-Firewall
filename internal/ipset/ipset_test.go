package ipset

import (
	"fmt"
	"testing"
)

func parse(t *testing.T, in ...string) []Range {
	t.Helper()
	var out []Range
	for _, s := range in {
		r, err := Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestMergeAndSubtract(t *testing.T) {
	for _, c := range []struct {
		name    string
		in, cut []string
		want    string
	}{
		{"overlap", []string{"10.0.0.0/24", "10.0.0.128/25", "10.0.0.5"}, nil, "[10.0.0.0/24]"},
		{"adjacent", []string{"10.0.1.0/24", "10.0.0.0/24"}, nil, "[10.0.0.0/23]"},
		{"range", []string{"10.0.0.5-10.0.0.9"}, nil, "[10.0.0.5-10.0.0.9]"},
		{"families stay apart", []string{"255.255.255.255", "::/128"}, nil, "[255.255.255.255 ::]"},
		{"whole space", []string{"0.0.0.0/0", "1.1.1.1"}, nil, "[0.0.0.0/0]"},
		{"whole v6 space", []string{"::/0", "2001:db8::1"}, nil, "[::/0]"},
		{"hole", []string{"10.0.0.0/30"}, []string{"10.0.0.1"}, "[10.0.0.0 10.0.0.2/31]"},
		{"all gone", []string{"10.0.0.0/30"}, []string{"10.0.0.0/8"}, "[]"},
		{"cut at top", []string{"255.255.255.0/24"}, []string{"255.255.255.255"}, "[255.255.255.0-255.255.255.254]"},
	} {
		got := fmt.Sprint(Subtract(parse(t, c.in...), parse(t, c.cut...)))
		if got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestPrefixes(t *testing.T) {
	got := fmt.Sprint(parse(t, "10.0.0.5-10.0.0.9")[0].Prefixes())
	if want := "[10.0.0.5/32 10.0.0.6/31 10.0.0.8/31]"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestParseRejects(t *testing.T) {
	for _, s := range []string{"", "x", "10.0.0.9-10.0.0.1", "10.0.0.1-::1", "10.0.0.0/33", "fe80::1%eth0", "::ffff:1.2.3.4", "1.1.1.1; drop"} {
		if r, err := Parse(s); err == nil {
			t.Errorf("%q was read as %v", s, r)
		}
	}
}
