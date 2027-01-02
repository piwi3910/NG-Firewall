package feeds

import (
	"fmt"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestFormats(t *testing.T) {
	for name, x := range map[string]struct{ in, want string }{
		"spamhaus-drop": {`{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"2a06:e480::/29","sblid":"SBL301771","rir":"ripencc"}
{"type":"metadata","timestamp":1735560000,"size":2,"records":2,"copyright":"(c) 2026 The Spamhaus Project SLU"}
`, "[1.10.16.0/20 2a06:e480::/29]"},
		"dshield": {"#\n# DShield.org Recommended Block List\n#\nStart\tEnd\tNetmask\tAttacks\tName\tCountry\temail\n196.251.80.0\t196.251.80.255\t24\t3520\t\t\t\n45.142.193.0\t45.142.193.255\t24\t99\tX\tNL\ta@b.example\n",
			"[45.142.193.0/24 196.251.80.0/24]"},
		"ipsum":     {"193.47.62.149\n85.217.149.35\n", "[85.217.149.35 193.47.62.149]"},
		"tor-exits": {"192.42.116.16\n", "[192.42.116.16]"},
	} {
		f, ok := Find(name)
		if !ok {
			t.Fatal("no feed", name)
		}
		got, err := f.Read(strings.NewReader(x.in))
		if err != nil || fmt.Sprint(got) != x.want {
			t.Errorf("%s: %v, %v, want %s", name, got, err, x.want)
		}
		if _, err := f.Read(strings.NewReader("<html><body>Not here\n</body></html>\n")); err == nil {
			t.Errorf("%s takes a web page for a list", name)
		}
	}
}

func TestEveryCatalogEntryIsKnown(t *testing.T) {
	for _, f := range All {
		if !api.AddressCatalog(f.Name).Valid() || f.UpdateMinutes < 60 || len(f.URLs) == 0 && f.fetch == nil || f.Terms == "" || f.Credit == "" {
			t.Errorf("%s is incomplete", f.Name)
		}
	}
}
