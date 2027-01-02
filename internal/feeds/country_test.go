package feeds

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

// The maker can change the file, so a build now and then looks at the real one:
// COUNTRIES=yes go test ./internal/feeds. A path reads an unpacked file.
func TestRealCountries(t *testing.T) {
	from := os.Getenv("COUNTRIES")
	if from == "" {
		t.Skip("set COUNTRIES to use the real file")
	}
	var r io.Reader
	if f, err := os.Open(from); err == nil {
		defer f.Close()
		r = f
	} else {
		var resp *http.Response
		for _, u := range CountryURLs(time.Now()) {
			if resp, err = http.Get(u); err == nil && resp.StatusCode == http.StatusOK {
				break
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if r, err = gzip.NewReader(resp.Body); err != nil {
			t.Fatal(resp.Status, err)
		}
	}
	start := time.Now()
	rs, err := ReadCountries(r, []string{"US"})
	if err != nil {
		t.Fatal(err)
	}
	t.Log(len(rs), "networks in", time.Since(start))
	if !ipset.Contains(rs, netip.MustParseAddr("8.8.8.8")) || ipset.Contains(rs, netip.MustParseAddr("193.0.6.139")) || ipset.Contains(rs, netip.MustParseAddr("192.168.1.1")) {
		t.Error("the United States have the wrong addresses")
	}
}
