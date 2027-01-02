package feeds

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

// Countries come from DB-IP Lite, "IP to Country". It is under CC BY 4.0, which
// asks for a link to https://db-ip.com where the data is used, so the page with
// the objects and the description in the API have it. The registries also
// publish lists by country, but those tell where a network was registered and
// not where it is used, and the terms of APNIC do not allow to use its database
// for locations.
const (
	MaxCountryBytes  = 32 << 20  // packed
	maxCountryText   = 256 << 20 // unpacked
	leastCountryRows = 100_000   // a smaller file is not the whole world
)

// CountryURLs lists where to get the file, which is new every month and can be
// a few days late.
func CountryURLs(now time.Time) []string {
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	var out []string
	for _, m := range []time.Time{first, first.AddDate(0, -1, 0)} {
		out = append(out, "https://download.db-ip.com/free/dbip-country-lite-"+m.Format("2006-01")+".csv.gz")
	}
	return out
}

var global6 = netip.MustParsePrefix("2000::/3")

// ReadCountries reads the networks of some countries: the first and the last
// address and the two letters of the country in each line.
func ReadCountries(r io.Reader, codes []string) ([]ipset.Range, error) {
	lr := &io.LimitedReader{R: r, N: maxCountryText + 1}
	sc := bufio.NewScanner(lr)
	var rs []ipset.Range
	rows := 0
	for sc.Scan() {
		w := strings.Split(strings.ReplaceAll(sc.Text(), `"`, ""), ",")
		if len(w) != 3 || len(w[2]) != 2 {
			return nil, errors.New("the download is not the list of countries")
		}
		rows++
		if !slices.Contains(codes, w[2]) {
			continue
		}
		e, err := ipset.Parse(w[0] + "-" + w[1])
		if err != nil {
			return nil, err
		}
		// Everything that nobody uses has a country too.
		if e.From.Is6() && !global6.Contains(e.From) || e.From.IsPrivate() || e.From.IsLoopback() || e.From.IsMulticast() || e.From.IsLinkLocalUnicast() {
			continue
		}
		rs = append(rs, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("the list of countries is incomplete: %w", err)
	}
	if lr.N <= 0 || rows < leastCountryRows {
		return nil, errors.New("the download is not the whole list of countries")
	}
	return ipset.Merge(rs), nil
}
