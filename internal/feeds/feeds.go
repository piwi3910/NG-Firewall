// Package feeds knows ready-made lists of dangerous addresses. The firewall
// downloads them from their makers. We don't ship or pass on their contents.
//
// Only add a list whose terms allow everybody to use it, companies too, and
// note here where they say so. Left out for that reason on 2026-12-30:
// blocklist.de, CINS Army and Team Cymru (no terms found), Emerging Threats
// blockrules (nobody could tell the licence), and Feodo Tracker (empty). The
// FireHOL lists are copies of the lists of others.
package feeds

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

const (
	maxBytes   = 32 << 20
	maxEntries = 300_000
)

// Parser reads the address in one line. The words are those before a comment.
// ok is false for a line that is no entry and no mistake either.
type parser func(line string) (r ipset.Range, ok bool, err error)

// Feed is a ready-made list.
type Feed struct {
	api.ThreatFeed
	URLs  []string
	parse parser
	fetch func(context.Context, source) ([]ipset.Range, error)
	// usual is the time between downloads in minutes, when it is longer than the
	// shortest one.
	usual int
}

// Every is the shortest time between downloads.
func (f Feed) Every() time.Duration { return time.Duration(f.UpdateMinutes) * time.Minute }

// Usual is the time between downloads when nobody chose one.
func (f Feed) Usual() time.Duration {
	return time.Duration(max(f.usual, f.UpdateMinutes)) * time.Minute
}

// Asks reports whether the feed needs something from the user.
func (f Feed) Asks(what api.ThreatFeedNeeds) bool {
	return f.Needs != nil && slices.Contains(*f.Needs, what)
}

// All lists the feeds in the order to show them.
var All = []Feed{
	{
		// "Free of charge for any use", once a day, with credit and the date.
		ThreatFeed: api.ThreatFeed{
			Kind: api.ThreatFeedKindAddresses, Price: api.ThreatFeedPriceFree,
			Name: string(api.AddressCatalogSpamhausDrop), Title: "Spamhaus DROP", Advised: yes(), UpdateMinutes: 24 * 60,
			Description: "Networks that are hijacked or run by criminals. Hardly ever blocks something by mistake",
			Terms:       "https://www.spamhaus.org/drop/terms/",
			Credit:      "© The Spamhaus Project. Free for any use, with this credit",
		},
		URLs:  []string{"https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"},
		parse: jsonLine,
	},
	{
		// "Do not resell the data. Other commercial uses are allowed", with
		// attribution, and at most once an hour.
		ThreatFeed: api.ThreatFeed{
			Kind: api.ThreatFeedKindAddresses, Price: api.ThreatFeedPriceFree,
			Name: string(api.AddressCatalogDshield), Title: "DShield top attackers", Advised: yes(), UpdateMinutes: 60,
			Description: "The 20 networks that attacked the most sensors in the last three days",
			Terms:       "https://isc.sans.edu/feeds_doc.html",
			Credit:      "SANS Technology Institute, Internet Storm Center, https://isc.sans.edu. Free to use, not to resell",
		},
		URLs:  []string{"https://feeds.dshield.org/feeds/block.txt"},
		parse: startAndEnd,
	},
	{
		// The Unlicense. Made once a day.
		ThreatFeed: api.ThreatFeed{
			Kind: api.ThreatFeedKindAddresses, Price: api.ThreatFeedPriceFree,
			Name: string(api.AddressCatalogIpsum), Title: "IPsum", UpdateMinutes: 24 * 60,
			Description: "Addresses that are on three or more public lists. Large, and also has scanners of research projects",
			Terms:       "https://github.com/stamparm/ipsum",
			Credit:      "IPsum by Miroslav Stampar. Public domain",
		},
		URLs:  []string{"https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"},
		parse: firstWord,
	},
	{
		// The Tor Project waives its rights in its data about the network (CC0).
		ThreatFeed: api.ThreatFeed{
			Kind: api.ThreatFeedKindAddresses, Price: api.ThreatFeedPriceFree,
			Name: string(api.AddressCatalogTorExits), Title: "Tor exits", UpdateMinutes: 60,
			Description: "Where traffic leaves the Tor network. Not dangerous as such: use it to keep anonymous visitors away from your own services",
			Terms:       "https://metrics.torproject.org/about.html",
			Credit:      "The Tor Project. Public domain (CC0)",
		},
		URLs:  []string{"https://check.torproject.org/torbulkexitlist"},
		parse: firstWord,
	},
	// The rest needs a key of the user, who agrees to the terms when getting it.
	// The terms were read on 2027-01-02.
	{
		// An integration of the kind "raw IP list". Free accounts get three lists.
		ThreatFeed: api.ThreatFeed{
			Kind: api.ThreatFeedKindAddresses, Price: api.ThreatFeedPriceAccount, Needs: needs(api.ThreatFeedNeedsUrl, api.ThreatFeedNeedsUsername, api.ThreatFeedNeedsKey), KeyPage: page("https://app.crowdsec.net/blocklists"),
			Name: string(api.AddressCatalogCrowdsec), Title: "CrowdSec blocklists", UpdateMinutes: 60,
			Description: "Attackers that CrowdSec users see now. Create a raw IP list integration in the CrowdSec console and subscribe it to blocklists. Premium lists need a subscription",
			Terms:       "https://www.crowdsec.net/terms-of-use",
			Credit:      "CrowdSec. Free lists once a day with an account, all lists with a subscription",
		},
		fetch: crowdsec, usual: 24 * 60,
	},
	{
		// Five downloads a day for free accounts.
		ThreatFeed: api.ThreatFeed{
			Kind: api.ThreatFeedKindAddresses, Price: api.ThreatFeedPriceAccount, Needs: needs(api.ThreatFeedNeedsKey), KeyPage: page("https://www.abuseipdb.com/account/api"), NotCommercial: yes(),
			Name: string(api.AddressCatalogAbuseipdb), Title: "AbuseIPDB", UpdateMinutes: 60,
			Description: "The most reported addresses. 10000 with a free account, more with a subscription",
			Terms:       "https://www.abuseipdb.com/legal",
			Credit:      "AbuseIPDB. Free for non-commercial use, companies need a subscription",
		},
		fetch: abuseipdb, usual: 300,
	},
	{
		ThreatFeed: api.ThreatFeed{
			Kind: api.ThreatFeedKindAddresses, Price: api.ThreatFeedPriceAccount, Needs: needs(api.ThreatFeedNeedsKey), KeyPage: page("https://otx.alienvault.com/api"), NotCommercial: yes(),
			Name: string(api.AddressCatalogOtx), Title: "LevelBlue OTX", UpdateMinutes: 60,
			Description: "Addresses in the reports of the last 90 days that your Open Threat Exchange account follows. Quality depends on who you follow",
			Terms:       "https://otx.alienvault.com/terms",
			Credit:      "LevelBlue Open Threat Exchange, earlier AlienVault. Free for non-commercial use",
		},
		fetch: otx, usual: 360,
	},
	{
		ThreatFeed: api.ThreatFeed{
			Kind: api.ThreatFeedKindAddresses, Price: api.ThreatFeedPricePaid, Needs: needs(api.ThreatFeedNeedsKey), KeyPage: page("https://support.recordedfuture.com"),
			Name: string(api.AddressCatalogRecordedFuture), Title: "Recorded Future", UpdateMinutes: 60,
			Description: "Addresses with a risk score of 65 or more",
			Terms:       "https://www.recordedfuture.com/terms",
			Credit:      "Recorded Future. Commercial subscription",
		},
		fetch: recordedFuture,
	},
}

func page(s string) *string { return &s }

func needs(l ...api.ThreatFeedNeeds) *[]api.ThreatFeedNeeds { return &l }

func yes() *bool { b := true; return &b }

// Find returns the feed with a name.
func Find(name string) (Feed, bool) {
	for _, f := range All {
		if f.Name == name {
			return f, true
		}
	}
	return Feed{}, false
}

// Read reads one file of the feed.
func (f Feed) Read(r io.Reader) ([]ipset.Range, error) { return read(r, f.parse) }

// Read reads a list with one entry per line. It ignores comments and whatever
// follows the first word, and refuses lists that are not address lists.
func Read(r io.Reader) ([]ipset.Range, error) { return read(r, firstWord) }

func read(r io.Reader, parse parser) ([]ipset.Range, error) {
	lr := &io.LimitedReader{R: r, N: maxBytes + 1}
	sc := bufio.NewScanner(lr)
	var rs []ipset.Range
	bad := 0
	for sc.Scan() {
		e, ok, err := parse(sc.Text())
		if err == nil && !ok {
			continue
		}
		if err != nil || e == ipset.FromPrefix(netip.PrefixFrom(e.From, 0)) {
			bad++
			continue
		}
		rs = append(rs, e)
		if len(rs) > maxEntries {
			return nil, fmt.Errorf("the list has more than %d entries", maxEntries)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("download failed: %w", err)
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("the list is larger than %d MB", maxBytes>>20)
	}
	if len(rs) == 0 || bad > len(rs) {
		return nil, errors.New("the download is not a list of addresses")
	}
	return ipset.Merge(rs), nil
}

func words(line string) []string {
	if i := strings.IndexAny(line, "#;"); i >= 0 {
		line = line[:i]
	}
	return strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == '\r' })
}

func firstWord(line string) (ipset.Range, bool, error) {
	w := words(line)
	if len(w) == 0 {
		return ipset.Range{}, false, nil
	}
	r, err := ipset.Parse(w[0])
	return r, true, err
}

// startAndEnd reads the first and the last address of a network from the first
// two columns.
func startAndEnd(line string) (ipset.Range, bool, error) {
	w := words(line)
	if len(w) == 0 || w[0] == "Start" {
		return ipset.Range{}, false, nil
	}
	if len(w) < 2 {
		return ipset.Range{}, true, errors.New("the end is missing")
	}
	r, err := ipset.Parse(w[0] + "-" + w[1])
	return r, true, err
}

// jsonLine reads an object with a cidr. The last line of the file has none.
func jsonLine(line string) (ipset.Range, bool, error) {
	if strings.TrimSpace(line) == "" {
		return ipset.Range{}, false, nil
	}
	var e struct{ Cidr, Type string }
	if err := json.Unmarshal([]byte(line), &e); err != nil {
		return ipset.Range{}, true, err
	}
	if e.Type == "metadata" {
		return ipset.Range{}, false, nil
	}
	r, err := ipset.Parse(e.Cidr)
	return r, true, err
}
