// Package websites decides which websites people may visit: by name, or by the
// lists of kinds of websites, which it downloads.
package websites

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Dir has the downloaded lists. The programs that judge connections read them
// there, as users that may read nothing else.
const Dir = "/var/cache/kvguard/websites"

// Filter is a web filter, as the programs that judge connections get it.
type Filter struct {
	Name        string   `json:"name"`
	Categories  []string `json:"categories,omitempty"`
	Block       []string `json:"block,omitempty"`
	Allow       []string `json:"allow,omitempty"`
	OnlyAllowed bool     `json:"onlyAllowed,omitempty"`
	// StopUnnamed blocks what does not say to which website it goes.
	StopUnnamed bool `json:"stopUnnamed,omitempty"`
}

// The reasons of a decision that no category made.
const (
	ReasonAllowed = "on the list of allowed websites"
	ReasonBlocked = "on the list of blocked websites"
	ReasonOnly    = "not on the list of allowed websites"
	ReasonUnnamed = "does not say to which website it goes"
)

// List is a downloaded list: the sorted hashes of its names. With 64 bits, two
// names in ten billion share one.
type List struct {
	r io.ReaderAt
	n int
}

const (
	magic    = "KVGUARD websites 1\n"
	hashSize = 8
)

func hash(name string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(name))
	return h.Sum64()
}

func open(r io.ReaderAt, size int64) (List, bool) {
	b := make([]byte, len(magic))
	if _, err := r.ReadAt(b, 0); err != nil || string(b) != magic {
		return List{}, false
	}
	return List{r, int((size - int64(len(magic))) / hashSize)}, true
}

// has is a binary search, in memory or in a file.
func (l List) has(h uint64) bool {
	b := make([]byte, hashSize)
	lo, hi := 0, l.n
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if _, err := l.r.ReadAt(b, int64(len(magic)+mid*hashSize)); err != nil {
			return false
		}
		switch cmp.Compare(binary.BigEndian.Uint64(b), h) {
		case 0:
			return true
		case -1:
			lo = mid + 1
		default:
			hi = mid
		}
	}
	return false
}

// parents calls f with host and every name above it, but not with a top level
// such as com.
func parents(host string, f func(string) bool) bool {
	for strings.Contains(host, ".") {
		if f(host) {
			return true
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return false
}

// Has reports whether host or a name above it is on the list.
func (l List) Has(host string) bool {
	return parents(host, func(s string) bool { return l.has(hash(s)) })
}

// Clean returns a name of a host the way lists have it.
func Clean(host string) string { return strings.ToLower(strings.Trim(strings.TrimSpace(host), ".")) }

func among(names []string, host string) bool {
	return slices.ContainsFunc(names, func(n string) bool {
		n = strings.TrimPrefix(Clean(n), "*.")
		return host == n || strings.HasSuffix(host, "."+n)
	})
}

// Judge decides about a connection to host. web says that it is for a website,
// also when host is empty. in reports whether a category has host.
func (f Filter) Judge(host string, web bool, in func(category, host string) bool) (blocked bool, reason string) {
	host = Clean(host)
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && !among(f.Allow, host) && !among(f.Block, host) {
		host, web = "", true
	}
	switch {
	case host == "":
		return f.StopUnnamed || web && f.OnlyAllowed, ReasonUnnamed
	case among(f.Allow, host):
		return false, ReasonAllowed
	case f.OnlyAllowed:
		return true, ReasonOnly
	case among(f.Block, host):
		return true, ReasonBlocked
	}
	for _, c := range f.Categories {
		if in(c, host) {
			return true, Title(c)
		}
	}
	return false, ""
}

// Title is how people call a category.
func Title(category string) string {
	for _, c := range Categories {
		if string(c.Name) == category {
			return c.Title
		}
	}
	return category
}

// Judges has the running filters and the lists they need, in memory.
type Judges struct {
	dir string
	now atomic.Pointer[judging]
}

type judging struct {
	filters []Filter
	lists   map[string]loaded
}

type loaded struct {
	List
	changed time.Time
}

// NewJudges returns judges that read lists from dir.
func NewJudges(dir string) *Judges {
	j := &Judges{dir: dir}
	j.now.Store(&judging{})
	return j
}

// Use changes the filters.
func (j *Judges) Use(filters []Filter) {
	j.now.Store(&judging{filters, j.load(filters)})
}

// load reads the lists that are new or changed, and keeps the others.
func (j *Judges) load(filters []Filter) map[string]loaded {
	was, out := j.now.Load().lists, map[string]loaded{}
	for _, f := range filters {
		for _, c := range f.Categories {
			if _, ok := out[c]; ok {
				continue
			}
			path := filepath.Join(j.dir, c)
			st, err := os.Stat(path)
			if err != nil {
				if old, ok := was[c]; ok {
					out[c] = old
				}
				continue
			}
			if old, ok := was[c]; ok && old.changed.Equal(st.ModTime()) {
				out[c] = old
				continue
			}
			b, err := os.ReadFile(path)
			l, ok := open(bytes.NewReader(b), int64(len(b)))
			if err != nil || !ok {
				slog.Error("cannot read a list of websites", "list", c, "error", err)
				continue
			}
			out[c] = loaded{l, st.ModTime()}
		}
	}
	return out
}

// Follow reads lists again after a download, until ctx ends.
func (j *Judges) Follow(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if s := j.now.Load(); len(s.filters) > 0 {
				// Not when Use came in between.
				j.now.CompareAndSwap(s, &judging{s.filters, j.load(s.filters)})
			}
		}
	}
}

// Any reports whether there are filters.
func (j *Judges) Any() bool { return len(j.now.Load().filters) > 0 }

func (s *judging) in(category, host string) bool {
	l, ok := s.lists[category]
	return ok && l.Has(host)
}

// Number judges with the filter at a place in the list. One that is not there
// blocks, because the rules are newer than what is known here.
func (j *Judges) Number(i int, host string, web bool) (blocked bool, reason string) {
	s := j.now.Load()
	if i < 0 || i >= len(s.filters) {
		return true, ""
	}
	return s.filters[i].Judge(host, web, s.in)
}

// Named is Number for the name of a filter.
func (j *Judges) Named(name, host string, web bool) (blocked bool, reason string) {
	return j.Number(slices.IndexFunc(j.now.Load().filters, func(f Filter) bool { return f.Name == name }), host, web)
}

// Load reads filters from a file. Without one there are none.
func Load(path string) ([]Filter, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	var out []Filter
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	return out, err
}

// Category is a kind of websites.
type Category struct {
	Name               api.WebCategoryName
	Title, Description string
}

// The lists are those of the IPFire project, which allows everybody to use
// them, companies too, and wants them to work with any product. The firewall
// downloads them from there. We don't ship or change them.
const (
	Credit = "IPFire Domain Blocklist by the IPFire project. Free to use under CC BY-SA 4.0"
	Terms  = "https://www.ipfire.org/dbl"
)

// Categories lists the kinds in the order to show them.
var Categories = []Category{
	{api.WebCategoryNamePorn, "Adult", "Pornography and other sexual content"},
	{api.WebCategoryNameViolence, "Violence", "Extreme violence and gore"},
	{api.WebCategoryNameDating, "Dating", "Dating websites and apps"},
	{api.WebCategoryNameGambling, "Gambling", "Casinos, betting and lotteries"},
	{api.WebCategoryNameSocial, "Social networks", "Such as Facebook, Instagram and TikTok"},
	{api.WebCategoryNameStreaming, "Video and music", "Streaming services"},
	{api.WebCategoryNameGames, "Games", "Online games, their shops and websites about them"},
	{api.WebCategoryNameShopping, "Shopping", "Online shops"},
	{api.WebCategoryNamePiracy, "Illegal copies", "Films, music and software that is shared without permission"},
	{api.WebCategoryNameMalware, "Malware", "Websites that spread harmful software or control it"},
	{api.WebCategoryNamePhishing, "Phishing", "Fake websites that steal passwords"},
	{api.WebCategoryNameAds, "Ads and trackers", "Advertising and companies that follow people around. Can break websites"},
	{api.WebCategoryNameVpnProxies, "VPNs and proxies", "Services that go around filters like this one"},
	{api.WebCategoryNameDoh, "Encrypted DNS", "DNS servers inside web traffic, which go around DNS filtering"},
	{api.WebCategoryNameDynamicDns, "Dynamic DNS", "Names for computers whose address changes, also popular with criminals"},
	{api.WebCategoryNameUrlShorteners, "Short links", "Services that hide where a link goes"},
	{api.WebCategoryNameSmartTv, "Smart TVs", "What televisions tell their makers. Can stop apps on them"},
}
