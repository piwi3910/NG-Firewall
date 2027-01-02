package model

import (
	"net/netip"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// defaultAPIPort is where zones with access api reach the API.
const defaultAPIPort = 8443

// ApiPort is the port of the API without the web interface.
func ApiPort(c Config) int {
	if c.Api != nil && Int(c.Api.Port) != 0 {
		return *c.Api.Port
	}
	return defaultAPIPort
}

// ApiZones lists the zones that may use that port.
func ApiZones(c Config) []string {
	out := []string{}
	for _, z := range c.Zones {
		if slices.Contains(List(z.Access), api.ZoneAccessApi) {
			out = append(out, z.Name)
		}
	}
	return out
}

// Mcp reports whether AI agents may use the Model Context Protocol.
func Mcp(c Config) bool { return c.Api != nil && Bool(c.Api.Mcp) }

func (v *checker) apiAccess() {
	if p := ApiPort(v.c); p < 1024 || p > 27999 {
		v.add(at("api", "port"), "Use a port from 1024 to 27999")
	}
}

// Section is a part of the configuration that an API key can be limited to.
type Section struct{ Name, Word, About string }

// Sections lists them. Who gets in is not among them, because a key that changes
// that could give itself everything else.
func Sections() []Section {
	var out []Section
	for _, n := range schema.Root.Shown() {
		if !accessPart(n.JSON) && n.JSON != "central" {
			out = append(out, Section{n.JSON, n.Name, n.Description})
		}
	}
	return out
}

// SourceAllowed reports whether addr is in one of sources, which are addresses,
// networks and names of address objects. Without sources every address is.
func SourceAllowed(c Config, sources []string, addr string) bool {
	if len(sources) == 0 {
		return true
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	var objects map[string]api.Address
	for _, s := range sources {
		if r, err := ipset.Parse(s); err == nil {
			if ipset.Contains([]ipset.Range{r}, a) {
				return true
			}
			continue
		}
		if objects == nil {
			objects = objectsOf(c)
		}
		if rs, err := fixed(objects, s); err == nil && ipset.Contains(rs, a) {
			return true
		}
	}
	return false
}
