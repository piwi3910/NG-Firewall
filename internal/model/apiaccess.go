package model

import (
	"net/netip"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// WebPort is where the firewall answers with its web interface and API.
func WebPort(Config) int { return 443 }

// ApiZones lists the zones that reach the API there, but not the web interface.
func ApiZones(c Config) []string {
	out := []string{}
	for _, z := range c.Zones {
		if a := List(z.Access); slices.Contains(a, api.ZoneAccessApi) && !slices.Contains(a, api.ZoneAccessHttps) {
			out = append(out, z.Name)
		}
	}
	return out
}

// ApiInterfaces has the interfaces of those zones. The kernel names the VRF instead of an
// interface in it, so there the other zones in the VRF also only get the API. c is an
// effective configuration.
func ApiInterfaces(c Config) map[string]bool {
	out, only, vrfOf := map[string]bool{}, ApiZones(c), VrfOf(c)
	for _, z := range c.Zones {
		if !slices.Contains(only, z.Name) {
			continue
		}
		for _, i := range z.Interfaces {
			out[i] = true
			if v := vrfOf[i]; v != "" {
				out[v] = true
			}
		}
	}
	return out
}

// Mcp reports whether AI agents may use the Model Context Protocol.
func Mcp(c Config) bool { return c.Api != nil && Bool(c.Api.Mcp) }

// Section is a part of the configuration that an API key can be limited to.
type Section struct{ Name, Word, About string }

// Sections lists them. Who gets in is not among them, because a key that changes
// that could give itself everything else.
func Sections() []Section {
	var out []Section
	for _, n := range schema.Root.Shown() {
		if !accessPath([]string{n.JSON}) && n.JSON != "central" {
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
