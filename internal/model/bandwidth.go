package model

import (
	"slices"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// A connection remembers its bandwidth in these bits of its mark, which nothing
// else uses on connections.
var bandwidthBits = []uint32{0x00001000, 0x00002000, 0x00004000, 0x00080000, 0x00400000}

const (
	// BandwidthMask has all of them.
	BandwidthMask = 0x00487000
	// BandwidthAgain on a connection asks the policies again.
	BandwidthAgain = BandwidthMask
	maxBandwidths  = 30
)

// BandwidthMark is what a connection with the bandwidth called name has in its
// mark. It is zero for a name that does not exist.
func BandwidthMark(c Config, name string) uint32 {
	n := slices.IndexFunc(List(c.Bandwidths), func(b api.Bandwidth) bool { return b.Name == name }) + 1
	if n > maxBandwidths {
		return 0
	}
	var m uint32
	for i, bit := range bandwidthBits {
		if n&(1<<i) != 0 {
			m |= bit
		}
	}
	return m
}

// BandwidthOfMark names the bandwidth of a connection with this mark, or is empty.
func BandwidthOfMark(c Config, mark uint32) string {
	for _, b := range List(c.Bandwidths) {
		if m := mark & BandwidthMask; m != 0 && m == BandwidthMark(c, b.Name) {
			return b.Name
		}
	}
	return ""
}

// PolicyBandwidth is the mark that p gives its connections, or zero. The proxy
// answers for our own servers itself, where nothing counts the packets.
func PolicyBandwidth(c Config, p api.Policy) uint32 {
	if Bool(p.Disabled) || Str(p.Bandwidth) == "" || PolicyTls(c, p) == api.PolicyTlsOwnServers {
		return 0
	}
	return BandwidthMark(c, *p.Bandwidth)
}

// UsedBandwidths lists the bandwidths that policies choose. It wants the
// effective configuration.
func UsedBandwidths(c Config) []api.Bandwidth {
	var out []api.Bandwidth
	for _, b := range List(c.Bandwidths) {
		if slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return Str(p.Bandwidth) == b.Name && PolicyBandwidth(c, p) != 0 }) {
			out = append(out, b)
		}
	}
	return out
}

func (v *checker) bandwidths() {
	keys(v, "bandwidths", List(v.c.Bandwidths), func(b api.Bandwidth) string { return b.Name }, nameRE, nameRule)
	for i, b := range List(v.c.Bandwidths) {
		p := func(f string) []string { return at("bandwidths", b.Name, f) }
		if i == maxBandwidths {
			v.add(at("bandwidths", b.Name), "There can be %d bandwidths at most. Several policies can use the same one", maxBandwidths)
		}
		within(v, p("downloadMbit"), b.DownloadMbit, 1, 100000)
		within(v, p("uploadMbit"), b.UploadMbit, 1, 100000)
		if b.Share != nil && *b.Share != "" && !b.Share.Valid() {
			v.add(p("share"), "Choose together or each")
		}
		if b.Priority != nil && *b.Priority != "" && !b.Priority.Valid() {
			v.add(p("priority"), "Choose low, normal, high or highest")
		}
		if b.DownloadMbit == nil && b.UploadMbit == nil && (b.Priority == nil || *b.Priority == "") {
			v.add(at("bandwidths", b.Name), "Enter a speed or choose a priority")
		}
	}
}

// marksAndBandwidth checks what every policy can have, also in a rule set that
// is not applied.
func (v *checker) marksAndBandwidth(c Config, p api.Policy, where func(...string) []string) {
	for _, d := range List(p.Dscp) {
		if !d.Valid() {
			v.add(where("dscp"), "%q is not a priority", d)
		}
	}
	n := Str(p.Bandwidth)
	if n == "" {
		return
	}
	if !slices.ContainsFunc(List(c.Bandwidths), func(b api.Bandwidth) bool { return b.Name == n }) {
		v.add(where("bandwidth"), "There is no bandwidth named %q", n)
	}
	switch {
	case p.Action != api.PolicyActionAllow && p.Action != api.PolicyActionContinue:
		v.add(where("bandwidth"), "Traffic that is refused needs no bandwidth")
	case Tls(p) == api.PolicyTlsOwnServers:
		v.add(where("bandwidth"), "This does not work together with opening connections to your own servers")
	case p.To == Firewall:
		v.add(where("bandwidth"), "Only traffic through the firewall has a bandwidth, not traffic to the firewall itself")
	}
}
