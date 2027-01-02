package model

import (
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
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

// A BandwidthClass is a bandwidth as some policies use it. Sender and receiver
// share its speed, but see it from different sides.
type BandwidthClass struct {
	api.Bandwidth
	Receiver bool   // the speed belongs to the side that the connection goes to
	Mark     uint32 // what such a connection has in its mark
}

func forReceiver(p api.Policy) bool {
	return p.BandwidthFor != nil && *p.BandwidthFor == api.PolicyBandwidthForReceiver
}

// bandwidthClasses numbers the bandwidths, and then those that are also used for
// receivers.
func bandwidthClasses(c Config) []BandwidthClass {
	var out, receivers []BandwidthClass
	for _, b := range List(c.Bandwidths) {
		out = append(out, BandwidthClass{Bandwidth: b})
		if slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return Str(p.Bandwidth) == b.Name && forReceiver(p) }) {
			receivers = append(receivers, BandwidthClass{Bandwidth: b, Receiver: true})
		}
	}
	out = append(out, receivers...)
	for i := range out[:min(len(out), maxBandwidths)] {
		for k, bit := range bandwidthBits {
			if (i+1)&(1<<k) != 0 {
				out[i].Mark |= bit
			}
		}
	}
	return out
}

// BandwidthOfMark names the bandwidth of a connection with this mark, or is
// empty. Like all of these, it wants the effective configuration.
func BandwidthOfMark(c Config, mark uint32) string {
	for _, b := range bandwidthClasses(c) {
		if b.Mark != 0 && b.Mark == mark&BandwidthMask {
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
	for _, b := range bandwidthClasses(c) {
		if b.Name == *p.Bandwidth && b.Receiver == forReceiver(p) {
			return b.Mark
		}
	}
	return 0
}

// UsedBandwidths lists the bandwidths that policies choose.
func UsedBandwidths(c Config) []BandwidthClass {
	return slices.DeleteFunc(bandwidthClasses(c), func(b BandwidthClass) bool {
		return !slices.ContainsFunc(c.Policies, func(p api.Policy) bool { m := PolicyBandwidth(c, p); return m != 0 && m == b.Mark })
	})
}

func (v *checker) bandwidths() {
	keys(v, "bandwidths", List(v.c.Bandwidths), func(b api.Bandwidth) string { return b.Name }, nameRE, nameRule)
	receivers := len(bandwidthClasses(v.c)) - len(List(v.c.Bandwidths))
	for i, b := range List(v.c.Bandwidths) {
		p := func(f string) []string { return at("bandwidths", b.Name, f) }
		if i == maxBandwidths-receivers {
			v.add(at("bandwidths", b.Name), "There can be %d bandwidths at most, and one for both the sender and the receiver counts twice. Several policies can use the same one", maxBandwidths)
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
	if p.BandwidthFor != nil && *p.BandwidthFor != "" && !p.BandwidthFor.Valid() {
		v.add(where("bandwidthFor"), "Choose sender or receiver")
	}
	n := Str(p.Bandwidth)
	if n == "" {
		if forReceiver(p) {
			v.add(where("bandwidth"), "Choose the bandwidth for the receiver")
		}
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
