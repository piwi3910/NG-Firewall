package model

import (
	"slices"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// Local ports of the decrypting proxy. Clients are sent to one of the first
// two, depending on how their policy inspects traffic.
const (
	DecryptPortDetect = 28001
	DecryptPortBlock  = 28002
	DecryptPortClear  = 28003
)

// PolicyDecrypts reports whether encrypted connections of p are opened. There
// is no point in it when nothing looks inside.
func PolicyDecrypts(c Config, p api.Policy) bool {
	return c.Decryption != nil && Bool(c.Decryption.Enabled) && Bool(p.Decrypt) && !Bool(p.Disabled) && PolicyIps(c, p) != ""
}

// Decrypts reports whether any policy opens encrypted connections.
func Decrypts(c Config) bool {
	return slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return PolicyDecrypts(c, p) })
}

// DecryptPorts lists the ports or port ranges with encrypted connections.
func DecryptPorts(c Config) []string {
	if c.Decryption != nil {
		if l := List(c.Decryption.Ports); len(l) > 0 {
			return l
		}
	}
	return []string{"443", "8443"}
}

func (v *checker) decryption() {
	vrfOf := VrfOf(v.c)
	inVrf := map[string]bool{}
	for _, z := range v.c.Zones {
		inVrf[z.Name] = slices.ContainsFunc(z.Interfaces, func(i string) bool { return vrfOf[i] != "" })
	}
	for _, p := range v.c.Policies {
		if !Bool(p.Decrypt) {
			continue
		}
		where := at("policies", p.Name, "decrypt")
		switch {
		case p.Action != api.PolicyActionAllow:
			v.add(where, "Only traffic that is allowed can be decrypted")
		case p.To == Firewall:
			v.add(where, "Traffic to the firewall itself cannot be decrypted")
		case inVrf[p.From] || inVrf[p.To]:
			v.add(where, "Zones with interfaces in a VRF cannot be decrypted yet")
		case p.Ips == nil:
			v.add(where, "Also choose detect or block for intrusion prevention, because nothing else reads what is decrypted")
		}
	}
	d := v.c.Decryption
	if d == nil {
		return
	}
	if d.OnFailure != nil && *d.OnFailure != "" && !d.OnFailure.Valid() {
		v.add(at("decryption", "onFailure"), "Choose allow or deny")
	}
	for _, h := range List(d.ExceptHosts) {
		if !HostName(h) {
			v.add(at("decryption", "exceptHosts"), "%q is not a host name. Enter one such as example.com, which includes every name below it", h)
		}
	}
	known := map[string]api.Address{}
	for _, a := range v.c.Addresses {
		known[a.Name] = a
	}
	refs(v, known, "address object", List(d.ExceptAddresses), at("decryption", "exceptAddresses"))
	var ports [][2]int
	for _, p := range List(d.Ports) {
		from, to, err := PortRange(p)
		if err != nil {
			v.add(at("decryption", "ports"), "%v", err)
			continue
		}
		if slices.ContainsFunc(ports, func(o [2]int) bool { return from <= o[1] && o[0] <= to }) {
			v.add(at("decryption", "ports"), "Port %s is listed twice", p)
		}
		ports = append(ports, [2]int{from, to})
	}
}
