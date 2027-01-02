package model

import (
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Local ports of the decrypting proxy. Clients are sent to one of the first
// two, depending on how their policy inspects traffic.
const (
	DecryptPortDetect = 28001
	DecryptPortBlock  = 28002
	DecryptPortClear  = 28003
	// DecryptPortCheck is for connections whose certificate is only checked,
	// and DecryptPortServers for those to our own servers.
	DecryptPortCheck   = 28008
	DecryptPortServers = 28009
	// TrustPort shows a certificate of the authority, so a browser can find out
	// whether its device trusts that.
	TrustPort = 28012
	// DecryptPortInside stands in for the port of our own servers on the
	// connection between the two halves of the proxy. The visitor's connection
	// has the real one.
	DecryptPortInside = 28013
	// 28015 to 28018 are in ScanPortsOpen and ScanPortsPlain.
	lastOwnPort = 28019
)

// Tls returns what p asks for with encrypted connections, or nothing.
func Tls(p api.Policy) api.PolicyTls {
	if p.Tls != nil && *p.Tls != "" {
		return *p.Tls
	}
	if Bool(p.Decrypt) {
		return api.PolicyTlsOpen
	}
	return ""
}

// PolicyTls returns what happens with encrypted connections of p. There is no
// point in opening them when nothing looks inside.
func PolicyTls(c Config, p api.Policy) api.PolicyTls {
	t := Tls(p)
	if c.Decryption == nil || !Bool(c.Decryption.Enabled) || Bool(p.Disabled) || t != api.PolicyTlsCheck && PolicyIps(c, p) == "" && (t != api.PolicyTlsOpen || !PolicyReads(c, p)) {
		return ""
	}
	return t
}

// PolicyDecrypts reports whether encrypted connections of p go through the
// proxy, to be opened or checked.
func PolicyDecrypts(c Config, p api.Policy) bool {
	return PolicyTls(c, p) != "" || PolicyRewrites(c, p)
}

// PolicyIntercepts reports whether the proxy answers in place of servers
// elsewhere, to open or check connections of p, or some of them, or to
// read the files that they bring.
func PolicyIntercepts(c Config, p api.Policy) bool {
	t := PolicyTls(c, p)
	return t == api.PolicyTlsOpen || t == api.PolicyTlsCheck || PolicyReads(c, p) || PolicyRewrites(c, p)
}

// Decrypts reports whether any policy needs the proxy.
func Decrypts(c Config) bool {
	return slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return PolicyDecrypts(c, p) || PolicyReads(c, p) || OnlyProxied(c, p) })
}

// maxDecryptLabels is how many labels the kernel has for a connection.
const maxDecryptLabels = 128

// DecryptWalk returns the policies that decide which connections between two
// zones the proxy intercepts, in order. byApp says that the app matters for that. Then
// the proxy has to decide, which sees the first data of a connection. It also
// has to know the policy when that changes requests or blocks types of files.
func DecryptWalk(c Config, from, to string) (ps []api.Policy, byApp bool) {
	last, again := 0, false // again: what no app matches goes on to later policies
	for _, p := range c.Policies {
		if p.From != from || p.To != to || Bool(p.Disabled) || p.Action == api.PolicyActionContinue {
			continue
		}
		ps = append(ps, p)
		if PolicyIntercepts(c, p) || OnlyProxied(c, p) {
			last, again = len(ps), again || len(List(p.Apps)) > 0
		}
	}
	if !again {
		ps = ps[:last]
	}
	return ps, slices.ContainsFunc(ps, func(p api.Policy) bool {
		return AsksFirst(p) || PolicyRewrites(c, p) || len(PolicyFiles(c, p)) > 0 || OnlyProxied(c, p)
	})
}

// DecryptServersWalk returns the policies that decide which connections between
// two zones are opened for our own servers, in order.
func DecryptServersWalk(c Config, from, to string) (ps []api.Policy) {
	last := 0
	for _, p := range c.Policies {
		if p.From != from || p.To != to || Bool(p.Disabled) || p.Action == api.PolicyActionContinue {
			continue
		}
		ps = append(ps, p)
		if PolicyTls(c, p) == api.PolicyTlsOwnServers {
			last = len(ps)
		}
	}
	return ps[:last]
}

// DecryptLabels gives a number to each policy that the proxy may have to
// choose. The rules put the numbers of all policies that match a connection on
// it.
func DecryptLabels(c Config) map[string]int {
	out := map[string]int{}
	done := map[[2]string]bool{}
	for _, p := range c.Policies {
		k := [2]string{p.From, p.To}
		if p.To == Firewall || done[k] {
			continue
		}
		done[k] = true
		if ps, byApp := DecryptWalk(c, p.From, p.To); byApp {
			for _, p := range ps {
				out[p.Name] = len(out)
			}
		}
	}
	return out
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
	inVrf := v.zonesInVrf()
	byApp := map[[2]string]string{} // an earlier policy that names apps
	for _, p := range v.c.Policies {
		pair, t := [2]string{p.From, p.To}, Tls(p)
		before := byApp[pair]
		if len(List(p.Apps)) > 0 && !Bool(p.Disabled) && before == "" {
			byApp[pair] = p.Name
		}
		where := at("policies", p.Name, "tls")
		if t != "" && !t.Valid() {
			v.add(where, "Choose check, open or own-servers")
			continue
		}
		if Bool(p.Decrypt) && t != api.PolicyTlsOpen {
			v.add(at("policies", p.Name, "decrypt"), "This is an earlier way to write tls open. Remove it, because tls says something else")
		}
		if t == "" {
			continue
		}
		switch {
		case p.Action != api.PolicyActionAllow:
			v.add(where, "Only traffic that is allowed can be decrypted or checked")
		case p.To == Firewall:
			v.add(where, "Traffic to the firewall itself cannot be decrypted")
		case inVrf[p.From] || inVrf[p.To]:
			v.add(where, "Zones with interfaces in a VRF cannot be decrypted yet")
		case t == api.PolicyTlsOwnServers && len(List(p.Apps)) > 0:
			v.add(where, "A policy for your own servers cannot name apps")
		case t == api.PolicyTlsOwnServers && Str(p.WebFilter) != "":
			v.add(at("policies", p.Name, "webFilter"), "A policy for your own servers cannot have a web filter")
		case t == api.PolicyTlsOwnServers && !Bool(p.Disabled) && before != "":
			v.add(where, "Move this policy before %s, which names apps", before)
		case t == api.PolicyTlsOwnServers && p.From == p.To:
			v.add(where, "Your servers must be in another zone than those who connect")
		case t == api.PolicyTlsOpen && p.Ips == nil && p.Antivirus == nil && len(List(p.BlockFileTypes)) == 0:
			v.add(where, "Also choose detect or block for intrusion prevention (ips) or malware scanning (antivirus), or file types to block, because nothing else reads what is decrypted")
		case t == api.PolicyTlsOwnServers && p.Ips == nil:
			v.add(where, "Also choose detect or block for intrusion prevention, because nothing else reads what is decrypted")
		}
	}
	d := v.c.Decryption
	if d == nil {
		return
	}
	if n := len(DecryptLabels(v.c)); n > maxDecryptLabels {
		v.add(at("decryption"), "%d policies take part in choosing by app what to decrypt. At most %d can", n, maxDecryptLabels)
	} else if m := len(ExtraLabels(v.c)); n+m > maxDecryptLabels {
		v.add(at("decryption"), "%d policies and %d services with a bypass in tenant restrictions are too many together. At most %d can take part", n, m, maxDecryptLabels)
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
	if n := Str(d.Authority); n != "" {
		if a, ok := AuthorityNamed(v.c, n); !ok {
			v.add(at("decryption", "authority"), "There is no authority named %q", n)
		} else if a.Type != "own" {
			v.add(at("decryption", "authority"), "%s issues certificates only for names that you prove. Choose an own authority", n)
		}
	}
	v.portRanges(List(d.Ports), at("decryption", "ports"))
}

// zonesInVrf says which zones have an interface in a VRF.
func (v *checker) zonesInVrf() map[string]bool {
	vrfOf := VrfOf(v.c)
	out := map[string]bool{}
	for _, z := range v.c.Zones {
		out[z.Name] = slices.ContainsFunc(z.Interfaces, func(i string) bool { return vrfOf[i] != "" })
	}
	return out
}

// portRanges reads ports that may not overlap.
func (v *checker) portRanges(list, where []string) (ports [][2]int) {
	for _, p := range list {
		from, to, err := PortRange(p)
		if nameRE.MatchString(p) {
			_, err = tcpPorts(v.c, p) // the others are ports by now
		}
		if err != nil {
			v.add(where, "%v", err)
			continue
		}
		if slices.ContainsFunc(ports, func(o [2]int) bool { return from <= o[1] && o[0] <= to }) {
			v.add(where, "Port %s is listed twice", p)
		}
		ports = append(ports, [2]int{from, to})
	}
	return ports
}
