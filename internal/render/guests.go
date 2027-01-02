package render

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Devices of guests get no further than the firewall until they signed in. The
// kernel keeps the list of those that did, by hardware address, and takes each
// off by itself when its time is over. Everybody else gets the page where they
// sign in instead of any web page without TLS, and a refusal for the rest.

// guestSet has the devices that signed in.
const guestSet = "guests"

// SignedIn is a guest device and until when it is let through.
type SignedIn struct {
	MAC   string
	Until time.Time
}

func init() {
	inputRules = append(inputRules, guestInput)
	objectUsers = append(objectUsers, func(c model.Config) []string {
		if g, on := model.Guests(c); on {
			return model.List(g.Allow)
		}
		return nil
	})
}

func guestElements(in []SignedIn) string {
	var out []string
	for _, d := range in {
		if left := int(time.Until(d.Until).Seconds()); left > 0 {
			out = append(out, fmt.Sprintf("%s timeout %ds", d.MAC, left))
		}
	}
	return strings.Join(out, ", ")
}

// GuestUpdate writes the commands that replace the list of devices that signed
// in, in one step.
func GuestUpdate(in []SignedIn) string {
	s := fmt.Sprintf("flush set %s %s\n", Table, guestSet)
	if e := guestElements(in); e != "" {
		s += fmt.Sprintf("add element %s %s { %s }\n", Table, guestSet, e)
	}
	return s
}

func guestInput(c model.Config) []string {
	ports := model.GuestInterfaces(c)
	if len(ports) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("iifname %s tcp dport { %d, %d } accept", quoted(ports), model.GuestPort, model.GuestSecurePort)}
}

// waiting writes a chain for the traffic of guest interfaces. It returns for
// what may go on, and does end with all else.
func (n *nft) waiting(chain string, end ...string) {
	g, _ := model.Guests(n.c)
	n.line("  chain %s {", chain)
	n.line("    ether saddr @%s return", guestSet)
	for _, d := range model.GuestExempt(n.c) {
		if macs := model.MACs(d); len(macs) > 0 {
			n.line("    ether saddr { %s } return", strings.Join(macs, ", "))
		}
		for _, a := range model.List(d.Addresses) {
			if ip, err := netip.ParseAddr(a); err == nil {
				family := "ip6"
				if ip.Is4() {
					family = "ip"
				}
				n.line("    %s saddr %s return", family, ip)
			}
		}
	}
	for _, o := range model.List(g.Allow) {
		n.line("    ip daddr @%s return", setName(true, o))
		n.line("    ip6 daddr @%s return", setName(false, o))
	}
	for _, r := range end {
		n.line("    %s", r)
	}
	n.line("  }")
}

// guestChains writes the chains that the hooks below jump to.
func (n *nft) guestChains(in []SignedIn) {
	if len(model.GuestInterfaces(n.c)) == 0 {
		return
	}
	n.line("  set %s {", guestSet)
	n.line("    type ether_addr")
	n.line("    flags timeout")
	if e := guestElements(in); e != "" {
		n.line("    elements = { %s }", e)
	}
	n.line("  }")
	n.waiting("guest_forward", "meta l4proto tcp reject with tcp reset", "reject with icmpx type admin-prohibited")
	n.waiting("guest_page", fmt.Sprintf("meta l4proto tcp redirect to :%d", model.GuestPort))
	if model.Decrypts(n.c) {
		// They must not get further through the proxy that decrypts.
		n.waiting("guest_decrypt", "accept")
	}
}

// guestGate stops devices that did not sign in. It comes before everything that
// lets known connections pass, so nothing goes on after the time is over. What
// others send to guests, and the answers to that, do not need it.
func (n *nft) guestGate() {
	if ports := model.GuestInterfaces(n.c); len(ports) > 0 {
		n.line("    iifname %s ct direction original jump guest_forward", quoted(ports))
	}
}

// guestRedirect shows the page in place of web pages on the internet.
func (n *nft) guestRedirect() {
	if ports := model.GuestInterfaces(n.c); len(ports) > 0 {
		n.line("    iifname %s tcp dport 80 fib daddr type != local jump guest_page", quoted(ports))
	}
}

// GuestURL is the address of the page with TLS, or empty without a certificate.
func GuestURL(c model.Config) string {
	name := model.GuestName(c)
	if name == "" || len(model.GuestInterfaces(c)) == 0 {
		return ""
	}
	return fmt.Sprintf("https://%s:%d", name, model.GuestSecurePort)
}

// guestHost lets guests find the page by its name. Every address of the firewall
// that they can reach will do.
func guestHost(c model.Config) string {
	if GuestURL(c) == "" {
		return ""
	}
	for _, n := range model.GuestInterfaces(c) {
		if i, ok := model.FindInterface(c, n); ok && model.FirstIPv4(i).IsValid() {
			s := fmt.Sprintf("host-record=%s,%s\n", model.GuestName(c), model.FirstIPv4(i))
			if model.HasIPv6Network(i) {
				// The provider can change this one.
				s += fmt.Sprintf("interface-name=%s,%s/6\n", model.GuestName(c), n)
			}
			return s
		}
	}
	return ""
}
