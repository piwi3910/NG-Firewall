package render

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

const (
	// PortalFile is there while the SSL VPN portal runs. The service asks the
	// control service about everything else, so a change ends no session.
	PortalFile = GeneratedDir + "/portal.env"
	PortalUnit = "kvguard-portal.service"
	// PortalToken brings the token of a visitor to the service behind the portal,
	// which asks the control service whose it is.
	PortalToken = "X-Portal-Token"

	anyAddress = "0.0.0.0:0"
)

func init() {
	features = append(features, func(r *Rendered, c model.Config, _ objects.Contents) {
		if _, on := model.Portal(c); on {
			r.Files[PortalFile] = File{Content: header + "LISTEN=127.0.0.1:" + strconv.Itoa(model.PortalPort) + "\n", Mode: 0o644}
			r.Units = append(r.Units, Unit{Name: PortalUnit, Files: []string{PortalFile}})
		}
	})
}

// portalBackend writes what is special about the portal and its websites. It
// reports whether the service is one of them.
func (h *proxyConf) portalBackend(s api.PublishedService) bool {
	if !model.OfPortal(s.Name) {
		return false
	}
	if s.Name == model.PortalService {
		h.line("    http-request set-header %s %%[var(txn.visitor)]", PortalToken)
		return true
	}
	// Servers that don't know their name on the portal send browsers to their
	// own address, or to the same name without encryption.
	host := model.List(s.HostNames)[0]
	to := host
	if s.Port != 443 {
		to += ":" + strconv.Itoa(s.Port)
	}
	x := s.Servers[0]
	inside := regexp.QuoteMeta(x.Address)
	if strings.Contains(x.Address, ":") {
		inside = `\[` + inside + `\]`
	}
	for _, from := range []string{"http://" + regexp.QuoteMeta(host), "https?://" + inside} {
		h.line(`    http-response replace-header Location '(?i)^%s(:[0-9]+)?([/?#].*)?$' https://%s\2`, from, to)
	}
	return true
}

// portalServer keeps the portal from leading to the firewall itself. It reports
// whether the server may be used.
func (h *proxyConf) portalServer(s api.PublishedService, x api.PublishedServer, t *target) bool {
	if s.Name == model.PortalService {
		return true
	}
	if ap, err := netip.ParseAddrPort(t.address); err == nil {
		return !model.Forbidden(h.c, ap.Addr())
	}
	// A name can lead anywhere, so the address is looked at before each request.
	host, port, _ := net.SplitHostPort(t.address)
	h.line("    http-request do-resolve(txn.to,firewall,ipv4) str(%s)", host)
	h.line("    http-request do-resolve(txn.to,firewall,ipv6) str(%s) if !{ var(txn.to) -m found }", host)
	h.line(`    http-request return status 503 content-type text/plain string "The firewall does not find this server. Try again later." if !{ var(txn.to) -m found }`)
	own := "0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 224.0.0.0/3 :: ::1 fe80::/10 ff00::/8 ::ffff:0:0/96"
	for _, a := range model.OwnAddresses(h.c) {
		own += " " + a.String()
	}
	h.line("    http-request deny status 403 if { var(txn.to) -m ip %s }", own)
	h.line("    http-request set-dst var(txn.to)")
	h.line("    http-request set-dst-port int(%s)", port)
	t.address = anyAddress
	return true
}
