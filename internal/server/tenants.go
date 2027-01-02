package server

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) GetTenantRestrictionStatus(ctx context.Context, _ api.GetTenantRestrictionStatusRequestObject) (api.GetTenantRestrictionStatusResponseObject, error) {
	return api.GetTenantRestrictionStatus200JSONResponse(tenantStatus(s.engine.Effective(), s.Decryption.Status(ctx))), nil
}

// tenantStatus tells of each service whether it is restricted. What the firewall
// cannot decrypt, it cannot restrict.
func tenantStatus(c model.Config, d api.DecryptionStatus) []api.TenantRestrictionStatus {
	out := []api.TenantRestrictionStatus{}
	used := model.TenantsInUse(c)
	opens := c.Decryption != nil && model.Bool(c.Decryption.Enabled)
	var except []string
	strict := false
	if opens {
		except = model.List(c.Decryption.ExceptHosts)
		strict = c.Decryption.OnFailure != nil && *c.Decryption.OnFailure == api.DecryptionOnFailureDeny
	}
	for _, t := range model.List(c.TenantRestrictions) {
		r := api.TenantRestrictionStatus{Name: t.Name, Services: []api.TenantServiceStatus{}}
		on := slices.ContainsFunc(used, func(u api.TenantRestriction) bool { return u.Name == t.Name })
		for _, x := range model.List(t.Services) {
			s := api.TenantServiceStatus{Service: x.Service, State: api.TenantServiceStatusStateEnforced, Hosts: model.TenantHosts(x.Service), Devices: []api.DecryptionRefusal{}}
			var closed, partly []string // exclusions for a whole host, and for names below one
			for _, h := range s.Hosts {
				for _, e := range except {
					if below(h, e) {
						closed = append(closed, h)
						break
					} else if below(e, h) && !slices.Contains(partly, e) {
						partly = append(partly, e)
					}
				}
			}
			for _, l := range d.Learned {
				if !strict && slices.ContainsFunc(s.Hosts, func(h string) bool { return below(l.Host, h) }) {
					s.Devices = append(s.Devices, l)
				}
			}
			say := func(state api.TenantServiceStatusState, format string, a ...any) {
				s.State, s.Reason = state, model.Ptr(fmt.Sprintf(format, a...))
			}
			switch {
			case model.Bool(x.Disabled):
				s.State, s.Devices = api.TenantServiceStatusStateDisabled, []api.DecryptionRefusal{}
			case !opens:
				say(api.TenantServiceStatusStateNotDecrypted, "SSL inspection is off")
			case !on:
				say(api.TenantServiceStatusStateUnused, "No policy and no proxy applies it")
			case len(closed) == len(s.Hosts):
				say(api.TenantServiceStatusStateNotDecrypted, "Its hosts are excluded from SSL inspection: %s", strings.Join(closed, ", "))
			case !d.Running:
				say(api.TenantServiceStatusStateNotDecrypted, "SSL inspection does not run")
			case d.Authority == nil:
				say(api.TenantServiceStatusStateNotDecrypted, "There is no certificate for SSL inspection yet")
			case len(closed)+len(partly) > 0:
				say(api.TenantServiceStatusStatePartial, "Excluded from SSL inspection: %s", strings.Join(append(closed, partly...), ", "))
			case len(s.Devices) > 0:
				say(api.TenantServiceStatusStatePartial, "Some connections could not be decrypted")
			}
			r.Services = append(r.Services, s)
		}
		out = append(out, r)
	}
	return out
}

// below reports whether name is host or a name below it.
func below(name, host string) bool {
	name, host = strings.ToLower(name), strings.ToLower(host)
	return name == host || strings.HasSuffix(name, "."+host)
}
