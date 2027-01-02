package server

import (
	"context"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/dnsproviders"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) GetCertificates(context.Context, api.GetCertificatesRequestObject) (api.GetCertificatesResponseObject, error) {
	out := s.certs.Status(s.engine.Effective())
	c := s.engine.View() // places as people entered them
	for i := range out {
		refs, err := model.References(c, "", "certificates", out[i].Name)
		if err != nil {
			return nil, err
		}
		used := []string{}
		for _, r := range refs {
			used = append(used, strings.Join(r.Path, " "))
		}
		out[i].UsedIn = &used
	}
	return api.GetCertificates200JSONResponse(out), nil
}

func (s *Server) RenewCertificate(ctx context.Context, r api.RenewCertificateRequestObject) (api.RenewCertificateResponseObject, error) {
	from(ctx).detail = r.Name
	if err := s.certs.Renew(r.Name); err != nil {
		return nil, err
	}
	x, err := s.certificate(r.Name)
	return api.RenewCertificate202JSONResponse(x), err
}

func (s *Server) GetDnsProviders(context.Context, api.GetDnsProvidersRequestObject) (api.GetDnsProvidersResponseObject, error) {
	setting := func(x dnsproviders.Setting) api.DnsProviderSetting {
		out := api.DnsProviderSetting{Name: x.Name, Label: x.Label}
		if x.Help != "" {
			out.Help = &x.Help
		}
		for to, is := range map[**bool]bool{&out.Secret: x.Secret, &out.Required: x.Required, &out.More: x.More, &out.File: x.File} {
			if is {
				*to = model.Ptr(true)
			}
		}
		return out
	}
	out := api.GetDnsProviders200JSONResponse{}
	for _, p := range dnsproviders.All() {
		x := api.DnsProvider{Code: p.Code, Name: p.Name, Settings: []api.DnsProviderSetting{}}
		if p.URL != "" {
			x.Url = &p.URL
		}
		if p.Popular {
			x.Popular = &p.Popular
		}
		if p.Token != nil {
			x.Token = model.Ptr(setting(*p.Token))
		}
		for _, s := range p.Settings {
			x.Settings = append(x.Settings, setting(s))
		}
		out = append(out, x)
	}
	return out, nil
}

func (s *Server) GetWebFirewallStatus(ctx context.Context, _ api.GetWebFirewallStatusRequestObject) (api.GetWebFirewallStatusResponseObject, error) {
	return api.GetWebFirewallStatus200JSONResponse(s.WebFirewall.Status(ctx)), nil
}
