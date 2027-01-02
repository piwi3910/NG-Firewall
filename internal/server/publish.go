package server

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/dnsproviders"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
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

func (s *Server) GetPublishedStatus(ctx context.Context, _ api.GetPublishedStatusRequestObject) (api.GetPublishedStatusResponseObject, error) {
	c := s.engine.Effective()
	names := []string{}
	for _, p := range model.Published(c) {
		names = append(names, p.Name)
	}
	if len(names) == 0 {
		return api.GetPublishedStatus200JSONResponse{}, nil
	}
	stats, err := proxyStats(ctx)
	if err != nil {
		return nil, fail(http.StatusServiceUnavailable, "The proxy does not answer: %v", err)
	}
	return api.GetPublishedStatus200JSONResponse(publishedStatus(names, stats)), nil
}

func (s *Server) GetWebFirewallStatus(ctx context.Context, _ api.GetWebFirewallStatusRequestObject) (api.GetWebFirewallStatusResponseObject, error) {
	return api.GetWebFirewallStatus200JSONResponse(s.WebFirewall.Status(ctx)), nil
}

// proxyStats asks the proxy for its counters, as CSV.
func proxyStats(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "unix", render.ProxySocket)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	_ = conn.SetDeadline(end)
	if _, err := io.WriteString(conn, "show stat\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(conn)
	if err == nil && len(b) == 0 {
		err = errors.New("the answer is empty")
	}
	return string(b), err
}

func publishedStatus(names []string, stats string) []api.PublishedStatus {
	out := []api.PublishedStatus{}
	at := map[string]int{}
	for i, n := range names {
		at[render.BackendOf(n)] = i
		out = append(out, api.PublishedStatus{Name: n, Servers: []api.PublishedServerStatus{}})
	}
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(stats, "# ")))
	r.FieldsPerRecord = -1
	head, err := r.Read()
	if err != nil {
		return out
	}
	for {
		row, err := r.Read()
		if err != nil {
			return out
		}
		get := func(name string) string {
			for i, h := range head {
				if h == name && i < len(row) {
					return row[i]
				}
			}
			return ""
		}
		num := func(name string) int64 {
			n, _ := strconv.ParseInt(get(name), 10, 64)
			return n
		}
		i, ok := at[get("pxname")]
		if !ok {
			continue
		}
		p := &out[i]
		switch sv := get("svname"); sv {
		case "FRONTEND":
		case "BACKEND":
			p.Up = strings.HasPrefix(get("status"), "UP")
			p.Connections, p.TotalConnections = num("scur"), num("stot")
			p.BytesIn, p.BytesOut = num("bin"), num("bout")
		default:
			x := api.PublishedServerStatus{Name: sv, Address: get("addr"), State: "down", Connections: num("scur"), TotalConnections: num("stot")}
			switch st := get("status"); {
			case strings.HasPrefix(st, "UP"):
				x.State = "up"
			case strings.HasPrefix(st, "MAINT"):
				x.State = "disabled"
			case st == "no check":
				x.State = "unchecked"
			}
			if why := strings.TrimSpace(get("check_desc") + " " + get("last_chk")); why != "" && x.State == "down" {
				x.Check = &why
			}
			p.Servers = append(p.Servers, x)
		}
	}
}
