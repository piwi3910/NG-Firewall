package controllers

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// ruckus reads RUCKUS One. The site in the configuration is the tenant ID.
type ruckus struct{ *caller }

func openRuckus(ctx context.Context, call *caller, c api.Controller) (Link, error) {
	tenant := model.Str(c.Site)
	if tenant == "" {
		return nil, errors.New("the tenant ID is missing. It is in the address of RUCKUS One in the browser")
	}
	// The API is at api.eu.ruckus.cloud, and the tokens are at eu.ruckus.cloud.
	at := "https://" + strings.TrimPrefix(strings.TrimPrefix(call.base, "https://"), "api.")
	if err := call.token(ctx, at+"/oauth2/token/"+url.PathEscape(tenant), c); err != nil {
		return nil, err
	}
	return &ruckus{call}, nil
}

func (r *ruckus) Close() { r.close() }

// ruckusAll reads all pages of a list.
func ruckusAll[T any](ctx context.Context, r *ruckus, path string, fields ...string) ([]T, error) {
	var out []T
	for page := 1; page <= 100; page++ {
		var in struct {
			Data  []T `json:"data"`
			Total int `json:"totalCount"`
		}
		if err := r.do(ctx, http.MethodPost, path, map[string]any{"fields": fields, "page": page, "pageSize": 500}, &in); err != nil {
			return nil, err
		}
		out = append(out, in.Data...)
		if len(in.Data) == 0 || len(out) >= in.Total {
			break
		}
	}
	return out, nil
}

func (r *ruckus) Facts(ctx context.Context) (Facts, error) {
	f := Facts{Product: "RUCKUS One"}
	type wireless struct {
		MAC      string `json:"macAddress"`
		Hostname string `json:"hostname"`
		IP       string `json:"ipAddress"`
		AP       struct {
			MAC  string `json:"macAddress"`
			Name string `json:"name"`
		} `json:"apInformation"`
		Network struct {
			SSID string `json:"ssid"`
		} `json:"networkInformation"`
	}
	type wired struct {
		MAC     string `json:"clientMac"`
		Name    string `json:"clientName"`
		IP      string `json:"clientIpv4Addr"`
		Switch  string `json:"switchMac"`
		SwitchN string `json:"switchName"`
		Port    string `json:"switchPort"`
	}
	seen := map[string]bool{}
	add := func(a, name string, kind api.ControllerEquipmentKind) bool {
		if a != "" && !seen[a] {
			seen[a] = true
			f.Equipment = append(f.Equipment, Equipment{MAC: a, Name: or(name, a), Kind: kind, Up: true})
		}
		return a != ""
	}
	air, err := ruckusAll[wireless](ctx, r, "/venues/aps/clients/query", "macAddress", "hostname", "ipAddress", "apInformation", "networkInformation")
	if err != nil {
		return f, err
	}
	for _, c := range air {
		if a, at := mac(c.MAC), mac(c.AP.MAC); a != "" && add(at, c.AP.Name, api.ControllerEquipmentKindAccessPoint) {
			f.Clients = append(f.Clients, Client{MAC: a, Name: c.Hostname, Address: c.IP, Equipment: at, Wifi: c.Network.SSID})
		}
	}
	wire, err := ruckusAll[wired](ctx, r, "/venues/switches/clients/query", "clientMac", "clientName", "clientIpv4Addr", "switchMac", "switchName", "switchPort")
	if err != nil {
		return f, err
	}
	for _, c := range wire {
		if a, at := mac(c.MAC), mac(c.Switch); a != "" && add(at, c.SwitchN, api.ControllerEquipmentKindSwitch) {
			f.Clients = append(f.Clients, Client{MAC: a, Name: c.Name, Address: c.IP, Equipment: at, Port: c.Port})
		}
	}
	return f, nil
}

func (r *ruckus) Check(_ context.Context, _ Facts, w Want) ([]Finding, error) { return byHand(w), nil }

func (r *ruckus) AddNetwork(context.Context, Facts, Want, Wanted) error { return ErrUnsupported }

func (r *ruckus) SetPort(context.Context, Facts, string, string, int) error { return ErrUnsupported }

func (r *ruckus) SetWifi(context.Context, Facts, string, int) error { return ErrUnsupported }

func (r *ruckus) Block(context.Context, string, bool) error { return ErrUnsupported }
