package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// ruckus reads RUCKUS One, turns ports on and off, and restarts devices. The site in the configuration is the tenant ID.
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
	if err := r.inventory(ctx, &f); err != nil {
		return f, err
	}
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
	for _, e := range f.Equipment {
		seen[e.MAC] = true
	}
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

// inventory reads the switches and access points. Without the rights for that, or
// without any, only those with clients are known.
func (r *ruckus) inventory(ctx context.Context, f *Facts) error {
	skip := func(err error) error {
		if refused(err, 400, 403, 404, 405, 501) {
			return nil
		}
		return err
	}
	var venues []struct {
		ID string `json:"id"`
	}
	if err := skip(r.do(ctx, http.MethodGet, "/venues", nil, &venues)); err != nil {
		return err
	}
	for _, v := range venues {
		var switches []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := skip(r.do(ctx, http.MethodGet, "/venues/"+url.PathEscape(v.ID)+"/switches", nil, &switches)); err != nil {
			return err
		}
		for _, s := range switches {
			e := Equipment{id: v.ID + "/" + s.ID, CanRestart: true, MAC: or(mac(s.ID), s.ID), Name: or(s.Name, s.ID), Kind: api.ControllerEquipmentKindSwitch, Up: true}
			ports, err := r.ports(ctx, e)
			if err := skip(err); err != nil {
				return err
			}
			for _, p := range ports {
				id := ruckusPort(p)
				on, known := p["portEnable"].(bool)
				if id == "" || slices.ContainsFunc(e.Ports, func(x Port) bool { return x.ID == id }) {
					continue
				}
				x := Port{ID: id, Name: text(p, "name"), CanSwitch: known, Enabled: on || !known}
				if n, err := strconv.Atoi(fmt.Sprint(p["untaggedVlan"])); err == nil && n > 1 {
					x.VLAN = n
				}
				e.Ports = append(e.Ports, x)
			}
			f.Equipment = append(f.Equipment, e)
		}
	}
	type point struct {
		Name, SerialNumber, VenueID, MacAddress, Model, Status string
	}
	points, err := ruckusAll[point](ctx, r, "/venues/aps/query", "name", "serialNumber", "venueId", "macAddress", "model", "status")
	if err := skip(err); err != nil {
		return err
	}
	for _, p := range points {
		if a := mac(p.MacAddress); a != "" {
			f.Equipment = append(f.Equipment, Equipment{id: p.VenueID + "/" + p.SerialNumber, CanRestart: p.VenueID != "" && p.SerialNumber != "", MAC: a, Name: or(p.Name, a), Model: p.Model,
				Kind: api.ControllerEquipmentKindAccessPoint, Up: p.Status == "" || strings.HasPrefix(p.Status, "2") || strings.EqualFold(p.Status, "online")})
		}
	}
	return nil
}

// path leads to a switch or access point.
func (r *ruckus) path(e Equipment, kind, rest string) string {
	venue, id, _ := strings.Cut(e.id, "/")
	return "/venues/" + url.PathEscape(venue) + "/" + kind + "/" + url.PathEscape(id) + rest
}

// ports reads the settings of the ports of a switch, which are a list or a
// single entry.
func (r *ruckus) ports(ctx context.Context, e Equipment) ([]map[string]any, error) {
	var raw json.RawMessage
	if err := r.do(ctx, http.MethodGet, r.path(e, "switches", "/portSettings"), nil, &raw); err != nil || len(raw) == 0 {
		return nil, err
	}
	var all []map[string]any
	if json.Unmarshal(raw, &all) == nil {
		return all, nil
	}
	var one map[string]any
	if json.Unmarshal(raw, &one) != nil {
		return nil, errForeign
	}
	return []map[string]any{one}, nil
}

// ruckusPort is the port that settings are for, if it is a single one.
func ruckusPort(p map[string]any) string {
	if l, _ := p["ports"].([]any); len(l) == 1 {
		s, _ := l[0].(string)
		return s
	}
	return text(p, "port")
}

func (r *ruckus) Switch(ctx context.Context, f Facts, i Interface, on bool) error {
	e, _, err := f.at(i.Equipment, i.Port)
	if err != nil {
		return err
	}
	all, err := r.ports(ctx, *e)
	if err != nil {
		return err
	}
	for _, p := range all {
		if ruckusPort(p) != i.Port {
			continue
		}
		// The other settings of the port go back as they were.
		delete(p, "id")
		maps.DeleteFunc(p, func(_ string, v any) bool { return v == nil })
		p["ports"], p["portEnable"] = []string{i.Port}, on
		return r.do(ctx, http.MethodPut, r.path(*e, "switches", "/portSettings"), p, nil)
	}
	return fmt.Errorf("there is no port %s on %s", i.Port, e.Name)
}

func (r *ruckus) Restart(ctx context.Context, e Equipment) error {
	if e.Kind == api.ControllerEquipmentKindAccessPoint {
		return r.do(ctx, http.MethodPatch, r.path(e, "aps", "/systemCommands"), map[string]any{"type": "REBOOT"}, nil)
	}
	_, id, _ := strings.Cut(e.id, "/")
	return r.do(ctx, http.MethodPost, r.path(e, "switches", "/deviceRequests"), map[string]any{"deviceRequestAction": "reboot", "switchIdList": []string{id}}, nil)
}
