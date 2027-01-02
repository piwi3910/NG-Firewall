package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// unifiKey uses the official API of UniFi Network, with a key. It cannot block
// devices, change ports or read the settings of a site.
type unifiKey struct {
	*caller
	root, site string
	name       string // of the site, on the web pages
}

var errNeedsAccount = errors.New("this version of UniFi does not let an API key do this. Update UniFi OS and UniFi Network, or enter a local account too")

func openUnifiKey(ctx context.Context, call *caller, c api.Controller) (Link, error) {
	call.header.Set("X-Api-Key", model.Str(c.Key))
	u := &unifiKey{caller: call, root: "/proxy/network/integration/v1"}
	var sites []struct{ ID, Name, InternalReference string }
	err := u.list(ctx, "/sites", &sites)
	if refused(err, 404, 302, 405) {
		u.root = "/integration/v1"
		err = u.list(ctx, "/sites", &sites)
	}
	if refused(err, 401, 403) {
		return nil, errors.New("the controller refused the API key. A controller without UniFi OS has no keys, so use a local account there")
	}
	if err != nil {
		return nil, err
	}
	want := model.Str(c.Site)
	for _, s := range sites {
		if want == s.Name || want == s.InternalReference || want == "" && s.InternalReference == "default" {
			u.site, u.name = s.ID, s.InternalReference
		}
	}
	if u.site == "" && want == "" && len(sites) > 0 {
		u.site, u.name = sites[0].ID, sites[0].InternalReference
	}
	if u.site == "" {
		return nil, fmt.Errorf("the controller has no site %q", want)
	}
	return u.more(ctx)
}

// more returns a link that can do everything, if the web pages of the console
// take the key too. Newer versions do, which UniFi does not document. It only
// reads, and all that the link reads later, so that it does not fail then.
func (u *unifiKey) more(ctx context.Context) (Link, error) {
	if u.root != "/proxy/network/integration/v1" || u.name == "" {
		return u, nil
	}
	all := &unifi{caller: u.caller, root: "/proxy/network", site: u.name, key: u}
	_, err := all.Facts(ctx)
	if err == nil {
		_, err = all.settings(ctx)
	}
	var no *refusal
	switch {
	case err == nil:
		return all, nil
	case errors.Is(err, errForeign), errors.As(err, &no) && no.code < 500 && no.code != http.StatusTooManyRequests:
		slog.Info("UniFi takes the API key only for its official API", "reason", err)
		return u, nil
	}
	return nil, err // it may work next time
}

func (u *unifiKey) Close() { u.close() }

func (u *unifiKey) of(path string) string { return "/sites/" + url.PathEscape(u.site) + path }

// list reads all pages of a list.
func (u *unifiKey) list(ctx context.Context, path string, out any) error {
	all := []json.RawMessage{}
	for {
		var page struct {
			TotalCount int
			Data       []json.RawMessage
		}
		if err := u.do(ctx, http.MethodGet, fmt.Sprintf("%s%s?limit=200&offset=%d", u.root, path, len(all)), nil, &page); err != nil {
			return err
		}
		all = append(all, page.Data...)
		if len(page.Data) == 0 || len(all) >= page.TotalCount {
			break
		}
	}
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

type unifiKeyNetwork struct {
	ID, Name, Management string
	VLAN                 int `json:"vlanId"`
	Default              bool
}

func (n unifiKeyNetwork) vlan() int {
	if n.Default || n.VLAN == 1 {
		return 0
	}
	return n.VLAN
}

func (u *unifiKey) Facts(ctx context.Context) (Facts, error) {
	f := Facts{Product: "UniFi Network"}
	var about struct{ ApplicationVersion string }
	if err := u.do(ctx, http.MethodGet, u.root+"/info", nil, &about); err != nil {
		return f, err
	}
	f.Version = about.ApplicationVersion
	var nets []unifiKeyNetwork
	if err := u.list(ctx, u.of("/networks"), &nets); err != nil {
		return f, err
	}
	for _, n := range nets {
		f.Networks = append(f.Networks, Network{ID: n.ID, Name: n.Name, VLAN: n.vlan()})
	}
	var devices []struct {
		ID, Name, Model, MacAddress, IPAddress, State, FirmwareVersion string
		Features                                                       []string
	}
	if err := u.list(ctx, u.of("/devices"), &devices); err != nil {
		return f, err
	}
	macs := map[string]string{}
	for _, d := range devices {
		macs[d.ID] = mac(d.MacAddress)
	}
	for _, d := range devices {
		e := Equipment{id: d.ID, CanRestart: true, MAC: mac(d.MacAddress), Name: or(d.Name, d.Model), Model: d.Model, Address: d.IPAddress, Version: d.FirmwareVersion, Up: d.State == "ONLINE", Kind: api.ControllerEquipmentKindOther}
		has := func(s string) bool {
			return slices.ContainsFunc(d.Features, func(x string) bool { return strings.EqualFold(x, s) })
		}
		switch {
		case has("gateway"):
			e.Kind = api.ControllerEquipmentKindGateway
		case has("accessPoint"):
			e.Kind = api.ControllerEquipmentKindAccessPoint
		case has("switching"):
			e.Kind = api.ControllerEquipmentKindSwitch
		}
		var more struct{ Uplink struct{ DeviceID string } }
		if err := u.do(ctx, http.MethodGet, u.root+u.of("/devices/"+url.PathEscape(d.ID)), nil, &more); err == nil {
			e.Above = macs[more.Uplink.DeviceID]
		}
		f.Equipment = append(f.Equipment, e)
	}
	var clients []struct{ Type, Name, MacAddress, IPAddress, UplinkDeviceID string }
	if err := u.list(ctx, u.of("/clients"), &clients); err != nil {
		return f, err
	}
	for _, c := range clients {
		if m := mac(c.MacAddress); m != "" {
			f.Clients = append(f.Clients, Client{MAC: m, Name: c.Name, Address: c.IPAddress, Equipment: macs[c.UplinkDeviceID]})
		}
	}
	return f, nil
}

func (u *unifiKey) Check(_ context.Context, f Facts, w Want) ([]Finding, error) {
	return append(missing(u, f, w), Finding{ID: "account", Title: "This UniFi version lets an API key do too little", Now: "The firewall sees devices and creates VLANs, but can't do the rest", Wanted: "Update UniFi OS and UniFi Network, or make a local account there and enter it here",
		Why: "The firewall can't make the account, because the key does not allow that either. After one of the two, it checks time servers, DHCP protection, ports and Wi-Fi, and makes the changes itself"}), nil
}

func (u *unifiKey) AddNetwork(ctx context.Context, _ Facts, _ Want, n Wanted) error {
	body := map[string]any{"management": "UNMANAGED", "name": n.Name, "enabled": true, "vlanId": n.VLAN}
	if n.DHCP && n.Address.IsValid() {
		body["dhcpGuarding"] = map[string]any{"trustedDhcpServerIpAddresses": []string{n.Address.Addr().String()}}
	}
	return u.do(ctx, http.MethodPost, u.root+u.of("/networks"), body, nil)
}

func (u *unifiKey) SetPort(context.Context, Facts, string, string, int) error { return errNeedsAccount }
func (u *unifiKey) SetWifi(context.Context, Facts, string, int) error         { return errNeedsAccount }
func (u *unifiKey) Block(context.Context, string, bool) error                 { return errNeedsAccount }

func (u *unifiKey) Switch(context.Context, Facts, Interface, bool) error { return errNeedsAccount }

func (u *unifiKey) Restart(ctx context.Context, e Equipment) error {
	return u.do(ctx, http.MethodPost, u.root+u.of("/devices/"+url.PathEscape(e.id)+"/actions"), map[string]any{"action": "RESTART"}, nil)
}
