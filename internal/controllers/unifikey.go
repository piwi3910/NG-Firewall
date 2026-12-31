package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// unifiKey uses the official API of UniFi Network, with a key. It cannot block
// devices, change ports or read the settings of a site.
type unifiKey struct {
	*caller
	root, site string
}

var errNeedsAccount = errors.New("the API key of UniFi does not allow this. Enter a local account of the controller too")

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
			u.site = s.ID
		}
	}
	if u.site == "" && want == "" && len(sites) > 0 {
		u.site = sites[0].ID
	}
	if u.site == "" {
		return nil, fmt.Errorf("the controller has no site %q", want)
	}
	return u, nil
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
		e := Equipment{MAC: mac(d.MacAddress), Name: or(d.Name, d.Model), Model: d.Model, Address: d.IPAddress, Version: d.FirmwareVersion, Up: d.State == "ONLINE", Kind: api.ControllerEquipmentKindOther}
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
	return append(missing(u, f, w), Finding{ID: "account", Title: "Local account", Now: "Only an API key", Wanted: "Also a local account of the controller, entered here",
		Why: "The API key of UniFi does not show time servers, DHCP protection, ports and Wi-Fi, and cannot block a device"}), nil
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
