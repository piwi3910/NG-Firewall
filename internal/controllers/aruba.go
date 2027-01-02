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

// aruba reads HPE Aruba Networking Central, and restarts devices. Its settings
// come from profiles for whole groups of devices, which are not for a firewall to
// change. That includes turning a port off, which needs a profile of its own.
type aruba struct {
	*caller
	site string
}

var arubaTokens = "https://sso.common.cloud.hpe.com/as/token.oauth2"

func openAruba(ctx context.Context, call *caller, c api.Controller) (Link, error) {
	if err := call.token(ctx, arubaTokens, c); err != nil {
		return nil, err
	}
	return &aruba{call, model.Str(c.Site)}, nil
}

func (a *aruba) Close() { a.close() }

// arubaAll reads all pages of a list.
func arubaAll[T any](ctx context.Context, a *aruba, path string) ([]T, error) {
	var out []T
	next := "1"
	for range 100 {
		var page struct {
			Items []T     `json:"items"`
			Next  *string `json:"next"`
		}
		q := url.Values{"limit": {"1000"}, "next": {next}}
		if path == "/clients" && a.site != "" {
			q.Set("site-name", a.site)
		}
		if err := a.do(ctx, http.MethodGet, "/network-monitoring/v1"+path+"?"+q.Encode(), nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Items...)
		if page.Next == nil || *page.Next == "" || *page.Next == next || len(page.Items) == 0 {
			break
		}
		next = *page.Next
	}
	return out, nil
}

func (a *aruba) Facts(ctx context.Context) (Facts, error) {
	f := Facts{Product: "HPE Aruba Networking Central"}
	type device struct {
		Serial  string `json:"serialNumber"`
		MAC     string `json:"macAddress"`
		Name    string `json:"deviceName"`
		Model   string `json:"model"`
		Type    string `json:"deviceType"`
		Status  string `json:"status"`
		Address string `json:"ipv4"`
		Site    string `json:"siteName"`
	}
	type client struct {
		MAC    string `json:"macAddress"`
		Name   string `json:"clientName"`
		IP     string `json:"ipv4"`
		Status string `json:"status"`
		Serial string `json:"connectedDeviceSerial"`
		To     string `json:"connectedTo"`
		Kind   string `json:"connectedDeviceType"`
		How    string `json:"clientConnectionType"`
		Port   string `json:"port"`
		Wifi   string `json:"wlanName"`
	}
	kind := func(s string) api.ControllerEquipmentKind {
		s = strings.ToUpper(s)
		switch {
		case strings.Contains(s, "SWITCH"):
			return api.ControllerEquipmentKindSwitch
		case strings.Contains(s, "ACCESS") || s == "AP" || s == "IAP":
			return api.ControllerEquipmentKindAccessPoint
		case strings.Contains(s, "GATEWAY"):
			return api.ControllerEquipmentKindGateway
		}
		return api.ControllerEquipmentKindOther
	}
	devices, err := arubaAll[device](ctx, a, "/devices")
	if err != nil {
		return f, err
	}
	clients, err := arubaAll[client](ctx, a, "/clients")
	if err != nil {
		return f, err
	}
	at := map[string]string{} // hardware address of each serial number
	for _, d := range devices {
		if a.site != "" && !strings.EqualFold(d.Site, a.site) {
			continue
		}
		e := Equipment{id: d.Serial, CanRestart: d.Serial != "", MAC: or(mac(d.MAC), d.Serial), Name: or(d.Name, d.Serial), Model: d.Model, Address: d.Address, Kind: kind(d.Type), Up: strings.EqualFold(d.Status, "online") || strings.EqualFold(d.Status, "up")}
		at[d.Serial] = e.MAC
		f.Equipment = append(f.Equipment, e)
	}
	for _, c := range clients {
		m := mac(c.MAC)
		if m == "" || c.Serial == "" || c.Status != "" && c.Status != "Connected" {
			continue
		}
		if at[c.Serial] == "" {
			at[c.Serial] = c.Serial
			f.Equipment = append(f.Equipment, Equipment{id: c.Serial, CanRestart: true, MAC: c.Serial, Name: or(c.To, c.Serial), Kind: kind(c.Kind), Up: true})
		}
		x := Client{MAC: m, Name: c.Name, Address: c.IP, Equipment: at[c.Serial], Port: c.Port}
		if c.How == "Wireless" {
			x.Port, x.Wifi = "", c.Wifi
		}
		f.Clients = append(f.Clients, x)
	}
	return f, nil
}

func (a *aruba) Check(_ context.Context, _ Facts, w Want) ([]Finding, error) { return byHand(w), nil }

func (a *aruba) AddNetwork(context.Context, Facts, Want, Wanted) error { return ErrUnsupported }

func (a *aruba) SetPort(context.Context, Facts, string, string, int) error { return ErrUnsupported }

func (a *aruba) SetWifi(context.Context, Facts, string, int) error { return ErrUnsupported }

func (a *aruba) Block(context.Context, string, bool) error { return ErrUnsupported }

func (a *aruba) Switch(context.Context, Facts, Interface, bool) error { return ErrUnsupported }

func (a *aruba) Restart(ctx context.Context, e Equipment) error {
	kinds := map[api.ControllerEquipmentKind][]string{
		api.ControllerEquipmentKindAccessPoint: {"aps"}, api.ControllerEquipmentKindGateway: {"gateways"},
		// Central does not say which of its two kinds of switches one is.
		api.ControllerEquipmentKindSwitch: {"cx", "aos-s"},
	}[e.Kind]
	err := ErrUnsupported
	for _, kind := range kinds {
		err = a.do(ctx, http.MethodPost, "/network-troubleshooting/v1/"+kind+"/"+url.PathEscape(e.id)+"/reboot", map[string]any{}, nil)
		if !refused(err, 400, 404) {
			break
		}
	}
	if refused(err, 401, 403) {
		return errors.New("the client ID may not restart devices. Its role in Central needs rights for troubleshooting")
	}
	return err
}
