package engine

import (
	"log/slog"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/vpn"
)

// addOpenvpnCertificate adds the certificate of our OpenVPN servers to their files.
func (e *Engine) addOpenvpnCertificate(c model.Config, r *render.Rendered) {
	for _, i := range c.Interfaces {
		name := render.OpenvpnFile(i.Name)
		f, ok := r.Files[name]
		if !ok || !model.OpenvpnServes(i) {
			continue
		}
		cert, key, err := vpn.ServerCertificate(e.dir, "openvpn-server.pem", model.OpenvpnServer)
		var ca []byte
		if err == nil {
			ca, err = vpn.CA(e.dir)
		}
		if err != nil {
			slog.Error("the OpenVPN server has no certificate", "error", err)
			continue
		}
		f.Content += "<ca>\n" + string(ca) + "</ca>\n<cert>\n" + string(cert) + "</cert>\n<key>\n" + string(key) + "</key>\n"
		r.Files[name] = f
	}
}

func (e *Engine) addOpenvpnClient(c model.Config, i *api.Interface, req api.VpnClientRequest) (api.VpnClient, error) {
	clients := model.OpenvpnClients(*i)
	if slices.ContainsFunc(clients, func(x api.OpenvpnClient) bool { return x.Name == req.Name }) {
		return api.VpnClient{}, vpnError("There is already a client named %s", req.Name)
	}
	if model.Str(model.Openvpn(*i).PublicAddress) == "" {
		return api.VpnClient{}, vpnError("Clients need to know where to connect. Set the public address of %s first", i.Name)
	}
	nets, _, err := newAddresses(c, *i, usedBy(*i))
	if err != nil {
		return api.VpnClient{}, err
	}
	var addrs []string
	for _, n := range nets {
		a, _, _ := strings.Cut(n, "/")
		addrs = append(addrs, a)
	}
	name := model.NewOpenvpnCertificateName(req.Name)
	ca, cert, key, err := vpn.ClientCertificate(e.dir, name)
	if err != nil {
		return api.VpnClient{}, err
	}
	cl := api.OpenvpnClient{Name: req.Name, User: req.User, Expires: req.Expires, Certificate: &name, Addresses: &addrs}
	clients = append(slices.Clone(clients), cl)
	if model.Str(i.Openvpn.SharedKey) == "" { // a new server that no commit has seen
		i.Openvpn.SharedKey = model.Ptr(model.NewOpenvpnKey())
	}
	i.Openvpn.Clients = &clients
	return api.VpnClient{Name: req.Name, Address: model.Ptr(strings.Join(addrs, ", ")),
		Config: model.Ptr(render.OpenvpnProfile(c, *i, cl, string(ca), string(cert), string(key)))}, nil
}

// ImportVPN puts the settings of an .ovpn file into an OpenVPN interface of the draft,
// and makes it when it is missing.
func (e *Engine) ImportVPN(name string, req api.VpnFile) (api.VpnFileResult, error) {
	f, err := vpn.ReadFile(req.File)
	if err != nil {
		return api.VpnFileResult{}, vpnError("This file cannot be used: %v", err)
	}
	if model.Str(req.Username) != "" {
		f.Settings.Username = req.Username
	}
	if model.Str(req.Password) != "" {
		f.Settings.Password = req.Password
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	c := model.Clone(e.draft.Config)
	n := slices.IndexFunc(c.Interfaces, func(i api.Interface) bool { return i.Name == name })
	if n < 0 {
		c.Interfaces = append(c.Interfaces, api.Interface{Name: name, Type: api.InterfaceTypeOpenvpn, Mode: api.InterfaceModeNone})
		n = len(c.Interfaces) - 1
		if z := model.Str(req.Zone); z != "" {
			k := slices.IndexFunc(c.Zones, func(x api.Zone) bool { return x.Name == z })
			if k < 0 {
				c.Zones = append(c.Zones, api.Zone{Name: z, Interfaces: []string{}})
				k = len(c.Zones) - 1
			}
			c.Zones[k].Interfaces = append(c.Zones[k].Interfaces, name)
		}
	}
	i := &c.Interfaces[n]
	if i.Openvpn != nil && model.OpenvpnServes(*i) || i.Type != api.InterfaceTypeOpenvpn {
		return api.VpnFileResult{}, vpnError("%s is something else already. Choose another name", name)
	}
	// What the file cannot know stays, also when a provider sends a new one.
	old := model.Openvpn(*i)
	f.Settings.RemoteNetworks = old.RemoteNetworks
	if model.Str(f.Settings.Username) == "" && f.NeedsPassword {
		f.Settings.Username, f.Settings.Password = old.Username, old.Password
	}
	i.Openvpn = &f.Settings
	if f.MTU != nil {
		i.Mtu = f.MTU
	}
	missing := f.NeedsPassword && (model.Str(f.Settings.Username) == "" || model.Str(f.Settings.Password) == "")
	for _, p := range model.Validate(c) {
		login := len(p.Path) > 3 && (p.Path[3] == "username" || p.Path[3] == "password")
		if len(p.Path) > 1 && p.Path[0] == "interfaces" && p.Path[1] == name && !(missing && login) {
			return api.VpnFileResult{}, Problems{p}
		}
	}
	if f.Notes == nil {
		f.Notes = []string{}
	}
	return api.VpnFileResult{Interface: name, NeedsPassword: missing, Notes: f.Notes}, e.saveDraft(c)
}
