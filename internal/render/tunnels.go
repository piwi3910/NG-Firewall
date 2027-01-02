package render

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// Files of the connector of Pangolin.
const (
	PangolinUnit = "kvguard-pangolin.service"
	PangolinNet  = "kvguard-pangolin-net.service"
	PangolinFile = GeneratedDir + "/pangolin.json"
	PangolinDNS  = GeneratedDir + "/pangolin.resolv"
	PangolinEnv  = GeneratedDir + "/pangolin.env"
	PangolinPort = 20242 // tells its state
	// PangolinHealth exists while the tunnel to the server works.
	PangolinHealth = "/run/kvguard-pangolin/health"
)

// Files of the ngrok agent.
const (
	NgrokUnit = "kvguard-ngrok.service"
	NgrokNet  = "kvguard-ngrok-net.service"
	NgrokFile = GeneratedDir + "/ngrok.json"
	NgrokDNS  = GeneratedDir + "/ngrok.resolv"
	NgrokEnv  = GeneratedDir + "/ngrok.env"
	NgrokPort = 20243 // tells its state
)

// Files of the ZeroTier service.
const (
	ZerotierUnit     = "kvguard-zerotier.service"
	ZerotierFile     = GeneratedDir + "/zerotier.json"
	ZerotierNetworks = GeneratedDir + "/zerotier.networks"
)

func tunnels(r *Rendered, c model.Config, _ objects.Contents) {
	var networks strings.Builder
	first := ""
	for _, i := range c.Interfaces {
		switch i.Type {
		case api.InterfaceTypePangolin, api.InterfaceTypeNgrok:
			own, program, ok := model.PublisherAddress(i)
			if !ok {
				continue
			}
			network, unit, file, dns, env, content := PangolinNet, PangolinUnit, PangolinFile, PangolinDNS, PangolinEnv, ""
			if i.Type == api.InterfaceTypePangolin {
				content = pangolin(i, own.Addr().String(), fmt.Sprintf("%s:%d", program.Addr(), PangolinPort))
			} else {
				network, unit, file, dns, env = NgrokNet, NgrokUnit, NgrokFile, NgrokDNS, NgrokEnv
				content = ngrok(i, fmt.Sprintf("%s:%d", program.Addr(), NgrokPort))
			}
			r.Files[file] = File{Content: content, Mode: 0o600}
			r.Files[dns] = File{Content: header + "nameserver " + own.Addr().String() + "\n", Mode: 0o644}
			r.Files[env] = File{Content: fmt.Sprintf("%sINTERFACE=%s\nOWN=%s\nPROGRAM=%s\n", header, i.Name, own, program), Mode: 0o644}
			r.Units = append(r.Units,
				Unit{Name: network, Files: []string{env}, Interface: i.Name},
				Unit{Name: unit, Files: []string{file, dns, env}, Interface: i.Name})
		case api.InterfaceTypeZerotier:
			if model.InterfaceOff(c, i.Name) {
				continue
			}
			if first == "" {
				first = i.Name
			}
			z := model.Zerotier(i)
			allowed := strings.Join(model.List(z.Networks), ",")
			// It takes up to five characters for yes or no, and all networks for yes.
			if len(allowed) < 6 {
				allowed += "," + allowed
			}
			fmt.Fprintf(&networks, "%s %s %s\n", model.Str(z.NetworkId), i.Name, allowed)
		}
	}
	if first == "" {
		return
	}
	r.Files[ZerotierNetworks] = File{Content: networks.String(), Mode: 0o644}
	r.Files[ZerotierFile] = File{Content: zerotier(c), Mode: 0o644}
	// One service has all networks. In a cluster they belong to the same member.
	r.Units = append(r.Units, Unit{Name: ZerotierUnit, Files: []string{ZerotierNetworks, ZerotierFile}, Interface: first})
}

// pangolin writes the settings of Newt, the connector of Pangolin.
func pangolin(i api.Interface, dns, state string) string {
	p := model.Pangolin(i)
	return indented(map[string]any{
		"endpoint": strings.TrimSuffix(model.Str(p.Endpoint), "/"), "id": model.Str(p.SiteId), "secret": model.Str(p.Secret),
		"dns": dns, "logLevel": "INFO", "metrics": true, "metricsAdminAddr": state, "healthFile": PangolinHealth,
		// It would let people of the Pangolin server sign in to this firewall.
		"disableSsh": true,
	})
}

type ngrokEndpoint struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Upstream string `json:"upstream"`
	NoVerify bool   `json:"noVerify,omitempty"`
}

// ngrok writes the settings of kvguard-ngrok.
func ngrok(i api.Interface, state string) string {
	list := []ngrokEndpoint{}
	for _, e := range model.NgrokEndpoints(i) {
		protocol, url := model.NgrokProtocol(e), strings.TrimSuffix(model.Str(e.Url), "/")
		scheme := string(protocol)
		switch protocol {
		case api.NgrokEndpointProtocolTcp, api.NgrokEndpointProtocolTls:
			if url == "" {
				url = scheme + "://" // any address of that kind
			}
			scheme = "tcp"
		case api.NgrokEndpointProtocolHttpsNoVerify:
			scheme = "https"
		}
		list = append(list, ngrokEndpoint{Name: e.Name, URL: url, Upstream: scheme + "://" + net.JoinHostPort(e.Address, strconv.Itoa(e.Port)),
			NoVerify: protocol == api.NgrokEndpointProtocolHttpsNoVerify})
	}
	return indented(map[string]any{"authtoken": model.Str(model.Ngrok(i).Authtoken), "state": state, "endpoints": list})
}

// zerotier writes the settings of the ZeroTier service for all networks.
func zerotier(c model.Config) string {
	// It must not look for other nodes through tunnels, its own among them.
	avoid := []string{"cni", "flannel", "veth", "kube"}
	for _, i := range c.Interfaces {
		if model.Tunnel(i.Type) || model.Publisher(i.Type) {
			avoid = append(avoid, i.Name)
		}
	}
	slices.Sort(avoid)
	return indented(map[string]any{"settings": map[string]any{
		"primaryPort": model.ZerotierPort, "allowSecondaryPort": false, "portMappingEnabled": false,
		"softwareUpdate": "disable", "interfacePrefixBlacklist": avoid,
	}})
}

func indented(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b) + "\n"
}
