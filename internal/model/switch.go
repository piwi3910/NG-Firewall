package model

import (
	"encoding/json"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// switchLists are the lists whose entries an action can turn on and off. Users and what
// decides who manages the firewall are left out on purpose.
var switchLists = map[api.ActionKind]string{
	api.ActionKindInterface:          "interfaces",
	api.ActionKindPolicy:             "policies",
	api.ActionKindStandard:           "standards",
	api.ActionKindNetworkTranslation: "networkTranslations",
	api.ActionKindTaggingRule:        "tagging",
	api.ActionKindRoute:              "routes",
	api.ActionKindDhcpServer:         "dhcp",
	api.ActionKindDhcpRelay:          "dhcpRelay",
	api.ActionKindDnsHost:            "dns.hosts",
	api.ActionKindSdwanLine:          "sdwan.lines",
	api.ActionKindSdwanSite:          "sdwan.sites",
	api.ActionKindSdwanSteering:      "sdwan.steering",
	api.ActionKindShaping:            "shaping",
	api.ActionKindDynamicDns:         "dynamicDns",
	api.ActionKindContainer:          "containers",
	api.ActionKindVirtualMachine:     "virtualMachines",
	api.ActionKindMonitor:            "monitors",
	api.ActionKindSchedule:           "schedules",
	api.ActionKindWatchdogRule:       "watchdog.rules",
	api.ActionKindRadiusClient:       "radiusClients",
	api.ActionKindNetworkAccount:     "networkAccounts",
	api.ActionKindSshServer:          "sshServers",
	api.ActionKindDnsList:            "dnsFilter.lists",
	api.ActionKindAiModel:            "aiGateway.models",
	api.ActionKindAiRule:             "aiGateway.rules",
}

// SwitchList is the list that a kind of an action means, or nothing.
func SwitchList(kind string) string { return switchLists[api.ActionKind(kind)] }

// Switches reports whether an action turns something on or off.
func Switches(a api.Action) bool {
	return a.Type == api.ActionTypeTurnOn || a.Type == api.ActionTypeTurnOff
}

// EntryAt returns the uuid of an entry of a list, and whether it is off.
func EntryAt(c Config, list, name string) (id string, off, ok bool) {
	n, l := listOf(schema.Root, toMap(c), list)
	if n == nil {
		return "", false, false
	}
	e := entryOf(n, l, name)
	return text(e, schema.ID), e["disabled"] == true, e != nil
}

// EntryCalled returns the name of the entry of a list with this uuid, and whether it is off.
func EntryCalled(c Config, list, id string) (name string, off, ok bool) {
	n, l := listOf(schema.Root, toMap(c), list)
	if n == nil {
		return "", false, false
	}
	for _, e := range objectsIn(l) {
		if text(e, schema.ID) == id {
			return text(e, n.Key), e["disabled"] == true, true
		}
	}
	return "", false, false
}

// Turn puts an entry of a list on or off. One that does not exist stays away.
func Turn(c *Config, list, name string, on bool) error {
	t := toMap(*c)
	n, l := listOf(schema.Root, t, list)
	if n == nil {
		return nil
	}
	e := entryOf(n, l, name)
	if e == nil || (e["disabled"] == true) == !on {
		return nil
	}
	if on {
		delete(e, "disabled")
	} else {
		e["disabled"] = true
	}
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	var out Config
	if err := json.Unmarshal(b, &out); err != nil {
		return err
	}
	Normalize(&out)
	*c = out
	return nil
}

// turns checks an action that turns something on or off.
func (v *checker) turns(raw Config, a api.Action) {
	p := func(f string) []string { return at("actions", a.Name, f) }
	if a.Kind == nil || SwitchList(string(*a.Kind)) == "" {
		v.add(p("kind"), "Choose what kind of entry to turn on or off")
		return
	}
	if _, _, ok := EntryAt(raw, SwitchList(string(*a.Kind)), Str(a.Item)); !ok {
		v.add(p("item"), "Choose the %s to turn on or off", *a.Kind)
	}
}
