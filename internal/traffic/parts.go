package traffic

import (
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// keepServices is how many entries of services are kept. A busy service cannot
// write more than internal/servicelog lets it.
const keepServices = 10_000

// ofKind tells the part of the firewall that an entry about traffic is from.
var ofKind = map[api.EventKind]api.LogPart{
	api.EventKindIps: api.LogPartIps, api.EventKindThreat: api.LogPartThreats,
	api.EventKindWeb: api.LogPartWebFirewall, api.EventKindMalware: api.LogPartMalware,
}

// ofEvent tells the part for the first word of a system event, or for all of it.
var ofEvent = map[string]api.LogPart{
	"link": api.LogPartInterfaces, "line": api.LogPartInternet, "mobile": api.LogPartInternet, "sdwan": api.LogPartSdwan,
	"monitor": api.LogPartMonitors, "incident": api.LogPartIncidents, "watchdog": api.LogPartWatchdog, "schedule": api.LogPartSchedules,
	"power": api.LogPartUps, "time": api.LogPartTime, "storage": api.LogPartHardware, "hardware": api.LogPartHardware,
	"threat": api.LogPartThreats, "malware": api.LogPartMalware, "attack": api.LogPartIps, "signatures": api.LogPartIps,
	"honeypot": api.LogPartDecoy, "behaviour": api.LogPartBehaviour, "quarantine": api.LogPartQuarantine, "sender": api.LogPartBlocks, "sign-in": api.LogPartBlocks,
	"proxy-blocked": api.LogPartProxy, "guest": api.LogPartGuests, "device": api.LogPartDevices, "controller": api.LogPartSwitches,
	"commit": api.LogPartConfiguration, "fault": api.LogPartConfiguration, "access": api.LogPartConfiguration, "api-key": api.LogPartConfiguration, "change-request": api.LogPartConfiguration,
	"update": api.LogPartUpdates, "backup": api.LogPartBackups, "workload-backup-failed": api.LogPartWorkloadBackup, "workload-backup-works": api.LogPartWorkloadBackup,
	"workload-backup-restored": api.LogPartWorkloadBackup, "workload-backup-restore-failed": api.LogPartWorkloadBackup, "certificate": api.LogPartCertificates, "ssh-host-key": api.LogPartBastion, "ssh-request": api.LogPartBastion,
	"module": api.LogPartModules, "container": api.LogPartContainers, "machine": api.LogPartContainers, "cleanup": api.LogPartContainers,
	"cluster": api.LogPartCluster, "firewall": api.LogPartCentral, "shared": api.LogPartCentral, "assistant": api.LogPartAssistant,
}

// ofModule tells the part for an optional module.
var ofModule = map[string]api.LogPart{"dns-filter": api.LogPartDnsFilter, "ai-gateway": api.LogPartAiGateway, "ips": api.LogPartIps, "antivirus": api.LogPartMalware, "virtual-machines": api.LogPartContainers, "backup": api.LogPartWorkloadBackup}

// ofUnit tells the part for a systemd unit, without what comes after an @.
var ofUnit = map[string]api.LogPart{
	"kvguard-dnsmasq": api.LogPartDns, "kvguard-own-dns": api.LogPartDns, "kvguard-unbound": api.LogPartDns,
	"kvguard-pppoe": api.LogPartInternet, "ModemManager": api.LogPartInternet, "kvguard-accelerate": api.LogPartSdwan,
	"systemd-networkd": api.LogPartInterfaces, "kvguard-stp": api.LogPartInterfaces, "frr": api.LogPartRouting,
	"kvguard-nat64": api.LogPartIpv6, "kvguard-dns64": api.LogPartIpv6, "kvguard-map-t": api.LogPartIpv6, "kvguard-igmpproxy": api.LogPartMulticast,
	"kvguard-wifi-ap": api.LogPartWifi, "kvguard-wifi-client": api.LogPartWifi, "kvguard-wifi-follow": api.LogPartWifi, "kvguard-radius": api.LogPartWifiAccounts,
	"kvguard-ipsec": api.LogPartVpn, "kvguard-openvpn": api.LogPartVpn, "kvguard-tailscale": api.LogPartVpn, "kvguard-cloudflared": api.LogPartVpn, "kvguard-cloudflared-net": api.LogPartVpn, "kvguard-zerotier": api.LogPartVpn,
	"kvguard-pangolin": api.LogPartVpn, "kvguard-pangolin-net": api.LogPartVpn, "kvguard-ngrok": api.LogPartVpn, "kvguard-ngrok-net": api.LogPartVpn,
	"kvguard-bastion": api.LogPartBastion, "kvguard-portal": api.LogPartPortal, "kvguard-proxy": api.LogPartReverseProxy, "kvguard-webfirewall": api.LogPartWebFirewall,
	"kvguard-forward": api.LogPartProxy, "kvguard-decrypt": api.LogPartDecryption, "kvguard-apps": api.LogPartApps, "kvguard-ai-gateway": api.LogPartAiGateway,
	"kvguard-platform": api.LogPartModules, "kvguard-containers": api.LogPartContainers,
	"kvguard-storage": api.LogPartContainers, "kvguard-bluetooth": api.LogPartContainers, "kvguard-bluetooth-bus": api.LogPartContainers, "kvguard-bluetooth-proxy": api.LogPartContainers, "kvguard-graphics": api.LogPartHardware,
	"chrony": api.LogPartTime, "kvguard-ptp": api.LogPartTime, "kvguard-ups": api.LogPartUps, "kvguard-ups-driver": api.LogPartUps, "kvguard-ups-snmp": api.LogPartUps,
	"kvguard-sensors": api.LogPartHardware, "kvguard-drive-health": api.LogPartHardware,
	"kvguard-watchdog": api.LogPartWatchdog, "kvguard-cluster": api.LogPartCluster, "kvguard-snmp": api.LogPartTelemetry,
	"kvguard-boot": api.LogPartUpdates, "kvguard-trial": api.LogPartUpdates, "kvguard-rules": api.LogPartFirewall, "kvguardd": api.LogPartFirewall,
}

// PartOfUnit tells which part of the firewall a systemd unit does the work of.
func PartOfUnit(unit string) (api.LogPart, bool) {
	name, _, _ := strings.Cut(strings.TrimSuffix(unit, ".service"), "@")
	p, ok := ofUnit[name]
	return p, ok
}

// Units are the systemd units whose messages belong in the log, as patterns.
func Units() []string {
	var out []string
	for name := range ofUnit {
		out = append(out, name+".service", name+"@*.service")
	}
	return out
}

// partOf tells which service or feature an entry comes from. Entries of
// earlier versions do not say it themselves.
func partOf(e api.Event) api.LogPart {
	if e.Part != nil {
		return *e.Part
	}
	if e.Kind != api.EventKindSystem {
		return ofKind[e.Kind]
	}
	kind, name := model.Str(e.Event), model.Str(e.Name)
	first, _, _ := strings.Cut(kind, "-")
	switch {
	case kind == "": // what guests did, in earlier versions
		if strings.HasPrefix(model.Str(e.Text), "The guest device") {
			return api.LogPartGuests
		}
	case first == "service":
		if p, ok := PartOfUnit(name); ok {
			return p
		}
	case first == "module" && ofModule[name] != "":
		return ofModule[name]
	case kind == "attack" && strings.Contains(model.Str(e.Text), "to the decoy"):
		return api.LogPartDecoy
	}
	for _, k := range []string{kind, first} {
		if p, ok := ofEvent[k]; ok {
			return p
		}
	}
	return api.LogPartFirewall
}

// Did is the entry for something that somebody did.
func Did(a api.AuditEntry) api.Event {
	text := a.Action
	if d := model.Str(a.Detail); d != "" {
		text += ": " + d
	}
	level := api.EventLevelInfo
	if !a.Ok {
		text, level = text+" (refused)", api.EventLevelWarning
	}
	return api.Event{Time: a.Time, Kind: api.EventKindService, Part: model.Ptr(api.LogPartChanges), Level: &level, Name: optional(a.User), User: optional(a.User), Source: a.Address, Text: &text}
}
