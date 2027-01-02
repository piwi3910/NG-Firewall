package render

import (
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
)

// features add their files and units to the result, one function for each.
var features = []func(r *Rendered, c model.Config, contents objects.Contents){
	pppoeNetwork,
	timeService,
	preciseTime,
	encryptedDNS,
	ownDNS,
	nat64,
	igmpProxy,
	vpn, openvpn, vrfs, evpn, frr,
	ips,
	dnsFilter,
	identify,
	antivirus,
	platform,
	cluster,
	ups,
	modem,
	snmp,
	watchdog,
}

// inputRules give nftables rules that let traffic reach a service on the
// firewall itself. They run before the access settings of the zones.
var inputRules = []func(c model.Config) []string{
	prefixRules,
	relayRules,
	multicastRules,
	vpnInput, tunnelInput, evpnInput, routingInput, overlayInput,
	dnsFilterInput,
	dns64Input,
	clusterInput,
	timeInput,
	ptpInput,
}

// dstnatRules give nftables rules that send traffic to a service on the
// firewall itself. They run after the port forwards.
var dstnatRules = []func(c model.Config) []string{
	dns64Redirect,
	dnsFilterRedirect,
	timeRedirect,
}

// objectUsers list the address objects that these rules refer to.
var objectUsers = []func(c model.Config) []string{policyRouteObjects, threatObjects, evpnObjects}
