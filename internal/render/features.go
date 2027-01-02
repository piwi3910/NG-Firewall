package render

import (
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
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
	vpn, tunnels, openvpn, vrfs, evpn, frr,
	ips,
	dnsFilter,
	identify,
	antivirus,
	platform,
	bluetooth,
	graphics,
	cluster,
	spanningTree,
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
	tftpRules,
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
	webRedirect,
}

// objectUsers list the address objects that these rules refer to.
var objectUsers = []func(c model.Config) []string{policyRouteObjects, threatObjects, evpnObjects}
