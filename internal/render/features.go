package render

import (
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
)

// features add their files and units to the result, one function for each.
var features = []func(r *Rendered, c model.Config, contents objects.Contents){
	pppoeNetwork,
	encryptedDNS,
	igmpProxy,
}

// inputRules give nftables rules that let traffic reach a service on the
// firewall itself. They run before the access settings of the zones.
var inputRules = []func(c model.Config) []string{
	prefixRules,
	relayRules,
	multicastRules,
}
