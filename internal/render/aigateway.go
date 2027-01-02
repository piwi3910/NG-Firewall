package render

import (
	"fmt"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// The AI gateway is Fast LLM Proxy in a container, which only this machine can
// reach, and a small program in front of it that devices reach. The program
// knows who is behind an address from the control service.
const (
	AiGatewayProxy = 5304
	AiGatewayAdmin = 5305
	// AiGatewayDir has the state of the gateway: how much was used, and the
	// secrets that its parts know each other by.
	AiGatewayDir     = "/var/lib/kvguard-ai"
	AiGatewaySecrets = AiGatewayDir + "/secrets.json"
	AiGatewayFile    = GeneratedDir + "/ai-gateway.env"
	AiGatewayUnit    = "kvguard-ai-gateway.service"
	AiGatewaySocket  = "/run/kvguard-ai-gateway/control.sock"
	// AiGatewayTaken is where the proxy that opens connections brings requests
	// that were on their way to a service.
	AiGatewayTaken = "/run/kvguard-ai-gateway/taken.sock"
)

func init() {
	features = append(features, aiGateway)
	inputRules = append(inputRules, aiGatewayInput)
}

func aiGateway(r *Rendered, c model.Config, _ objects.Contents) {
	g, on := model.AiGateway(c)
	if !on {
		return
	}
	r.Files[AiGatewayFile] = File{Content: fmt.Sprintf("%sLISTEN=:%d\nUPSTREAM=http://127.0.0.1:%d\n", header, *g.Port, AiGatewayProxy), Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: AiGatewayUnit, Files: []string{AiGatewayFile}})
}

func aiGatewayInput(c model.Config) []string {
	g, on := model.AiGateway(c)
	if !on {
		return nil
	}
	var out []string
	for _, z := range c.Zones {
		for _, n := range model.List(g.From) {
			if n == z.Name && len(z.Interfaces) > 0 {
				out = append(out, fmt.Sprintf("iifname %s tcp dport %d accept", strings.TrimSpace(quoted(z.Interfaces)), *g.Port))
			}
		}
	}
	return out
}
