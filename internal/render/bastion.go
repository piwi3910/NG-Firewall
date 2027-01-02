package render

import (
	"fmt"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// The SSH bastion asks the control service for everything except its port, so
// that a change of the servers does not end the sessions.
const (
	BastionFile = GeneratedDir + "/bastion.env"
	BastionUnit = "kvguard-bastion.service"
)

func init() {
	features = append(features, bastion)
	inputRules = append(inputRules, bastionInput)
	objectUsers = append(objectUsers, func(c model.Config) []string {
		if b, on := model.Bastion(c); on {
			return model.List(b.Sources)
		}
		return nil
	})
}

func bastion(r *Rendered, c model.Config, _ objects.Contents) {
	b, on := model.Bastion(c)
	if !on {
		return
	}
	r.Files[BastionFile] = File{Content: fmt.Sprintf("%sLISTEN=:%d\n", header, *b.Port), Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: BastionUnit, Files: []string{BastionFile}})
}

func bastionInput(c model.Config) []string {
	b, on := model.Bastion(c)
	var ports []string
	for _, z := range c.Zones {
		for _, n := range model.List(b.From) {
			if n == z.Name {
				ports = append(ports, z.Interfaces...)
			}
		}
	}
	if !on || len(ports) == 0 {
		return nil
	}
	n := &nft{c: c}
	service := fmt.Sprintf("tcp dport %d accept", *b.Port)
	var out []string
	for _, l := range n.match(b.Sources, nil, nil, service) {
		out = append(out, "iifname "+quoted(ports)+" "+strings.TrimSpace(l))
	}
	return out
}
