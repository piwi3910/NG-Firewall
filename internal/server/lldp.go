package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os/exec"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/spanning"
)

// lldpKinds are the capabilities of IEEE 802.1AB in the order of their bits.
var lldpKinds = []string{"other", "repeater", "bridge", "access point", "router", "telephone", "cable modem", "station", "bridge", "bridge", "repeater"}

// GetLinkNeighbors asks systemd-networkd, which speaks LLDP on the ports.
func (s *Server) GetLinkNeighbors(ctx context.Context, _ api.GetLinkNeighborsRequestObject) (api.GetLinkNeighborsResponseObject, error) {
	c := s.engine.Effective()
	if !model.UsesLldp(c) {
		return api.GetLinkNeighbors200JSONResponse{}, nil
	}
	b, err := exec.CommandContext(ctx, "networkctl", "lldp", "--json=short").Output()
	if err != nil {
		var e *exec.ExitError
		if errors.As(err, &e) {
			err = errors.New(strings.TrimSpace(string(e.Stderr)))
		}
		slog.Warn("cannot ask for the devices at the ports", "error", err)
		return nil, fail(http.StatusServiceUnavailable, "The network service does not answer")
	}
	l, err := linkNeighbors(b)
	return api.GetLinkNeighbors200JSONResponse(l), err
}

// GetSpanningTree tells how the bridges are free of loops.
func (s *Server) GetSpanningTree(context.Context, api.GetSpanningTreeRequestObject) (api.GetSpanningTreeResponseObject, error) {
	return api.GetSpanningTree200JSONResponse(spanning.Status()), nil
}

func linkNeighbors(b []byte) ([]api.LinkNeighbor, error) {
	var doc struct {
		Neighbors []struct {
			InterfaceName string
			Neighbors     []struct {
				ChassisID, PortID, PortDescription, SystemName, SystemDescription *string
				EnabledCapabilities                                               int
			}
		}
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	out := []api.LinkNeighbor{}
	for _, i := range doc.Neighbors {
		for _, n := range i.Neighbors {
			x := api.LinkNeighbor{Interface: i.InterfaceName, System: n.SystemName, SystemDescription: n.SystemDescription,
				Port: n.PortID, PortDescription: n.PortDescription, Address: n.ChassisID}
			var kinds []string
			for bit, k := range lldpKinds {
				if n.EnabledCapabilities&(1<<bit) != 0 {
					kinds = append(kinds, k)
				}
			}
			if len(kinds) > 0 {
				x.Kinds = &kinds
			}
			out = append(out, x)
		}
	}
	return out, nil
}
