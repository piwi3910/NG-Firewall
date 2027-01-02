package server

import (
	"context"
	"net/http"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/wifi"
)

// GetWifiStatus describes the Wi-Fi cards.
func (s *Server) GetWifiStatus(context.Context, api.GetWifiStatusRequestObject) (api.GetWifiStatusResponseObject, error) {
	return api.GetWifiStatus200JSONResponse(wifi.Status(s.engine.Here())), nil
}

// ScanWifi looks for networks in the neighborhood.
func (s *Server) ScanWifi(ctx context.Context, r api.ScanWifiRequestObject) (api.ScanWifiResponseObject, error) {
	found, err := wifi.Scan(ctx, r.Body.Interface)
	if err != nil {
		return nil, fail(http.StatusUnprocessableEntity, "%s", sentence(err.Error()))
	}
	return api.ScanWifi200JSONResponse(found), nil
}

// wifiProblems tells why Wi-Fi interfaces do not work, by name.
func wifiProblems(c model.Config) map[string]string {
	out := map[string]string{}
	for _, i := range c.Interfaces {
		if model.Wifi(i).Role == nil {
			continue
		}
		for _, x := range wifi.Status(c) {
			if x.Problem != nil {
				out[x.Name] = *x.Problem
			}
			if x.Client != nil && x.Client.Problem != nil {
				out[x.Client.Interface] = *x.Client.Problem
			}
		}
		break
	}
	for name := range out {
		// Cards without a driver have no interface to say it at.
		if _, ok := model.FindInterface(c, name); !ok {
			delete(out, name)
		}
	}
	return out
}
