package server

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/links"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/review"
)

func readWord(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if f := strings.Fields(string(b)); len(f) > 0 {
		return f[0]
	}
	return ""
}

func readInt(path string) int64 {
	n, _ := strconv.ParseInt(readWord(path), 10, 64)
	return n
}

func memory() (total, used int64) {
	b, _ := os.ReadFile("/proc/meminfo")
	v := map[string]int64{}
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); len(f) >= 2 {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			v[f[0]] = n * 1024
		}
	}
	return v["MemTotal:"], v["MemTotal:"] - v["MemAvailable:"]
}

func (s *Server) GetStatus(context.Context, api.GetStatusRequestObject) (api.GetStatusResponseObject, error) {
	_, v := s.engine.Running()
	host, _ := os.Hostname()
	up, _ := strconv.ParseFloat(readWord("/proc/uptime"), 64)
	load, _ := strconv.ParseFloat(readWord("/proc/loadavg"), 64)
	total, used := memory()
	out := api.GetStatus200JSONResponse{
		Hostname: host, SoftwareVersion: s.version, Architecture: runtime.GOARCH,
		UptimeSeconds: int64(up), CpuCount: runtime.NumCPU(), Load: load,
		MemoryTotal: total, MemoryUsed: used,
		Connections:    int(readInt("/proc/sys/net/netfilter/nf_conntrack_count")),
		ConnectionsMax: int(readInt("/proc/sys/net/netfilter/nf_conntrack_max")),
		Version:        v,
	}
	if f := s.engine.Fault(); f != "" {
		out.Fault = &f
	}
	if n := s.engine.Notice(); n != "" {
		out.Notice = &n
	}
	return out, nil
}

func (s *Server) GetInterfaceStatus(ctx context.Context, _ api.GetInterfaceStatusRequestObject) (api.GetInterfaceStatusResponseObject, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := api.GetInterfaceStatus200JSONResponse{}
	problems := links.Problems(ctx, s.engine.Here(), links.Now())
	if s.CarrierProblems != nil {
		maps.Copy(problems, s.CarrierProblems())
	}
	maps.Copy(problems, wifiProblems(s.engine.Here()))
	cards := map[string]api.HardwarePort{}
	if s.Hardware != nil {
		for _, p := range s.Hardware.Last().Ports {
			cards[p.Name] = p
		}
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || model.KernelDevice(i.Name) {
			continue
		}
		sys := filepath.Join("/sys/class/net", i.Name)
		st := api.InterfaceStatus{
			Name: i.Name, Mac: i.HardwareAddr.String(), Up: i.Flags&net.FlagRunning != 0, Kind: cards[i.Name].Kind, Card: cards[i.Name].Card, Addresses: []string{},
			RxBytes: readInt(sys + "/statistics/rx_bytes"), TxBytes: readInt(sys + "/statistics/tx_bytes"),
		}
		if n := readInt(sys + "/speed"); n > 0 {
			st.SpeedMbps = model.Ptr(int(n))
		}
		if as, err := i.Addrs(); err == nil {
			for _, a := range as {
				st.Addresses = append(st.Addresses, a.String())
			}
		}
		if p := problems[i.Name]; p != "" {
			st.Problem = &p
			delete(problems, i.Name)
		}
		out = append(out, st)
	}
	// A connection that does not come up can have no interface in Linux.
	for name, p := range problems {
		out = append(out, api.InterfaceStatus{Name: name, Addresses: []string{}, Problem: &p})
	}
	slices.SortFunc(out, func(a, b api.InterfaceStatus) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (s *Server) GetPolicyStatus(ctx context.Context, _ api.GetPolicyStatusRequestObject) (api.GetPolicyStatusResponseObject, error) {
	matches, err := s.counters(ctx)
	if err != nil {
		return nil, fail(http.StatusServiceUnavailable, "The firewall rules are not loaded")
	}
	c, _ := s.engine.Running()
	out := policyStatus(c, func(name string) (int64, bool) {
		n, ok := matches[review.CounterPrefix+name]
		if s.Decryption != nil {
			n += s.Decryption.Matches(name)
		}
		return n, ok
	})
	return api.GetPolicyStatus200JSONResponse(s.withUse(out)), nil
}

// policyStatus lists the policies of c, as people entered them, with what the
// counters say. The policies of a rule set follow the one that applies it.
func policyStatus(c model.Config, count func(name string) (int64, bool)) []api.PolicyStatus {
	out := []api.PolicyStatus{}
	effective := model.Effective(c)
	for _, p := range c.Policies {
		if p.Action != api.PolicyActionApply {
			if n, ok := count(p.Name); ok {
				out = append(out, api.PolicyStatus{Name: p.Name, Matches: n})
			}
			continue
		}
		var all int64
		at := len(out)
		seen := map[string]bool{}
		for _, r := range effective.Policies {
			if strings.HasPrefix(r.Name, p.Name+".") && !seen[r.Name] {
				seen[r.Name] = true
				if n, ok := count(r.Name); ok {
					out = append(out, api.PolicyStatus{Name: r.Name, Matches: n})
					all += n
				}
			}
		}
		out = slices.Insert(out, at, api.PolicyStatus{Name: p.Name, Matches: all})
	}
	return out
}

func (s *Server) GetLeases(context.Context, api.GetLeasesRequestObject) (api.GetLeasesResponseObject, error) {
	l, err := leases()
	return api.GetLeases200JSONResponse(l), err
}

func (s *Server) ClearConnections(ctx context.Context, _ api.ClearConnectionsRequestObject) (api.ClearConnectionsResponseObject, error) {
	if b, err := exec.CommandContext(ctx, "conntrack", "-F").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("clearing connections: %w: %s", err, strings.TrimSpace(string(b)))
	}
	return api.ClearConnections204Response{}, nil
}
