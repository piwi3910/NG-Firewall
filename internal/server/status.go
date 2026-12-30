package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/render"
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

func (s *Server) GetInterfaceStatus(context.Context, api.GetInterfaceStatusRequestObject) (api.GetInterfaceStatusResponseObject, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := api.GetInterfaceStatus200JSONResponse{}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		sys := filepath.Join("/sys/class/net", i.Name)
		st := api.InterfaceStatus{
			Name: i.Name, Mac: i.HardwareAddr.String(), Up: i.Flags&net.FlagRunning != 0, Addresses: []string{},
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
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b api.InterfaceStatus) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (s *Server) GetPolicyStatus(ctx context.Context, _ api.GetPolicyStatusRequestObject) (api.GetPolicyStatusResponseObject, error) {
	args := append([]string{"-j", "list", "counters", "table"}, strings.Fields(render.Table)...)
	b, err := exec.CommandContext(ctx, "nft", args...).Output()
	if err != nil {
		return nil, fail(http.StatusServiceUnavailable, "The firewall rules are not loaded")
	}
	matches, err := counters(b)
	if err != nil {
		return nil, err
	}
	c, _ := s.engine.Running()
	out := api.GetPolicyStatus200JSONResponse{}
	for _, p := range c.Policies {
		out = append(out, api.PolicyStatus{Name: p.Name, Matches: matches["policy_"+p.Name]})
	}
	return out, nil
}

func counters(b []byte) (map[string]int64, error) {
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string
				Packets int64
			}
		}
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("reading counters: %w", err)
	}
	out := map[string]int64{}
	for _, e := range doc.Nftables {
		if e.Counter != nil {
			out[e.Counter.Name] = e.Counter.Packets
		}
	}
	return out, nil
}

func (s *Server) GetLeases(context.Context, api.GetLeasesRequestObject) (api.GetLeasesResponseObject, error) {
	out := api.GetLeases200JSONResponse{}
	f, err := os.Open(render.LeaseFile)
	if err != nil {
		return out, nil // no lease was given yet
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		w := strings.Fields(sc.Text())
		if len(w) < 4 {
			continue
		}
		exp, err := strconv.ParseInt(w[0], 10, 64)
		if err != nil || net.ParseIP(w[2]).To4() == nil {
			continue
		}
		l := api.Lease{Address: w[2], Mac: w[1], Expires: time.Unix(exp, 0)}
		if w[3] != "*" {
			l.Hostname = &w[3]
		}
		out = append(out, l)
	}
	return out, sc.Err()
}

func (s *Server) ClearConnections(ctx context.Context, _ api.ClearConnectionsRequestObject) (api.ClearConnectionsResponseObject, error) {
	if b, err := exec.CommandContext(ctx, "conntrack", "-F").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("clearing connections: %w: %s", err, strings.TrimSpace(string(b)))
	}
	return api.ClearConnections204Response{}, nil
}
