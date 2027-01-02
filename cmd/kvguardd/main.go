// Command kvguardd is the control service of Kuvryn Guard. It owns the
// configuration, applies it, and answers the API.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/accelerate"
	"github.com/azrtydxb/Kuvryn-Guard/internal/aigateway"
	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/assistant"
	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion/broker"
	"github.com/azrtydxb/Kuvryn-Guard/internal/behaviour"
	"github.com/azrtydxb/Kuvryn-Guard/internal/carrier"
	"github.com/azrtydxb/Kuvryn-Guard/internal/catalog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/central"
	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/changelog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/classify"
	"github.com/azrtydxb/Kuvryn-Guard/internal/clock"
	"github.com/azrtydxb/Kuvryn-Guard/internal/cluster"
	"github.com/azrtydxb/Kuvryn-Guard/internal/console"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decoy"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/dnsfilter"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/forward"
	"github.com/azrtydxb/Kuvryn-Guard/internal/guests"
	"github.com/azrtydxb/Kuvryn-Guard/internal/hardware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/history"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/incident"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ips"
	"github.com/azrtydxb/Kuvryn-Guard/internal/kube"
	"github.com/azrtydxb/Kuvryn-Guard/internal/linetest"
	"github.com/azrtydxb/Kuvryn-Guard/internal/malware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/mobile"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/monitor"
	"github.com/azrtydxb/Kuvryn-Guard/internal/offsite"
	"github.com/azrtydxb/Kuvryn-Guard/internal/openvpn"
	"github.com/azrtydxb/Kuvryn-Guard/internal/platform"
	portal "github.com/azrtydxb/Kuvryn-Guard/internal/portal/broker"
	"github.com/azrtydxb/Kuvryn-Guard/internal/quarantine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/radius"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/review"
	"github.com/azrtydxb/Kuvryn-Guard/internal/sdwan"
	"github.com/azrtydxb/Kuvryn-Guard/internal/server"
	"github.com/azrtydxb/Kuvryn-Guard/internal/servicelog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
	"github.com/azrtydxb/Kuvryn-Guard/internal/strong"
	"github.com/azrtydxb/Kuvryn-Guard/internal/system"
	"github.com/azrtydxb/Kuvryn-Guard/internal/telemetry"
	"github.com/azrtydxb/Kuvryn-Guard/internal/threats"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
	"github.com/azrtydxb/Kuvryn-Guard/internal/update"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ups"
	"github.com/azrtydxb/Kuvryn-Guard/internal/visitors"
	"github.com/azrtydxb/Kuvryn-Guard/internal/vpn"
	"github.com/azrtydxb/Kuvryn-Guard/internal/watchdog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/webfirewall"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
	"github.com/azrtydxb/Kuvryn-Guard/internal/wifi"
)

var version = "development"

// logStart writes once after each start of the machine that it started.
func logStart(seen string, log func(events.Event)) {
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return
	}
	if last, _ := os.ReadFile(seen); bytes.Equal(last, id) {
		return
	}
	if err := os.WriteFile(seen, id, 0o600); err != nil {
		slog.Error("remembering this start", "error", err)
	}
	log(events.Event{Time: time.Now(), Name: "started", Text: "The firewall started with version " + version})
}

func main() {
	stateDir := flag.String("state", "/var/lib/kvguard", "directory for configuration and users")
	runDir := flag.String("run", "/run/kvguard", "directory for the local socket")
	logDir := flag.String("log", "/var/log/kvguard", "directory for the log of traffic decisions")
	listen := flag.String("listen", "", "address of the web interface and API, instead of the port in the configuration")
	web := flag.String("web", "/usr/share/kvguard/web", "directory of the web interface")
	news := flag.String("changelog", changelog.File, "file that says what is new in each version")
	root := flag.String("root", "", "write generated files below this directory instead of the system")
	services := flag.Bool("services", true, "manage network interfaces and services")
	fastPath := flag.Bool("fast-path", true, "use the kernel flow table for allowed connections")
	failover := flag.Bool("cluster", false, "run the failover service of a cluster instead")
	tunnels := flag.Bool("tunnels", false, "with -services=false, manage VPN tunnels all the same")
	lists := flag.String("websites", websites.Source, "address of the lists of websites, with %s for the category")
	rulesOnly := flag.Bool("rules-only", false, "load the firewall rules and exit")
	check := flag.Bool("check", false, "say whether this version understands the configuration, and exit")
	ports := flag.String("ports", "", "comma-separated network ports for the first configuration, instead of all")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *failover {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		a := cluster.Agent{Plan: *root + render.ClusterFile, Key: cluster.KeyFile(*stateDir), Run: *runDir}
		if err := a.Loop(ctx); err != nil {
			slog.Error("stopped", "error", err)
			os.Exit(1)
		}
		return
	}
	if *check {
		if err := engine.CheckFile(*stateDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	first := func() model.Config {
		p := engine.Ports()
		if *ports != "" {
			p = strings.Split(*ports, ",")
		}
		c := engine.FirstConfig(p)
		if *services && *root == "" {
			c.System.Keyboard = system.Keyboard()
		}
		return c
	}
	err := run(options{*stateDir, *runDir, *logDir, *listen, *web, *lists, *news, *rulesOnly}, &system.System{Root: *root, Services: *services, NoFastPath: !*fastPath, Tunnels: *tunnels}, first)
	if err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

type options struct {
	state, run, log, listen, web, lists, news string
	rulesOnly                                 bool
}

func run(o options, sys *system.System, first func() model.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	certDir := filepath.Join(o.state, "certificates")
	sys.Certificates = certDir
	decryption := decrypt.NewManager(filepath.Join(o.state, "decryption"), sys.Root+render.DecryptSocket)
	door := server.NewDoor(o.listen)
	var e *engine.Engine
	proofs := &certs.TLSChallenge{Address: fmt.Sprintf(":%d", model.TLSChallengePort)}
	certificates := certs.New(certDir, certs.ACME{Dir: certDir, TLS: proofs, DNSProof: sys.Root + "/usr/lib/kvguard/kvguard-dnsproof"}, func() {
		// Some services have a copy of their certificate.
		go func() {
			if model.CopiesCertificates(e.View()) {
				e.Reapply(ctx)
			}
		}()
		if err := sys.ReloadProxy(ctx); err != nil {
			slog.Error("the proxy did not load the new certificate", "error", err)
		}
		decryption.Certificates()
	})
	decryption.Own = certificates.All
	mon := monitor.New(sys.Services)
	mon.Load(filepath.Join(o.state, "switched.json"))
	dog := watchdog.New(o.state, sys.Root+render.WatchdogRun)
	wan := sdwan.New(sys.Services || sys.Tunnels)
	fast := accelerate.NewManager(sys.Root + render.AccelerateSocket)
	proxy := forward.NewManager(sys.Root + render.ForwardSocket)
	wan.Accelerated, wan.Moved = fast.Ready, fast.Moved
	cen := central.New(o.state, version)
	clu := cluster.New(o.state, o.run, version, certDir)
	ssh := broker.New(o.state, o.run, sys.Root+"/var/lib/kvguard-bastion")
	mods := platform.New(sys.Services)
	disks := storage.NewClient(sys.Root + storage.Socket)
	mods.Stored = disks.States
	signatures := ips.New(sys.Root+render.IpsRulesDir, sys.Root+render.IpsRunDir)
	signatures.Cache = func(mode string) string { return sys.Root + render.IpsCacheDir(mode) }
	scanner := malware.NewEngine(sys.Root + render.AntivirusSocket)
	mods.Ready["antivirus"] = scanner.Ready
	mods.Ready["ips"] = signatures.Ready
	tele := telemetry.New()
	tele.Version = version
	web := webfirewall.NewManager(sys.Root + render.WebFirewallSocket)
	filter := dnsfilter.New(sys.Root + render.DnsFilterDir)
	filter.Nft, filter.Placed = system.Nft, mods.Again
	filter.Reread = func(ctx context.Context) error {
		if !sys.Services {
			return nil
		}
		return exec.CommandContext(ctx, "systemctl", "kill", "--signal=HUP", "--kill-whom=main", "kvguard-dnsmasq.service").Run()
	}
	mods.Ready["dns-filter"] = filter.Ready
	ai := aigateway.New(sys.Root+render.AiGatewayDir, sys.Root+render.AiGatewaySocket)
	ai.Placed = mods.Again
	mods.Ready["ai-gateway"] = ai.Ready
	helper := assistant.New(o.state)
	guest := guests.New(o.state)
	guest.Nft, guest.Cut = system.Nft, diag.Cut
	visit := visitors.New(filepath.Join(o.state, filepath.Base(render.VisitorFile)), render.ProxySocket)
	isolated := quarantine.New(o.state)
	isolated.Nft, isolated.Cut = system.Nft, diag.Cut
	filter.Report = isolated.Asked
	trap := decoy.New(isolated.Caught)
	trap.Keep(o.state)
	names := &classify.Names{}
	sites := websites.New(sys.Root+websites.Dir, o.lists)
	updates := update.NewManager(sys.Services)
	services := kube.New(filepath.Join(o.state, cluster.KubernetesFile))
	shell := console.New(sys.Root, o.run, sys.Services)
	words := server.NewKeywords()
	usage := review.OpenUsage(filepath.Join(o.state, "policy-usage.json"))
	if !o.rulesOnly {
		sys.Restarting = server.CountUntilRestart(usage)
	}
	var err error
	access := portal.New(o.run, visit, ssh)
	e, err = engine.Open(o.state, sys, first, usage, mon, dog, wan, certificates, mods, signatures, ssh, decryption, web, filter, ai, names, sites, cen, clu, tele, helper, updates, guest, visit, access, isolated, trap, fast, proxy, shell, words, services, door)
	if err != nil {
		return err
	}
	services.Refill, services.View = e.Refill, e.View
	e.OnRename(services.Rename)
	ai.People = aigateway.Look(e.Identities().All, e.Objects().Resolve)
	if err := os.MkdirAll(o.run, 0o755); err != nil {
		return err
	}
	e.Identities().Keep(filepath.Join(o.run, "identities.json"))
	cen.Attach(e)
	e.Images, cen.Images = guest, guest
	clu.Attach(e)
	clu.Central, clu.Certificates, clu.Monitors, clu.Guests, clu.Quarantine, clu.Honeypot = cen, certificates, mon, guest, isolated, trap
	mon.Active, wan.Leads, fast.Leads = clu.Active, clu.Leads, clu.Leads
	again := func(unit string) {
		if !sys.Services {
			return
		}
		if err := exec.CommandContext(ctx, "systemctl", "try-restart", unit).Run(); err != nil {
			slog.Error("a service did not start again with the keys of the other member", "unit", unit, "error", err)
		}
	}
	clu.Taken = map[string]func(){
		cluster.BastionFile: func() {
			if ssh.Reload() {
				again(render.BastionUnit)
			}
		},
		cluster.KubernetesFile: services.Reload,
		cluster.DecryptFile:    func() { again(render.DecryptUnit) },
	}
	cen.Active, cen.Replicate, certificates.Active = clu.Leads, clu.Replicate, clu.Leads
	if o.rulesOnly {
		return e.Rules(ctx)
	}
	webFS := os.DirFS(o.web)
	if _, err := fs.Stat(webFS, "index.html"); err != nil {
		slog.Warn("web interface is not installed", "directory", o.web)
		webFS = nil
	}
	s, err := server.New(e, certificates, filepath.Join(o.state, "users.json"), version, webFS)
	if err != nil {
		return err
	}
	s.Dir, s.Changelog, s.Modules = o.state, o.news, filepath.Join(filepath.Dir(o.news), "modules")
	s.BootFiles = sys.Root + render.TftpDir
	s.Auth().Keep(filepath.Join(o.run, "sessions.json"))
	visit.Keep(filepath.Join(o.run, "visitors.json"))
	s.Central, s.Cluster = cen, clu
	cen.API, cen.Uses = s.CentralHandler(), s.AddressUses
	ssh.Use(e.Effective, s.Auth(), s.Audit())
	ssh.MayReach = s.MayReach
	decisions, err := traffic.Open(o.log)
	if err != nil {
		// A full or broken disk must not stop the firewall.
		slog.Error("the traffic log is only kept in memory", "error", err)
	}
	defer decisions.Flush()
	s.UseTelemetry(tele)
	tele.Metrics = s.Metrics
	tele.Owner = func(t telemetry.Tuple) telemetry.Owner {
		return telemetry.Owner(decisions.About(traffic.Conn{Protocol: t.Name(), Source: t.Source.String(), Dest: t.Dest.String(), SrcPort: int(t.SourcePort), DstPort: int(t.DestPort)}))
	}
	s.Kube = services
	s.Hardware = hardware.New(sys.Services)
	mods.Devices(s.Hardware.HostDevices)
	e.Lacks = func(c model.Config) []api.Problem {
		// Without services, ports need not be real. The cards that are there still count.
		return append(s.Hardware.Lacks(c), wifi.Lacks(c, sys.Services)...)
	}
	s.Past = server.NewPast(history.Open(o.log))
	defer s.Past.Save()
	s.Usage = usage
	defer usage.Save()
	s.Reports = server.NewReports(filepath.Join(o.log, "reports"), filepath.Join(o.state, "report-sent"))
	defer s.Reports.Save()
	habits := behaviour.New(o.state)
	habits.Tell = isolated.Unusual
	defer habits.Save()
	s.Reports.Behaviour, clu.Behaviour, clu.Usage = habits, habits, usage
	tele.Report, decisions.Describe, decisions.Refused = s.Reports.Flow, s.Reports.Describe, s.Reports.Event
	if sys.Services || sys.Tunnels {
		s.UseCut()
	}
	decisions.OnAdd = func(e api.Event) {
		tele.Event(e)
		s.Past.Seen(e)
		isolated.Event(e)
		s.Alerts().Seen(e)
		if e.Kind != api.EventKindConnection {
			s.Reports.Event(e)
		}
	}
	s.Alerts().Device = s.DeviceName
	s.Offsite = offsite.New(filepath.Join(o.state, "backups.json"), e)
	s.Offsite.Leads = clu.Leads
	s.Storage = disks
	s.Workloads = mods.UseBackups(filepath.Join(o.state, "workload-backups.json"), s.Offsite)
	s.Lines = linetest.New(filepath.Join(o.state, "lines.json"), e.Effective)
	for _, f := range []func([]model.Renamed){s.Offsite.Renamed, s.Lines.Renamed, ssh.Renamed, s.RenamedDesks, s.Controllers.Renamed} {
		e.OnRename(f)
	}
	e.OnMove(mods.Renamed)
	mods.Gone = s.Discovery.Gone
	mods.Log = func(kind, name, text string) {
		decisions.System(events.Event{Time: time.Now(), Kind: kind, Name: name, Text: text})
	}
	s.Lines.Active = clu.Active
	decisions.App = names.Name
	s.Websites = sites
	decisions.Website = func(policy, host string) (string, string) {
		for _, p := range e.Effective().Policies {
			if p.Name == policy {
				return model.Str(p.WebFilter), sites.Why(model.Str(p.WebFilter), host)
			}
		}
		return "", ""
	}
	decisions.Keyword, s.Keywords = words.Of, words
	s.Mobile, s.Ups, s.Clock = mobile.New(mon.Down), ups.New(sys.Services), clock.New(sys.Services)
	s.Mobile.Active = clu.Active
	mon.Power, mon.Redial, mon.Change, mon.Device = s.Ups.Power, s.Mobile.Redial, s.Turned, s.Controllers.Act
	s.Monitors, s.Sdwan, s.Platform, s.Ips, s.Traffic, s.Bastion, s.Decryption, s.WebFirewall = mon, wan, mods, signatures, decisions, ssh, decryption, web
	s.Radius = radius.New(filepath.Join(o.state, "radius.json"), sys.Root+render.RadiusEvents)
	s.UseFilter(filter)
	s.AiGateway, s.Watchdog = ai, dog
	s.UseGuests(guest)
	s.UseProxy(proxy)
	s.UseVisitors(visit)
	access.Contents = e.Contents
	s.UsePortal(access)
	s.UseQuarantine(isolated)
	s.UseHoneypot(trap)
	trap.Note = func(name, text string) {
		decisions.System(events.Event{Time: time.Now(), Kind: "honeypot", Name: name, Text: text})
	}
	isolated.Leads = clu.Leads
	isolated.Note = func(kind, name, text string) {
		decisions.System(events.Event{Time: time.Now(), Kind: kind, Name: name, Text: text})
	}
	guest.Log = func(name, text string) {
		decisions.System(events.Event{Time: time.Now(), Kind: "guest", Name: name, Text: text})
	}
	signatures.Behind = e.Objects().Behind
	s.Threats = threats.New(filepath.Join(o.state, "threats.json"), e.Objects())
	defer s.Threats.Save()
	decisions.Threat = s.Threats.Seen
	s.Scanner, decisions.Malware = scanner, malware.Alert()
	helper.Attach(e)
	s.UseAssistant(helper)
	s.Updates, s.Acceleration = updates, fast
	s.UseIncidents(incident.New(o.state))
	defer s.Incidents.Save()
	s.Catalog = catalog.Open(filepath.Join(o.state, "catalogue.json"))
	s.Helm = sys.Root + "/usr/lib/kvguard/kvguard-helm"
	updates.Containers = s.ContainerUpdates
	clu.Trial = updates.Trial
	updates.Unconfirmed = func() bool {
		_, now := e.Running()
		return now.ConfirmBy != nil
	}
	updates.MayRestart = func(v string) bool {
		_, now := e.Running()
		return now.ConfirmBy == nil && clu.MayRestart(v) // a restart undoes a commit that nobody confirmed
	}
	if sys.Services {
		s.Power = server.Systemctl
	}
	carriers := carrier.New(func() model.Config { c, _ := e.Running(); return model.Effective(c) }, sys.Services, filepath.Join(o.run, "map-t.conf"))
	s.CarrierProblems = carriers.Problems
	var own atomic.Pointer[tls.Certificate]
	cert, err := certificate(o.state)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	own.Store(&cert)
	clu.NewWebCertificate = func() {
		c, err := certificate(o.state)
		if err != nil {
			slog.Error("the certificate of the other member is not usable", "error", err)
			return
		}
		own.Store(&c)
	}
	if sys.Services {
		clu.Restart = sys.RestartNames
	}
	path := filepath.Join(o.run, "api.sock")
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	old := syscall.Umask(0o177)
	socket, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return err
	}
	if err := door.Open(model.WebPort(e.View())); err != nil {
		return err
	}
	defer door.Close()
	conf := strong.Server(&tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := certificates.Web(); c != nil {
				return c, nil
			}
			return own.Load(), nil
		},
		GetConfigForClient: proofs.Config,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	var redirect net.Listener
	if o.listen == "" {
		if l, err := net.Listen("tcp", fmt.Sprintf(":%d", model.WebRedirectPort)); err != nil {
			slog.Error("port 443 does not redirect to the web interface", "error", err)
		} else {
			redirect = tls.NewListener(l, conf)
		}
	}
	said := servicelog.New(decisions, s.Audit())
	said.Clean, said.Tell = helper.Cleaner, func(e api.Event) {
		s.Alerts().Seen(e)
		s.Incidents.Log(e)
	}
	s.VPN.Tell = said.VPN
	if sys.Services {
		go said.Run(ctx)
	} else {
		said.Start(nil)
	}
	events.Subscribe(decisions.System)
	// Monitors only publish an event when an action says so.
	mon.Tell = func(kind, name, text string) {
		s.Incidents.Event(events.Event{Time: time.Now(), Kind: kind, Name: name, Text: text})
	}
	events.Subscribe(func(e events.Event) {
		if !strings.HasPrefix(e.Kind, "monitor-") {
			s.Incidents.Event(e)
		}
	})
	logStart(filepath.Join(o.state, "boot-id"), decisions.System)
	if err := shell.Serve(ctx, s.Auth(), s.Handler(false)); err != nil {
		slog.Error("users cannot sign in on the console and with SSH", "error", err)
	}
	go decisions.Policies(ctx, render.LogGroup)
	for _, mode := range model.AllIpsModes {
		if err := decisions.Alerts(ctx, filepath.Join(sys.Root+render.IpsRunDir, string(mode)+".events")); err != nil {
			slog.Error("alerts cannot be received", "error", err)
		}
	}
	s.VPN.Vici = sys.Root + "/run/charon.vici"
	s.VPN.Zerotier, s.VPN.ZerotierURL = sys.Root+"/var/lib/kvguard/zerotier", fmt.Sprintf("http://127.0.0.1:%d", model.ZerotierPort)
	s.VPN.Pangolin = sys.Root + render.PangolinHealth
	s.VPN.Tailscale = sys.Root + "/run/kvguard-tailscale/tailscaled.sock"
	tunnels := openvpn.New(filepath.Join(o.state, "openvpn.json"), s.Auth(), e.Here, func(name string) string { return sys.Root + render.OpenvpnControl(name) })
	tunnels.Tell = said.VPN
	s.VPN.Openvpn = tunnels.Status
	// Applying starts units that wait for this service, so it must count as
	// started first. kvguard-rules has loaded the rules long before.
	store.Notify("READY=1")
	e.Start(ctx)
	go cen.Run(ctx)
	go clu.Run(ctx)
	s.FastPath = !sys.NoFastPath
	go background(ctx, e, s, sys.Services, o.state, o.run)
	go s.Hardware.Run(ctx)
	go s.Incidents.Run(ctx.Done())
	go s.Measure(ctx)
	go s.WatchUse(ctx)
	go s.RunReports(ctx, sys.Root+render.AppsSocket, sys.Root+render.ProxySocket)
	discovered := make(chan struct{})
	go func() { s.Discovery.Run(ctx, e.Here); close(discovered) }()
	defer func() { stop(); <-discovered }() // it saves what it found
	s.Controllers.Active = clu.Leads
	s.Controllers.Quarantined = func() (out []string) {
		c, _ := s.Controllers.Running()
		q, _ := model.Quarantine(c)
		for _, d := range isolated.Status().Devices {
			at := d.Action == api.QuarantineActionDisconnect || d.Action == api.QuarantineActionIsolate && model.Bool(q.AtSwitch)
			if a := model.Str(d.Mac); a != "" && at {
				out = append(out, a)
			}
		}
		return out
	}
	go s.Controllers.Run(ctx)
	go signatures.Run(ctx)
	go sites.Run(ctx)
	go decryption.Run(ctx, decisions.Decrypted)
	go decryption.ServeTrust(ctx)
	go web.Run(ctx, decisions.Web)
	go mods.Run(ctx)
	go s.Workloads.Run(ctx)
	go filter.Run(ctx)
	go ai.Run(ctx)
	go s.Offsite.Run(ctx)
	go s.Lines.Run(ctx)
	go guest.Run(ctx)
	go visit.Run(ctx)
	go isolated.Run(ctx)
	go trap.Run(ctx)
	go habits.Run(ctx)
	tele.Run(ctx)
	if sys.Services || sys.Tunnels {
		go tunnels.Run(ctx)
		go followTunnels(ctx, e, s.VPN)
		go carriers.Run(ctx)
	}
	go s.Radius.Run(ctx, e.Effective, func(known []identity.Entry) { e.Identities().Set("radius", known) })
	go certificates.Run(ctx)
	go helper.Run(ctx)
	go wan.Run(ctx)
	go fast.Run(ctx)
	go proxy.Run(ctx)
	go mon.Run(ctx, e.Objects(), e.RoutesChanged)
	dog.Run(ctx, watchdog.Do{
		Test: monitor.Test, Monitor: mon.Result, Actions: mon.Act, Switched: func(rule string) bool {
			return mon.SwitchedBy("watchdog", rule) || s.Controllers.SwitchedBy("watchdog", rule)
		},
		Container: mods.State, Module: mods.ModuleState, RestartPod: mods.Restart, RestartModule: mods.RestartModule,
		Interface: func(ctx context.Context, name string) error {
			for _, i := range e.Here().Interfaces {
				if i.Name == name && model.InterfaceOff(e.Here(), name) {
					return fmt.Errorf("%s is turned off", name)
				} else if i.Name == name {
					return sys.RestartInterface(ctx, i, mon.Reconnect)
				}
			}
			return fmt.Errorf("this firewall does not have %s now", name)
		},
		Firewall: func() error {
			if s.Power == nil {
				return errors.New("this firewall does not control the machine it runs on")
			}
			return s.Power("reboot")
		},
		Hold: func() string {
			if s.Updates.Busy() || s.Updates.Trial() {
				return "an update is being installed"
			}
			if _, now := e.Running(); now.ConfirmBy != nil {
				return "a commit waits to be confirmed"
			}
			return ""
		},
		Active: clu.Active,
		Here: func(container string) bool {
			return slices.ContainsFunc(model.Containers(e.Here()), func(x api.Container) bool { return x.Name == container })
		},
	})
	go stayAlive(ctx, e)
	go ssh.Tidy(ctx)
	go updates.Run(ctx)
	issue := func() { loginScreen(ctx, e, s.SetupCode()) }
	if sys.Services {
		s.OnSetup = func() {
			shell.Running(e.View()) // the first administrator is a new user
			issue()
		}
		issue()
		door.Moved(issue)
		go watchPorts(ctx, e, issue)
	} else if c := s.SetupCode(); c != "" {
		fmt.Println("setup code:", c)
	}
	slog.Info("ready", "version", version, "address", door.Addr().String())
	return s.Serve(ctx, socket, tls.NewListener(door, conf), redirect)
}

// stayAlive tells systemd that this service does not hang. Otherwise systemd starts it
// again after WatchdogSec, which is long, because a commit may take minutes.
func stayAlive(ctx context.Context, e *engine.Engine) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		e.Running() // waits while something has the lock
		store.Notify("WATCHDOG=1")
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// followTunnels keeps up with peers whose address changes, and renews the
// certificate of the VPN.
func followTunnels(ctx context.Context, e *engine.Engine, m *vpn.Monitor) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	renewed := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c := e.Effective()
		e.Identities().Set("vpn", m.Users(ctx, c))
		m.Follow(ctx, model.WithOverlay(c))
		if time.Since(renewed) > 24*time.Hour && (slices.ContainsFunc(c.Interfaces, model.ForUsers) || slices.ContainsFunc(c.Interfaces, model.OpenvpnServes) || model.RadiusOn(c)) {
			e.Reapply(ctx)
			renewed = time.Now()
		}
	}
}

// watchPorts loads the configuration again when a network port appears or
// goes, because the fast path is bound to the ports that exist.
func watchPorts(ctx context.Context, e *engine.Engine, issue func()) {
	present := func() []string {
		c := e.Effective()
		return system.Present(render.FastPathPorts(c))
	}
	last := present()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if now := present(); !slices.Equal(now, last) {
			slog.Info("network ports changed", "ports", now)
			e.Reapply(ctx)
			issue()
			last = now
		}
	}
}

// loginScreen shows on the login screen how to reach the web interface.
func loginScreen(ctx context.Context, e *engine.Engine, code string) {
	c := e.Effective()
	var b strings.Builder
	b.WriteString("\nKuvryn Guard\n\nWeb interface:\n")
	for _, i := range render.AccessPorts(c, "https") {
		fmt.Fprintf(&b, "  %s  (%s)\n", model.WebURL(c, `\4{`+i+"}"), i)
	}
	if code != "" {
		fmt.Fprintf(&b, "\nSetup code for the first sign-in: %s\n", code)
	}
	if code != "" {
		b.WriteString("\nSign in here as root and type kvguard for the command line.\n\n")
	} else {
		b.WriteString("\nSign in here as a user of the firewall, such as admin, for the command line.\n\n")
	}
	const dir = "/run/issue.d"
	if err := errors.Join(os.MkdirAll(dir, 0o755), store.Write(dir+"/kvguard.issue", []byte(b.String()), 0o600)); err != nil {
		slog.Warn("cannot update the login screen", "error", err)
		return
	}
	_ = exec.CommandContext(ctx, "agetty", "--reload").Run()
}

// certificate loads the certificate of the web interface, or makes a
// self-signed one on the first start. It also has the old name, because clients
// that were set up for it, such as the operator, check that name.
func certificate(dir string) (tls.Certificate, error) {
	path := filepath.Join(dir, cluster.WebCertificate)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if b, err = certs.SelfSigned("Kuvryn Guard", []string{"kvguard", "kvguard.home.arpa", "ngfw", "ngfw.home.arpa"}); err == nil {
			err = store.Write(path, b, 0o600)
		}
	}
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(b, b)
}
