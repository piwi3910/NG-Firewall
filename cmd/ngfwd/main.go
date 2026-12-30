// Command ngfwd is the control service of NG Firewall. It owns the
// configuration, applies it, and answers the API.
package main

import (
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

	"github.com/piwi3910/NG-Firewall/internal/central"
	"github.com/piwi3910/NG-Firewall/internal/certs"
	"github.com/piwi3910/NG-Firewall/internal/cluster"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/monitor"
	"github.com/piwi3910/NG-Firewall/internal/render"
	"github.com/piwi3910/NG-Firewall/internal/server"
	"github.com/piwi3910/NG-Firewall/internal/store"
	"github.com/piwi3910/NG-Firewall/internal/system"
)

var version = "development"

func main() {
	stateDir := flag.String("state", "/var/lib/ngfw", "directory for configuration and users")
	runDir := flag.String("run", "/run/ngfw", "directory for the local socket")
	listen := flag.String("listen", ":443", "address of the web interface and API")
	web := flag.String("web", "/usr/share/ngfw/web", "directory of the web interface")
	root := flag.String("root", "", "write generated files below this directory instead of the system")
	services := flag.Bool("services", true, "manage network interfaces and services")
	fastPath := flag.Bool("fast-path", true, "use the kernel flow table for allowed connections")
	failover := flag.Bool("cluster", false, "run the failover service of a cluster instead")
	rulesOnly := flag.Bool("rules-only", false, "load the firewall rules and exit")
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
	first := func() model.Config {
		p := engine.Ports()
		if *ports != "" {
			p = strings.Split(*ports, ",")
		}
		return engine.FirstConfig(p)
	}
	err := run(options{*stateDir, *runDir, *listen, *web, *rulesOnly}, &system.System{Root: *root, Services: *services, NoFastPath: !*fastPath}, first)
	if err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

type options struct {
	state, run, listen, web string
	rulesOnly               bool
}

func run(o options, sys *system.System, first func() model.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	certDir := filepath.Join(o.state, "certificates")
	sys.Certificates = certDir
	certificates := certs.New(certDir, certs.ACME{Dir: certDir}, func() {
		if err := sys.ReloadProxy(ctx); err != nil {
			slog.Error("the proxy did not load the new certificate", "error", err)
		}
	})
	mon := monitor.New(sys.Services)
	cen := central.New(o.state, version)
	clu := cluster.New(o.state, o.run, version, certDir)
	e, err := engine.Open(o.state, sys, first, mon, certificates, cen, clu)
	if err != nil {
		return err
	}
	cen.Attach(e)
	clu.Attach(e)
	clu.Central, clu.Certificates = cen, certificates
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
	s.Monitors, s.Central, s.Cluster = mon, cen, clu
	cen.API = s.CentralHandler()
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
		clu.Restart = func(ctx context.Context) error {
			return exec.CommandContext(ctx, "systemctl", "try-restart", "ngfw-dnsmasq.service").Run()
		}
	}
	if err := os.MkdirAll(o.run, 0o755); err != nil {
		return err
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
	https, err := tls.Listen("tcp", o.listen, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := certificates.Web(); c != nil {
				return c, nil
			}
			return own.Load(), nil
		},
		MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"},
	})
	if err != nil {
		return err
	}
	// Applying starts units that wait for this service, so it must count as
	// started first. ngfw-rules has loaded the rules long before.
	notify("READY=1")
	e.Start(ctx)
	go cen.Run(ctx)
	go clu.Run(ctx)
	go certificates.Run(ctx)
	go mon.Run(ctx, e.Objects(), e.RoutesChanged)
	issue := func() { console(ctx, e, s.SetupCode()) }
	if sys.Services {
		s.OnSetup = issue
		issue()
		go watchPorts(ctx, e, issue)
	} else if c := s.SetupCode(); c != "" {
		fmt.Println("setup code:", c)
	}
	slog.Info("ready", "version", version, "address", o.listen)
	return s.Serve(ctx, socket, https)
}

// watchPorts loads the configuration again when a network port appears or
// goes, because the fast path is bound to the ports that exist.
func watchPorts(ctx context.Context, e *engine.Engine, issue func()) {
	present := func() []string {
		c, _ := e.Running()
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

// console shows on the login screen how to reach the web interface.
func console(ctx context.Context, e *engine.Engine, code string) {
	c, _ := e.Running()
	var b strings.Builder
	b.WriteString("\nNG Firewall\n\nWeb interface:\n")
	for _, i := range render.AccessPorts(c, "https") {
		fmt.Fprintf(&b, "  https://\\4{%s}  (%s)\n", i, i)
	}
	if code != "" {
		fmt.Fprintf(&b, "\nSetup code for the first sign-in: %s\n", code)
	}
	b.WriteString("\nSign in here as root and type ngfw for the command line.\n\n")
	const dir = "/run/issue.d"
	if err := errors.Join(os.MkdirAll(dir, 0o755), store.Write(dir+"/ngfw.issue", []byte(b.String()), 0o600)); err != nil {
		slog.Warn("cannot update the login screen", "error", err)
		return
	}
	_ = exec.CommandContext(ctx, "agetty", "--reload").Run()
}

// notify tells systemd about the state of the service.
func notify(msg string) {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return
	}
	c, err := net.Dial("unixgram", addr)
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte(msg))
}

// certificate loads the certificate of the web interface, or makes a
// self-signed one on the first start.
func certificate(dir string) (tls.Certificate, error) {
	path := filepath.Join(dir, cluster.WebCertificate)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if b, err = certs.SelfSigned("NG Firewall", []string{"ngfw", "ngfw.home.arpa"}); err == nil {
			err = store.Write(path, b, 0o600)
		}
	}
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(b, b)
}
