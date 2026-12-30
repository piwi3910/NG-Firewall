// Command ngfwd is the control service of NG Firewall. It owns the
// configuration, applies it, and answers the API.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/monitor"
	"github.com/piwi3910/NG-Firewall/internal/render"
	"github.com/piwi3910/NG-Firewall/internal/server"
	"github.com/piwi3910/NG-Firewall/internal/store"
	"github.com/piwi3910/NG-Firewall/internal/system"
	"github.com/piwi3910/NG-Firewall/internal/vpn"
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
	tunnels := flag.Bool("tunnels", false, "with -services=false, manage VPN tunnels all the same")
	rulesOnly := flag.Bool("rules-only", false, "load the firewall rules and exit")
	ports := flag.String("ports", "", "comma-separated network ports for the first configuration, instead of all")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	first := func() model.Config {
		p := engine.Ports()
		if *ports != "" {
			p = strings.Split(*ports, ",")
		}
		return engine.FirstConfig(p)
	}
	err := run(options{*stateDir, *runDir, *listen, *web, *rulesOnly}, &system.System{Root: *root, Services: *services, NoFastPath: !*fastPath, Tunnels: *tunnels}, first)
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
	mon := monitor.New(sys.Services)
	e, err := engine.Open(o.state, sys, first, mon)
	if err != nil {
		return err
	}
	if o.rulesOnly {
		return e.Rules(ctx)
	}
	webFS := os.DirFS(o.web)
	if _, err := fs.Stat(webFS, "index.html"); err != nil {
		slog.Warn("web interface is not installed", "directory", o.web)
		webFS = nil
	}
	s, err := server.New(e, filepath.Join(o.state, "users.json"), version, webFS)
	if err != nil {
		return err
	}
	s.Monitors = mon
	cert, err := certificate(o.state)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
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
	https, err := tls.Listen("tcp", o.listen, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		return err
	}
	s.VPN.Vici = sys.Root + "/run/charon.vici"
	s.VPN.Tailscale = sys.Root + "/run/ngfw-tailscale/tailscaled.sock"
	// Applying starts units that wait for this service, so it must count as
	// started first. ngfw-rules has loaded the rules long before.
	notify("READY=1")
	e.Start(ctx)
	if sys.Services || sys.Tunnels {
		go followTunnels(ctx, e, s.VPN)
	}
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
		c, _ := e.Running()
		e.Identities().Set("vpn", m.Users(ctx, c))
		m.Follow(ctx, c)
		if time.Since(renewed) > 24*time.Hour && slices.ContainsFunc(c.Interfaces, model.ForUsers) {
			e.Reapply(ctx)
			renewed = time.Now()
		}
	}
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
	path := filepath.Join(dir, "web.pem")
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if b, err = selfSigned(); err == nil {
			err = store.Write(path, b, 0o600)
		}
	}
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(b, b)
}

func selfSigned() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "NG Firewall"},
		DNSNames:     []string{"ngfw", "ngfw.home.arpa"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})...), nil
}
