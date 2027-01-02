// Package deviceplugin offers devices of the firewall to Kubernetes, each by its own name.
// A container gets a device only by asking for that name, and then exactly the files that
// belong to it. This is how an unprivileged container can have a device at all: nothing
// else lets its control group open one.
package deviceplugin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	plugin "k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1"
)

// Domain is before the name of each device in Kubernetes.
const Domain = "kvguard.local/"

const patience = 5 * time.Second

// Answer is what a container gets: files that it may open, and where they appear.
type (
	Answer = plugin.ContainerAllocateResponse
	File   = plugin.DeviceSpec
	Mount  = plugin.Mount
)

// Device is something to offer.
type Device struct {
	// Copies is how many containers can have it at the same time.
	Copies int
	// Give is called for each container that gets it, just before it starts.
	Give func() (*Answer, error)
}

// Plugins are the devices that are on offer.
type Plugins struct {
	dir     string
	running map[string]*server
}

// New makes Plugins. dir is where kubelet has its socket, or empty for the usual place.
func New(dir string) *Plugins {
	if dir == "" {
		dir = plugin.DevicePluginPath
	}
	return &Plugins{dir: dir, running: map[string]*server{}}
}

// Keep offers want and nothing else. Call it again and again: when Kubernetes starts
// again it forgets everybody, and removes their sockets.
func (p *Plugins) Keep(ctx context.Context, want map[string]Device) error {
	for name, s := range p.running {
		if _, err := os.Lstat(s.socket); err != nil || want[name].Give == nil || want[name].Copies != s.copies {
			s.stop()
			delete(p.running, name)
		}
	}
	var errs []error
	for name, d := range want {
		if s := p.running[name]; s != nil {
			s.give.Store(&d.Give)
			continue
		}
		s, err := p.start(ctx, name, d)
		if err != nil {
			errs = append(errs, fmt.Errorf("offering the device %s: %w", name, err))
			continue
		}
		p.running[name] = s
	}
	return errors.Join(errs...)
}

// Stop takes all offers back.
func (p *Plugins) Stop() { _ = p.Keep(context.Background(), nil) }

func (p *Plugins) start(ctx context.Context, name string, d Device) (*server, error) {
	kubelet := filepath.Join(p.dir, filepath.Base(plugin.KubeletSocket))
	if _, err := os.Stat(kubelet); err != nil {
		return nil, err
	}
	s := &server{socket: filepath.Join(p.dir, "kvguard-"+name+".sock"), copies: d.Copies, grpc: grpc.NewServer(), ended: make(chan struct{})}
	s.give.Store(&d.Give)
	if err := os.Remove(s.socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", s.socket)
	if err != nil {
		return nil, err
	}
	plugin.RegisterDevicePluginServer(s.grpc, s)
	go func() { _ = s.grpc.Serve(l) }()
	ctx, stop := context.WithTimeout(ctx, patience)
	defer stop()
	c, err := grpc.NewClient("unix://"+kubelet, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err == nil {
		defer c.Close()
		_, err = plugin.NewRegistrationClient(c).Register(ctx, &plugin.RegisterRequest{Version: plugin.Version, Endpoint: filepath.Base(s.socket), ResourceName: Domain + name})
	}
	if err != nil {
		s.stop()
		return nil, err
	}
	return s, nil
}
